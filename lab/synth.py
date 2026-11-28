"""Synthetic lab: generates labelled .pcap recordings of a small office LAN.

Network 192.168.10.0/24 (the sensor sits on the client side, like a switch mirror port):
  .1   gateway / DNS resolver       .5  web server (HTTP 80, HTTPS 443)
  .6   file server (TLS 8443)       .7  SSH server        .9  printer (port 9100 is down)
  .11-.18  office clients           .20 another server     .66 the attacker
plus a few Internet servers (HTTPS) and an NTP server.

Every run has realistic background traffic (page loads with DNS + parallel HTTPS
downloads, SSH typing, NTP, ping, a broken printer, sometimes a large legitimate
download) and optionally one labelled attack at a chosen intensity:

  scan    SYN port scan of 192.168.10.5 (closed ports answer RST)
  burst   connection flood: many full HTTP connections to port 80
  brute   repeated failed logins to a closed / filtered port
  flood   high-volume UDP stream to 192.168.10.20

Intensity "strong" is clearly over the rule limits, "medium" sits near them, and
"low" is deliberately below them, to show what each detector can and cannot see.
The ground truth (attack type, source, first and last malicious packet) goes to a
.json file next to each .pcap.
"""
import argparse
import json
import math
import os
import random

from . import pktgen as G

GW, WEB, FILES, SSHD, PRINTER, SRV20, ATTACKER = ("192.168.10.1", "192.168.10.5", "192.168.10.6",
                                                   "192.168.10.7", "192.168.10.9", "192.168.10.20",
                                                   "192.168.10.66")
CLIENTS = [f"192.168.10.{i}" for i in range(11, 19)]
INTERNET = ["142.250.74.46", "151.101.1.69", "104.16.132.229", "13.107.42.14", "185.199.108.153"]
NTP = "162.159.200.1"
DOMAINS = ["nust.edu.pk", "lms.nust.edu.pk", "github.com", "stackoverflow.com", "wikipedia.org",
           "youtube.com", "docs.python.org", "news.ycombinator.com", "mail.google.com", "kurose-ross.net"]
OPEN_PORTS_WEB = {22, 80, 443}
T0 = 1764403200.0       # 2025-11-29 08:00:00 UTC, fixed so runs are reproducible
MSS = 1460
PAY = bytes(range(256)) * 8


class Sim:
    def __init__(self, seed, start=T0):
        self.r = random.Random(seed)
        self.start = start
        self.pk = []
        self.ports = {}
        self.qid = 1

    def add(self, ts, frame):
        self.pk.append((ts, frame))

    def eport(self, host):
        p = self.ports.get(host) or self.r.randint(49152, 60000)
        p = p + 1 if p < 65000 else 49152
        self.ports[host] = p
        return p

    def isn(self):
        return self.r.randint(0, 2**32 - 1)

    # ---------- building blocks ----------
    def handshake(self, c, cp, s, sp, t, rtt):
        ci, si = self.isn(), self.isn()
        self.add(t, G.tcp(c, cp, s, sp, "S", ci))
        self.add(t + rtt, G.tcp(s, sp, c, cp, "SA", si, ci + 1))
        self.add(t + rtt + 0.00005, G.tcp(c, cp, s, sp, "A", ci + 1, si + 1))
        return ci + 1, si + 1, t + rtt + 0.0001

    def close(self, c, cp, s, sp, cseq, sseq, t, rtt):
        self.add(t, G.tcp(c, cp, s, sp, "FA", cseq, sseq))
        self.add(t + rtt, G.tcp(s, sp, c, cp, "FA", sseq, cseq + 1))
        self.add(t + rtt + 0.00005, G.tcp(c, cp, s, sp, "A", cseq + 1, sseq + 1))
        return t + rtt

    def download(self, c, s, sp, t, rtt, size, rate_bps, kind="tls"):
        """Client fetches `size` bytes from server. Returns end time."""
        cp = self.eport(c)
        cseq, sseq, t = self.handshake(c, cp, s, sp, t, rtt)
        if kind == "http":
            req = f"GET /index{self.r.randint(1, 99)}.html HTTP/1.1\r\nHost: {s}\r\nUser-Agent: lab\r\n\r\n".encode()
            head = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % size
        else:
            req = b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + PAY[:250]
            head = b"\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03" + PAY[:120]
        self.add(t, G.tcp(c, cp, s, sp, "PA", cseq, sseq, req))
        cseq += len(req)
        t += rtt + self.r.uniform(0.0005, 0.004)
        sent, first = 0, True
        gap = MSS * 8 / rate_bps
        n = 0
        total = size + len(head)
        while sent < total:
            n += 1
            ln = min(MSS, total - sent)
            if first:
                data = head + PAY[:max(0, ln - len(head))]
                first = False
            else:
                data = (b"\x17\x03\x03" if kind == "tls" else b"") + PAY[:ln - (3 if kind == "tls" else 0)]
            self.add(t, G.tcp(s, sp, c, cp, "PA" if sent + ln >= total else "A", sseq, cseq, data))
            sseq += ln
            sent += ln
            if n % 2 == 0 or sent >= total:
                self.add(t + 0.00004, G.tcp(c, cp, s, sp, "A", cseq, sseq))
            t += gap * self.r.uniform(0.9, 1.1)
        return self.close(c, cp, s, sp, cseq, sseq, t + 0.01, rtt)

    def upload(self, c, s, sp, t, duration, rate_bps, rtt_fn, loss=0.0):
        """Bulk upload (like an iperf test). rtt_fn(i) gives the RTT for segment i."""
        cp = self.eport(c)
        cseq, sseq, t = self.handshake(c, cp, s, sp, t, rtt_fn(0))
        gap = MSS * 8 / rate_bps
        end = t + duration
        i = 0
        acked = cseq
        pending_retx = []
        while t < end:
            i += 1
            rtt = rtt_fn(i)
            seg_seq = cseq
            self.add(t, G.tcp(c, cp, s, sp, "A", seg_seq, sseq, PAY[:MSS]))
            cseq += MSS
            if self.r.random() < loss:
                # lost on the way: receiver keeps ACKing the hole (dup ACKs) until a fast retransmit
                rt = t + rtt + 3 * gap
                pending_retx.append((rt, seg_seq))
                self.add(rt, G.tcp(c, cp, s, sp, "A", seg_seq, sseq, PAY[:MSS]))
                for k in range(3):
                    self.add(t + rtt + (k + 1) * gap * 0.5, G.tcp(s, sp, c, cp, "A", sseq, seg_seq))
                acked = cseq
                self.add(rt + rtt, G.tcp(s, sp, c, cp, "A", sseq, cseq))
            elif i % 2 == 0:
                self.add(t + rtt, G.tcp(s, sp, c, cp, "A", sseq, cseq))
                acked = cseq
            t += gap * self.r.uniform(0.95, 1.05)
        return self.close(c, cp, s, sp, cseq, sseq, t + 0.01, rtt_fn(i))

    def http_conn(self, c, s, t, rtt):
        """Short complete HTTP request/response (used by the connection flood)."""
        return self.download(c, s, 80, t, rtt, self.r.randint(300, 1500), 50e6, kind="http")

    def refused(self, c, s, port, t, rtt):
        cp = self.eport(c)
        ci = self.isn()
        self.add(t, G.tcp(c, cp, s, port, "S", ci))
        self.add(t + rtt, G.tcp(s, port, c, cp, "RA", 0, ci + 1))

    def timeout(self, c, s, port, t):
        cp = self.eport(c)
        ci = self.isn()
        for d in (0, 1.0, 3.0):
            self.add(t + d, G.tcp(c, cp, s, port, "S", ci))

    def half_open_probe(self, c, s, port, t, rtt):
        """SYN scan of an open port: SYN, SYN-ACK, then the scanner resets."""
        cp = self.eport(c)
        ci, si = self.isn(), self.isn()
        self.add(t, G.tcp(c, cp, s, port, "S", ci))
        self.add(t + rtt, G.tcp(s, port, c, cp, "SA", si, ci + 1))
        self.add(t + rtt + 0.0001, G.tcp(c, cp, s, port, "R", ci + 1))

    def dns(self, c, t, name):
        self.qid = (self.qid + 1) & 0xFFFF
        cp = self.eport(c)
        ip = INTERNET[hash(name) % len(INTERNET)]
        self.add(t, G.udp(c, cp, GW, 53, G.dns_query_payload(self.qid, name)))
        self.add(t + self.r.uniform(0.004, 0.03), G.udp(GW, 53, c, cp, G.dns_query_payload(self.qid, name, True, ip)))
        return ip

    def ping(self, c, s, t, rtt):
        ident = self.r.randint(1, 60000)
        for k in range(3):
            rest = ident.to_bytes(2, "big") + (k + 1).to_bytes(2, "big")
            self.add(t + k, G.icmp(c, s, 8, 0, rest, PAY[:56]))
            self.add(t + k + rtt, G.icmp(s, c, 0, 0, rest, PAY[:56]))

    def ntp(self, c, t):
        cp = 123
        self.add(t, G.udp(c, cp, NTP, 123, b"\x23" + PAY[:47]))
        self.add(t + 0.02, G.udp(NTP, 123, c, cp, b"\x24" + PAY[:47]))

    def write(self, path):
        self.pk.sort(key=lambda x: x[0])
        w = G.PcapWriter(path)
        for ts, fr in self.pk:
            w.write(ts, fr)
        w.close()
        return w.count


# ---------------- background (normal office traffic) ----------------
def background(sim, duration, heavy=None):
    r = sim.r
    s0 = sim.start
    for c in CLIENTS:
        t = s0 + r.uniform(0, 6)
        while t < s0 + duration:
            name = r.choice(DOMAINS)
            ip = sim.dns(c, t, name)
            t1 = t + 0.03
            k = r.choice([1, 1, 2, 2, 3, 4, 6, 8])
            rtt = r.uniform(0.012, 0.045)
            for j in range(k):
                size = int(min(400_000, r.lognormvariate(10.2, 1.0)))
                sim.download(c, ip, 443, t1 + j * r.uniform(0.005, 0.03), rtt, size, r.uniform(8e6, 40e6))
            if r.random() < 0.15:
                sim.download(c, WEB, 80, t + r.uniform(1, 3), r.uniform(0.0005, 0.002), r.randint(2000, 60000),
                             90e6, kind="http")
            t += r.expovariate(1 / 9.0)
        for nt in range(int(r.uniform(0, 64)), int(duration), 64):
            sim.ntp(c, s0 + nt + r.random())
        if r.random() < 0.4:
            sim.ping(c, GW, s0 + r.uniform(0, duration - 5), 0.0008)
    # an SSH session (small keystroke packets) from one client
    c = CLIENTS[2]
    cp = sim.eport(c)
    cseq, sseq, t = sim.handshake(c, cp, SSHD, 22, s0 + r.uniform(0, 5), 0.0009)
    sim.add(t, G.tcp(SSHD, 22, c, cp, "PA", sseq, cseq, b"SSH-2.0-OpenSSH_9.6\r\n"))
    sseq += 21
    sim.add(t + 0.002, G.tcp(c, cp, SSHD, 22, "PA", cseq, sseq, b"SSH-2.0-OpenSSH_9.6\r\n"))
    cseq += 21
    while t < s0 + duration - 2:
        t += r.uniform(0.15, 2.5)
        sim.add(t, G.tcp(c, cp, SSHD, 22, "PA", cseq, sseq, PAY[:36]))
        cseq += 36
        sim.add(t + 0.001, G.tcp(SSHD, 22, c, cp, "PA", sseq, cseq, PAY[:36]))
        sseq += 36
    # the printer is down: one client retries a few times (benign failed connections)
    if r.random() < 0.5:
        t = s0 + r.uniform(5, duration - 30)
        for _ in range(r.randint(3, 6)):
            sim.refused(CLIENTS[4], PRINTER, 9100, t, 0.0007)
            t += r.uniform(2, 6)
    # sometimes a big legitimate download (a backup / ISO). Labelled benign.
    if heavy:
        rate, size = heavy
        t = s0 + r.uniform(10, max(11, duration - 40))
        end = sim.download(CLIENTS[1], FILES, 8443, t, 0.0008, size, rate)
        return {"type": "benign_heavy_download", "src": FILES, "start": t, "end": end, "rate_mbps": rate / 1e6}
    return None


# ---------------- attacks ----------------
LEVELS = {
    "scan":  {"strong": (500, 200.0), "medium": (60, 5.0), "low": (16, 1 / 6.0)},          # (ports, ports/s)
    "burst": {"strong": (400, 50.0), "medium": (40, 4.0), "low": (20, 2.0)},               # (connections, per s)
    "brute": {"strong": (80, 2.0), "medium": (20, 0.25), "low": (14, 1 / 7.0)},            # (attempts, per s)
    "flood": {"strong": (4.0e6, 15), "medium": (1.5e6, 8), "low": (0.7e6, 15)},            # (bytes/s, seconds)
}


def attack(sim, kind, level, t, src=ATTACKER):
    r = sim.r
    times = []
    if kind == "scan":
        n, rate = LEVELS[kind][level]
        ports = r.sample(range(1, 10000), n)
        for i, p in enumerate(ports):
            ts = t + i / rate + r.uniform(0, 0.2 / rate)
            if p in OPEN_PORTS_WEB:
                sim.half_open_probe(src, WEB, p, ts, 0.0006)
            else:
                sim.refused(src, WEB, p, ts, 0.0006)
            times.append(ts)
        target = WEB
    elif kind == "burst":
        n, rate = LEVELS[kind][level]
        for i in range(n):
            ts = t + i / rate + r.uniform(0, 0.5 / rate)
            sim.http_conn(src, WEB, ts, 0.0006)
            times.append(ts)
        target = WEB
    elif kind == "brute":
        n, rate = LEVELS[kind][level]
        filtered = r.random() < 0.5
        for i in range(n):
            ts = t + i / rate + r.uniform(0, 0.3 / rate)
            if filtered:
                sim.timeout(src, SRV20, 22, ts)
            else:
                sim.refused(src, SRV20, 3389, ts, 0.0006)
            times.append(ts)
        target = SRV20
    elif kind == "flood":
        bps, secs = LEVELS[kind][level]
        size = 1400
        pps = bps / (size + 42)
        cp = sim.eport(src)
        k = 0
        ts = t
        while ts < t + secs:
            sim.add(ts, G.udp(src, cp, SRV20, 9999, PAY[:size]))
            times.append(ts)
            k += 1
            ts = t + k / pps
        target = SRV20
    else:
        raise ValueError(kind)
    return {"type": kind, "level": level, "src": src, "target": target, "start": min(times), "end": max(times)}


# ---------------- health transfers ----------------
HEALTH = {
    #               rate (bit/s), base RTT, jitter step, loss
    "Healthy":         (40e6, 0.004, 0.0002, 0.0),
    "Bandwidth limit": (3e6, 0.004, 0.0003, 0.0),
    "High delay":      (20e6, 0.150, 0.0008, 0.0),
    "Random loss":     (25e6, 0.004, 0.0003, 0.04),
    "Congestion":      (3e6, 0.180, 0.030, 0.008),
}


def health_run(sim, cond, duration=24, t=None, client=None):
    rate, base, step, loss = HEALTH[cond]
    r = sim.r
    state = {"x": 0.0}

    def rtt_fn(i):
        if step > 0.005:   # congestion: queue length wanders up and down
            state["x"] = max(-base * 0.6, min(base * 1.5, state["x"] + r.gauss(0, step)))
        else:
            state["x"] = r.gauss(0, step)
        return max(0.0005, base + state["x"])
    alone = t is None
    t = sim.start + 2 if alone else t
    sim.upload(client or CLIENTS[0], "10.10.2.2", 5201, t, duration, rate, rtt_fn, loss)
    if alone:
        for k in range(3):
            sim.dns(CLIENTS[3], sim.start + 1 + k * 8, r.choice(DOMAINS))
    return {"condition": cond, "start": t, "end": t + duration}


# ---------------- run definitions ----------------
def plan(train_runs=6, normal_runs=8, attack_seeds=2):
    runs = []
    for i in range(train_runs):
        runs.append({"name": f"train_normal_{i+1}", "set": "train", "kind": "normal", "seed": 1000 + i,
                     "heavy": i % 3 == 2})
    for i in range(normal_runs):
        # normal_2 / normal_8: a 6 Mbit/s backup; normal_5: a 12 Mbit/s (1.5 MB/s) backup that is
        # legitimately above the volume rule's limit, an honest false-positive case
        runs.append({"name": f"normal_{i+1}", "set": "test", "kind": "normal", "seed": 2000 + i, "heavy": i % 3 == 1,
                     "heavy_rate": 12e6 if i == 4 else 6e6})
    for kind in LEVELS:
        for level in ("strong", "medium", "low"):
            for s in range(attack_seeds):
                runs.append({"name": f"{kind}_{level}_{s+1}", "set": "test", "kind": "attack", "attack": kind,
                             "level": level, "seed": 3000 + 97 * s + hash((kind, level)) % 97, "heavy": False})
    for cond in HEALTH:
        for s in range(2):
            runs.append({"name": "health_" + cond.lower().replace(" ", "_") + f"_{s+1}", "set": "health",
                         "kind": "health", "condition": cond, "seed": 5000 + 31 * s + len(cond)})
    runs.append({"name": "demo_mixed", "set": "demo", "kind": "demo", "seed": 42})
    runs.append({"name": "demo_health", "set": "demo", "kind": "demo_health", "seed": 43})
    return runs


def stable_seed(run):
    # Python's hash() of tuples of strings is randomised per process; make seeds stable
    s = run["seed"]
    if run.get("attack"):
        s = 3000 + sum(ord(ch) for ch in run["attack"] + run["level"]) * 7 + int(run["name"][-1])
    return s


def build(run, outdir, duration=120):
    sim = Sim(stable_seed(run), T0 + stable_seed(run) * 1000)
    labels = {"name": run["name"], "set": run["set"], "kind": run["kind"], "incidents": [], "benign_notes": []}
    if run["kind"] == "health":
        labels["health"] = health_run(sim, run["condition"])
        labels["duration"] = 30
    elif run["kind"] == "demo":
        duration = 180
        background(sim, duration, heavy=None)
        # four different attackers, so each incident gets its own alerts on the dashboard
        for kind, level, at, src in (("scan", "strong", 25, "192.168.10.66"), ("brute", "medium", 50, "192.168.10.77"),
                                     ("flood", "strong", 110, "192.168.10.88"), ("burst", "strong", 140, "192.168.10.99")):
            labels["incidents"].append(attack(sim, kind, level, sim.start + at, src))
        labels["duration"] = duration
    elif run["kind"] == "demo_health":
        # a speed test that walks through every network condition, 22 s each
        duration = 140
        background(sim, duration, heavy=None)
        labels["health_phases"] = []
        for i, cond in enumerate(HEALTH):
            labels["health_phases"].append(health_run(sim, cond, 22, sim.start + 10 + i * 26, CLIENTS[0]))
        labels["duration"] = duration
    else:
        heavy = (run.get("heavy_rate", 6e6), sim.r.randint(12, 22) * 1_000_000) if run.get("heavy") else None
        note = background(sim, duration, heavy)
        if note:
            labels["benign_notes"].append(note)
        if run["kind"] == "attack":
            at = sim.start + sim.r.uniform(25, 45)
            labels["incidents"].append(attack(sim, run["attack"], run["level"], at))
        labels["duration"] = duration
    labels["start"] = sim.start
    path = os.path.join(outdir, run["name"] + ".pcap")
    labels["packets"] = sim.write(path)
    with open(os.path.join(outdir, run["name"] + ".json"), "w") as f:
        json.dump(labels, f, indent=2)
    return labels


def main():
    ap = argparse.ArgumentParser(description="Generate the labelled synthetic lab recordings")
    ap.add_argument("--out", default="recordings/synthetic")
    ap.add_argument("--only", help="comma-separated run names")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    runs = plan()
    if a.only:
        keep = set(a.only.split(","))
        runs = [r for r in runs if r["name"] in keep]
    manifest = []
    for run in runs:
        lab = build(run, a.out)
        manifest.append({k: v for k, v in run.items()} | {"packets": lab["packets"]})
        print(f"  {run['name']:<28} {lab['packets']:>7} packets")
    if not a.only:
        with open(os.path.join(a.out, "manifest.json"), "w") as f:
            json.dump(manifest, f, indent=2)


if __name__ == "__main__":
    main()
