"""Live loopback lab: REAL traffic between the lab addresses on lo0 (see setup_lab.sh).

Everything uses ordinary sockets bound to the lab addresses, so the macOS kernel builds
and answers every packet: closed ports really reply with RST, a full HTTP exchange really
happens. Nothing leaves this Mac, and every target address is checked to be in 10.10.0.0/16.

  python -m lab.live serve                 lab server only (HTTP 8080, sink 5201, UDP sink 9999)
  python -m lab.live run scan              one attack (scan | burst | brute | flood | normal | goodput)
  python -m lab.live demo                  normal traffic with four attacks, about 2.5 minutes
  python -m lab.live experiment            labelled experiment: records, then evaluates both detectors
  python -m lab.live health                speed test under each dummynet condition (asks for sudo)

Each attack reports its start and end time to the dashboard (POST /api/labels), so the
Why page can show the ground truth for live sessions too.
"""
import argparse
import http.client
import http.server
import ipaddress
import json
import os
import random
import socket
import socketserver
import subprocess
import sys
import threading
import time

import requests

CLIENT, ATTACKER, SERVER = "10.10.1.2", "10.10.1.66", "10.10.2.2"
LAB_NET = ipaddress.ip_network("10.10.0.0/16")
HTTP_PORT, SINK_PORT, UDP_PORT, CLOSED_PORT = 8080, 5201, 9999, 2222
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_URL = os.environ.get("NS_SERVER", "http://127.0.0.1:5050")
API_KEY = os.environ.get("NS_API_KEY", "lab-secret-key")


def in_lab(ip):
    if ipaddress.ip_address(ip) not in LAB_NET:
        raise SystemExit(f"refusing to send traffic to {ip}: only the loopback lab 10.10.0.0/16 is allowed")
    return ip


def lab_ready():
    out = subprocess.run(["ifconfig", "lo0"], capture_output=True, text=True).stdout
    missing = [a for a in (CLIENT, ATTACKER, SERVER) if f"inet {a} " not in out]
    return missing


# ---------------- lab server ----------------
PAGES = {f"/page{i}.html": os.urandom(1) * random.randint(2_000, 120_000) for i in range(20)}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        body = PAGES.get(self.path, b"lab server ok\n")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        while self.request.recv(65536):
            pass


class ThreadingTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256


def start_services():
    """Start the lab server's services in background threads (skips any already running)."""
    started = []
    for name, factory in (
        ("HTTP :8080", lambda: http.server.ThreadingHTTPServer((SERVER, HTTP_PORT), Handler)),
        ("sink :5201", lambda: ThreadingTCP((SERVER, SINK_PORT), Sink)),
    ):
        try:
            srv = factory()
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            started.append(name)
        except OSError:
            pass   # already running in another process
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((SERVER, UDP_PORT))

        def drain():
            while True:
                u.recv(65536)
        threading.Thread(target=drain, daemon=True).start()
        started.append("UDP sink :9999")
    except OSError:
        pass
    return started


# ---------------- traffic ----------------
def http_get(src, path="/"):
    c = http.client.HTTPConnection(in_lab(SERVER), HTTP_PORT, timeout=5, source_address=(src, 0))
    try:
        c.request("GET", path, headers={"User-Agent": "lab-client"})
        c.getresponse().read()
    except OSError:
        pass
    finally:
        c.close()


def normal(seconds, stop=None):
    """A person browsing: page loads (sometimes 2-4 in parallel) with think time between."""
    end = time.time() + seconds
    while time.time() < end and not (stop and stop.is_set()):
        n = random.choice([1, 1, 1, 2, 3, 4])
        ts = [threading.Thread(target=http_get, args=(CLIENT, random.choice(list(PAGES)))) for _ in range(n)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        time.sleep(random.uniform(0.6, 3.0))


def scan(ports=range(1, 1025), rate=200.0):
    """TCP connect scan: closed ports answer RST, open ones complete the handshake."""
    for p in ports:
        s = socket.socket()
        s.bind((ATTACKER, 0))
        s.settimeout(0.5)
        s.connect_ex((in_lab(SERVER), p))
        s.close()
        time.sleep(1.0 / rate)


def burst(n=150, rate=30.0):
    """Connection flood: many complete HTTP requests to the web server."""
    threads = []
    for _ in range(n):
        t = threading.Thread(target=http_get, args=(ATTACKER, "/"))
        t.start()
        threads.append(t)
        time.sleep(1.0 / rate)
    [t.join() for t in threads]


def brute(n=30, rate=2.0, port=CLOSED_PORT):
    """Repeated failed connections, like a login tool hammering a service that is not there."""
    for _ in range(n):
        s = socket.socket()
        s.bind((ATTACKER, 0))
        s.settimeout(1.0)
        s.connect_ex((in_lab(SERVER), port))
        s.close()
        time.sleep(1.0 / rate)


def flood(bytes_per_s=3_000_000, seconds=12):
    """High-volume UDP stream."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ATTACKER, 0))
    payload = os.urandom(1400)
    per = len(payload) + 28
    t0 = time.time()
    sent = 0
    while time.time() - t0 < seconds:
        s.sendto(payload, (in_lab(SERVER), UDP_PORT))
        sent += per
        ahead = sent / bytes_per_s - (time.time() - t0)
        if ahead > 0:
            time.sleep(ahead)
    s.close()


def goodput(seconds=20):
    """Bulk upload to the sink, like an iperf test: what the health monitor measures."""
    s = socket.socket()
    s.bind((CLIENT, 0))
    s.connect((in_lab(SERVER), SINK_PORT))
    # Loopback's MTU is 16 KB, so TCP sends 16 KB segments. We tried clamping them to Ethernet
    # size (TCP_MAXSEG 1448, accepted by macOS only after connect()), but on loopback that capped
    # the sender near 8 Mbit/s and made results worse (results/live_health.json, run 2).
    s.settimeout(1.0)               # never block past the end of the test
    buf = os.urandom(64 * 1024)
    end = time.time() + seconds
    sent = 0
    while time.time() < end:
        try:
            sent += s.send(buf)
        except TimeoutError:
            pass
    s.close()
    return sent


ATTACKS = {
    "scan": (lambda: scan(), ATTACKER, "scan"),
    "burst": (lambda: burst(), ATTACKER, "burst"),
    "brute": (lambda: brute(), ATTACKER, "brute"),
    "flood": (lambda: flood(), ATTACKER, "flood"),
}


# ---------------- labels ----------------
def current_live_run():
    try:
        runs = requests.get(f"{SERVER_URL}/api/runs", timeout=2).json()
        for r in runs:
            if (r.get("source") or "").startswith("live") and r.get("online"):
                return r["id"]
    except requests.RequestException:
        pass
    return None


def report(incident):
    rid = current_live_run()
    if rid:
        try:
            requests.post(f"{SERVER_URL}/api/labels", json={"run_id": rid, "incidents": [incident]},
                          headers={"X-API-Key": API_KEY}, timeout=2)
        except requests.RequestException:
            pass


def run_attack(kind):
    fn, src, label = ATTACKS[kind]
    t0 = time.time()
    fn()
    inc = {"type": label, "src": src, "target": SERVER, "start": t0, "end": time.time(), "level": "live"}
    report(inc)
    return inc


# ---------------- commands ----------------
def cmd_serve(_a):
    print("Lab services:", ", ".join(start_services()) or "already running")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


def cmd_run(a):
    start_services()
    if a.kind == "normal":
        normal(a.seconds)
    elif a.kind == "goodput":
        print(f"uploaded {goodput(a.seconds) / 1e6:.1f} MB")
    else:
        inc = run_attack(a.kind)
        print(f"{a.kind}: {inc['end'] - inc['start']:.1f} s from {inc['src']}")


def cmd_demo(_a):
    start_services()
    stop = threading.Event()
    bg = threading.Thread(target=normal, args=(400, stop), daemon=True)
    bg.start()
    for kind, wait in (("scan", 20), ("brute", 25), ("flood", 30), ("burst", 30)):
        time.sleep(wait)
        print(f"  {time.strftime('%H:%M:%S')} {kind} ...", flush=True)
        run_attack(kind)
    time.sleep(20)
    stop.set()
    print("demo finished")


def cmd_experiment(a):
    """Record a clean training capture, then a labelled test capture, then evaluate."""
    sys.path.insert(0, ROOT)
    from evaluation import metrics as M
    from sensor.config import SensorConfig
    from sensor.offline import analyze, load_records

    start_services()
    outdir = os.path.join(ROOT, "recordings", "live")
    os.makedirs(outdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M")

    def capture(name, body):
        path = os.path.join(outdir, f"{name}.pcap")
        proc = subprocess.Popen([sys.executable, "-m", "sensor", "--iface", "lo0", "--bpf", "net 10.10.0.0/16",
                                 "--save-pcap", path, "--sensor-id", "live-lab", "--learn", "1"], cwd=ROOT,
                                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        time.sleep(2.0)
        t0 = time.time()
        incidents = body()
        time.sleep(3.0)
        proc.terminate()
        proc.wait(timeout=15)
        labels = {"name": name, "set": "live", "kind": "attack" if incidents else "normal", "incidents": incidents,
                  "benign_notes": [], "start": t0, "duration": time.time() - t0}
        with open(path[:-5] + ".json", "w") as f:
            json.dump(labels, f, indent=2)
        return path, labels

    print("1/3  Recording clean traffic to learn 'normal' (90 s) ...", flush=True)
    train_path, _ = capture(f"live_train_{stamp}", lambda: (normal(90), [])[1])

    def test_body():
        stop = threading.Event()
        bg = threading.Thread(target=normal, args=(600, stop), daemon=True)
        bg.start()
        incs = []
        # (kind, attack, quiet time before it). All attacks come from the same attacker address,
        # so an attack that causes failed connections is followed by 70 s of quiet: the failure
        # rule counts over 60 s, and without the gap the next attack would only extend the
        # still-open alert instead of being a separate incident.
        plan = [("scan", lambda: scan(range(1, 401), 200), 15),
                ("brute", lambda: brute(25, 2), 70),
                ("flood", lambda: flood(3_000_000, 10), 70),
                ("burst", lambda: burst(120, 30), 15),
                ("scan", lambda: scan(range(2000, 2040), 3), 15),     # slower scan
                ("brute", lambda: brute(14, 0.25), 70),                # slow failed logins
                ("flood", lambda: flood(700_000, 12), 70),
                ("burst", lambda: burst(40, 4), 15)]
        for kind, fn, quiet in plan:
            time.sleep(quiet)
            print(f"     {kind} ...", flush=True)
            t0 = time.time()
            fn()
            incs.append({"type": kind, "src": ATTACKER, "target": SERVER, "start": t0, "end": time.time(), "level": "live"})
        time.sleep(15)
        stop.set()
        return incs

    print("2/3  Recording normal traffic with eight labelled attacks (about 8 minutes) ...", flush=True)
    test_path, labels = capture(f"live_test_{stamp}", test_body)

    print("3/3  Evaluating both detectors ...", flush=True)
    cfg = SensorConfig()
    tr = analyze(load_records(train_path, use_cache=False), cfg, detectors=("statistical",))
    baseline = tr.stat.finish_learning("live loopback training capture")
    e = analyze(load_records(test_path, use_cache=False), cfg, baseline=baseline, track_hosts=True)
    alerts = [x.to_dict() for x in e.alerts]
    per = {det: M.evaluate_run(alerts, labels, e.host_windows, det) for det in ("rule", "statistical", "combined")}
    out = {"generated": time.strftime("%Y-%m-%d %H:%M:%S"), "recording": os.path.relpath(test_path, ROOT),
           "baseline": baseline.to_dict(), "results": per,
           "alerts": [M.summarise(x) | {"detector": x["detector"]} for x in alerts], "incidents": labels["incidents"],
           "start": labels["start"], "duration": labels["duration"]}
    with open(os.path.join(ROOT, "results", "live_evaluation.json"), "w") as f:
        json.dump(out, f, indent=1)
    for det, r in per.items():
        k = sum(i["detected"] for i in r["incidents"])
        print(f"     {det:<12} caught {k} of {len(r['incidents'])} attacks, {len(r['false_alerts'])} false alerts")
    print("Saved results/live_evaluation.json")


def cmd_health(a):
    """Speed test under each network condition. Calls impair.sh, which uses sudo."""
    start_services()
    impair = os.path.join(ROOT, "lab", "impair.sh")
    log = []
    try:
        for cond in ("healthy", "bandwidth", "delay", "loss", "congestion"):
            subprocess.run([impair, cond], check=True)
            time.sleep(1)
            t0 = time.time()
            if cond == "congestion":
                # competing traffic shares the same limited queue
                other = threading.Thread(target=goodput, args=(a.seconds,), daemon=True)
                other.start()
            print(f"  {cond}: uploaded {goodput(a.seconds) / 1e6:.1f} MB", flush=True)
            log.append({"condition": cond, "start": t0, "end": time.time()})
            time.sleep(2)
    finally:
        subprocess.run([impair, "off"])
    with open(os.path.join(ROOT, "results", "live_health_phases.json"), "w") as f:
        json.dump(log, f, indent=1)
    print("Saved results/live_health_phases.json (compare with the dashboard's health panel)")


def main():
    ap = argparse.ArgumentParser(prog="python -m lab.live", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    r = sub.add_parser("run")
    r.add_argument("kind", choices=["scan", "burst", "brute", "flood", "normal", "goodput"])
    r.add_argument("--seconds", type=int, default=30)
    sub.add_parser("demo")
    sub.add_parser("experiment")
    h = sub.add_parser("health")
    h.add_argument("--seconds", type=int, default=20)
    a = ap.parse_args()
    missing = lab_ready()
    if missing:
        raise SystemExit(f"The loopback lab is not set up (missing {', '.join(missing)}). Run ./lab/setup_lab.sh first.")
    {"serve": cmd_serve, "run": cmd_run, "demo": cmd_demo, "experiment": cmd_experiment, "health": cmd_health}[a.cmd](a)


if __name__ == "__main__":
    main()
