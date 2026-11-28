"""Rule-based detector: three fixed limits, checked per source address.

  1. Connection burst      more than 50 connection attempts in 10 s
  2. Failed connections    more than 10 failed attempts in 60 s
  3. High traffic volume   more than 1 MB/s for 5 seconds in a row

Burst and failure counts are checked the moment each event arrives (low alert delay).
Volume is checked when each second closes, because it needs a full second of bytes.
"""
from collections import defaultdict, deque, Counter

from .alert import Alert


def plural(n, word, many=None):
    return f"{n} {word if n == 1 else (many or word + 's')}"


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1000.0


class RuleDetector:
    name = "rule"

    def __init__(self, cfg, book):
        self.cfg = cfg
        self.rc = cfg.rules
        self.book = book
        self.attempts = defaultdict(deque)   # src -> deque[(ts, dst, port, ids)]
        self.failures = defaultdict(deque)   # src -> deque[(ts, dst, port, reason, ids)]
        self.vol_run = defaultdict(list)     # src -> list of consecutive (sec, bytes, sample_ids, top_dst)
        self.series = defaultdict(lambda: deque(maxlen=240))  # src -> (sec, attempts10, failures60, bytes)

    # ---------- events ----------
    def on_event(self, kind, ts, src, dst, port, ids, reason=None):
        if kind == "attempt":
            dq = self.attempts[src]
            dq.append((ts, dst, port, ids))
            self._trim(dq, ts - self.rc.burst_window)
            if len(dq) > self.rc.burst_limit:
                self._burst(src, ts, dq)
        elif kind == "failed":
            dq = self.failures[src]
            dq.append((ts, dst, port, reason, ids))
            self._trim(dq, ts - self.rc.fail_window)
            if len(dq) > self.rc.fail_limit:
                self._failed(src, ts, dq)

    @staticmethod
    def _trim(dq, cutoff):
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    def _burst(self, src, ts, dq):
        rc = self.rc
        key = ("rule", "connection_burst", src)

        def make():
            return Alert(self.book.run_id, "rule", "connection_burst", src, dq[0][0], ts, rc.burst_limit,
                         "attempts", "high")
        a, new = self.book.get_or_create(key, make, ts)
        n = len(dq)
        ports = {p for _, _, p, _ in dq}
        hosts = {d for _, d, _, _ in dq}
        a.observed = n
        a.peak = max(a.peak, n)
        a.last_ts = ts
        top_ports = Counter(p for _, _, p, _ in dq).most_common(5)
        hint = ""
        if len(ports) >= 20 and len(hosts) <= 2:
            hint = " Many different ports on few hosts: this looks like a port scan."
        elif len(hosts) >= 20:
            hint = " Many different hosts: this looks like a host sweep."
        elif len(ports) <= 2:
            hint = " Almost all to the same service: this looks like a connection flood or brute-force tool."
        a.explanation = (f"{src} made {n} connection attempts in {rc.burst_window:g} s (limit {rc.burst_limit}). "
                         f"Peak: {a.peak}. Targets: {plural(len(ports), 'port')} on {plural(len(hosts), 'host')}.{hint}")
        a.details = {"window_s": rc.burst_window, "distinct_ports": len(ports), "distinct_hosts": len(hosts),
                     "top_ports": top_ports, "targets": sorted(hosts)[:10]}
        for _, _, _, ids in dq:
            a.add_evidence(ids, self.cfg.evidence_cap)
        if new:
            a.series = [list(x[:2]) for x in self.series[src] if x[0] >= int(a.first_ts) - 30]
        self.book.touch(a)

    def _failed(self, src, ts, dq):
        rc = self.rc
        key = ("rule", "failed_connections", src)

        def make():
            return Alert(self.book.run_id, "rule", "failed_connections", src, dq[0][0], ts, rc.fail_limit,
                         "failures", "medium")
        a, new = self.book.get_or_create(key, make, ts)
        n = len(dq)
        reasons = Counter(r for _, _, _, r, _ in dq)
        targets = Counter(f"{d}:{p}" for _, d, p, _, _ in dq)
        a.observed = n
        a.peak = max(a.peak, n)
        a.last_ts = ts
        if a.peak > 3 * rc.fail_limit:
            a.severity = "high"
        main_target, main_count = targets.most_common(1)[0]
        hint = ""
        if main_count >= 0.8 * n:
            hint = f" Nearly all go to {main_target}: like repeatedly trying a locked door (brute force or a dead service)."
        elif len(targets) >= 10:
            hint = " Spread over many ports: consistent with a port scan hitting closed ports."
        reason_text = ", ".join(f"{c} {r}" for r, c in reasons.most_common())
        a.explanation = (f"{src} had {n} failed connections in {rc.fail_window:g} s (limit {rc.fail_limit}). "
                         f"Why they failed: {reason_text}.{hint}")
        a.details = {"window_s": rc.fail_window, "reasons": dict(reasons), "top_targets": targets.most_common(5)}
        for _, _, _, _, ids in dq:
            a.add_evidence(ids, self.cfg.evidence_cap)
        if new:
            a.series = [[x[0], x[2]] for x in self.series[src] if x[0] >= int(a.first_ts) - 30]
        self.book.touch(a)

    # ---------- per second ----------
    def on_second(self, sample):
        sec = sample.sec
        end = sec + 1
        srcs = set(sample.hosts) | {s for s, d in self.attempts.items() if d} | {s for s, d in self.failures.items() if d}
        for src in srcs:
            h = sample.hosts.get(src)
            b = h.bytes if h else 0
            att = self.attempts.get(src)
            fai = self.failures.get(src)
            if att is not None:
                self._trim(att, end - self.rc.burst_window)
            if fai is not None:
                self._trim(fai, end - self.rc.fail_window)
            a_n = len(att) if att else 0
            f_n = len(fai) if fai else 0
            self.series[src].append((sec, a_n, f_n, b))
            self._volume(src, sec, h, b)
            # update open alerts' graphs and clear the ones whose condition ended
            for atype, val, limit in (("connection_burst", a_n, self.rc.burst_limit),
                                      ("failed_connections", f_n, self.rc.fail_limit)):
                key = ("rule", atype, src)
                a = self.book.open.get(key)
                if a:
                    a.series.append([sec, val])
                    a.observed = val
                    if val <= limit:
                        self.book.clear(key, end)
                    else:
                        self.book.touch(a)
            if att is not None and not att:
                del self.attempts[src]
            if fai is not None and not fai:
                del self.failures[src]

    def _volume(self, src, sec, h, b):
        rc = self.rc
        key = ("rule", "high_volume", src)
        run = self.vol_run[src]
        a = self.book.open.get(key)
        if b > rc.volume_limit and h is not None:
            top = max(h.dst_bytes.items(), key=lambda kv: kv[1]) if h.dst_bytes else (("?", 0), 0)
            run.append((sec, b, list(h.sample_ids), top))
            if len(run) >= rc.volume_seconds:
                def make():
                    return Alert(self.book.run_id, "rule", "high_volume", src, float(run[0][0]), sec + 1.0,
                                 rc.volume_limit, "bytes/s", "high")
                a, new = self.book.get_or_create(key, make, sec + 1.0)
                secs = len(run)
                avg = sum(x[1] for x in run) / secs
                (tdst, tport), tbytes = top
                share = 100.0 * tbytes / b if b else 0
                a.observed = b
                a.peak = max(a.peak, b)
                a.last_ts = sec + 1.0
                a.explanation = (f"{src} sent more than {fmt_bytes(rc.volume_limit)}/s for {secs} seconds in a row "
                                 f"(limit {rc.volume_seconds} s). Average {fmt_bytes(avg)}/s, peak {fmt_bytes(a.peak)}/s. "
                                 f"Main destination {tdst}:{tport} ({share:.0f}% of this second's bytes).")
                a.details = {"seconds_over": secs, "avg_bps": avg, "top_destination": f"{tdst}:{tport}"}
                for _, _, ids, _ in run[-rc.volume_seconds:]:
                    a.add_evidence(ids, self.cfg.evidence_cap)
                if new:
                    a.series = [[x[0], x[3]] for x in self.series[src] if x[0] >= int(a.first_ts) - 30]
                else:
                    a.series.append([sec, b])
                self.book.touch(a)
        else:
            if run:
                self.vol_run[src] = []
            if a:
                a.series.append([sec, b])
                a.observed = b
                self.book.clear(key, sec + 1.0)
        if not run and src in self.vol_run and not self.vol_run[src]:
            del self.vol_run[src]
