"""Per-second counters: global traffic rates, protocol mix, and per-host features.

Every time a second ends we emit one SecondSample. Detectors that work on rates
(high volume, statistical) and the dashboard charts all read these samples.
"""
from collections import defaultdict


class HostSec:
    __slots__ = ("pkts", "bytes", "attempts", "failures", "sample_ids", "attempt_ids", "failure_ids", "dst_bytes", "ports")

    def __init__(self):
        self.pkts = self.bytes = self.attempts = self.failures = 0
        self.sample_ids, self.attempt_ids, self.failure_ids = [], [], []
        self.dst_bytes = defaultdict(int)
        self.ports = set()


class SecondSample:
    __slots__ = ("sec", "pkts", "bytes", "by_app", "hosts")

    def __init__(self, sec):
        self.sec = sec
        self.pkts = self.bytes = 0
        self.by_app = defaultdict(int)
        self.hosts = defaultdict(HostSec)

    def to_dict(self, top=6):
        talkers = sorted(self.hosts.items(), key=lambda kv: kv[1].bytes, reverse=True)[:top]
        return {
            "sec": self.sec, "pkts": self.pkts, "bytes": self.bytes, "by_app": dict(self.by_app),
            "top": [{"host": h, "bytes": s.bytes, "pkts": s.pkts, "attempts": s.attempts, "failures": s.failures}
                    for h, s in talkers],
        }


class Rates:
    MAX_GAP = 600   # never emit more than this many empty seconds in one go

    def __init__(self):
        self.cur = None

    def _roll(self, sec):
        """Close every second before `sec`. Returns the closed samples."""
        out = []
        if self.cur is None:
            self.cur = SecondSample(sec)
            return out
        while self.cur.sec < sec:
            out.append(self.cur)
            nxt = self.cur.sec + 1
            if sec - nxt > self.MAX_GAP:
                nxt = sec
            self.cur = SecondSample(nxt)
        return out

    def add_packet(self, rec):
        closed = self._roll(int(rec.ts))
        s = self.cur
        s.pkts += 1
        s.bytes += rec.length
        s.by_app[rec.app or "Other"] += rec.length
        h = s.hosts[rec.src]
        h.pkts += 1
        h.bytes += rec.length
        h.dst_bytes[(rec.dst, rec.dport)] += rec.length
        if len(h.sample_ids) < 6:
            h.sample_ids.append(rec.id)
        return closed

    def add_event(self, kind, src, ts, pkt_ids, port=None):
        closed = self._roll(int(ts))
        h = self.cur.hosts[src]
        if kind == "attempt":
            h.attempts += 1
            if len(h.attempt_ids) < 60:
                h.attempt_ids.extend(pkt_ids)
            if port is not None:
                h.ports.add(port)
        else:
            h.failures += 1
            if len(h.failure_ids) < 60:
                h.failure_ids.extend(pkt_ids)
        return closed

    def advance(self, now):
        return self._roll(int(now))

    def flush(self):
        if self.cur is None:
            return []
        out = [self.cur]
        self.cur = None
        return out
