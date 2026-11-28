"""The analysis pipeline: packet -> flows -> rates -> detectors -> health -> output batches.

Time is taken from packet timestamps, so a saved .pcap and live capture are analysed
by exactly the same code. In live mode a timer also calls advance() so that time keeps
moving (and alerts can clear) when no packets arrive.
"""
import time
from collections import OrderedDict, deque

from .config import SensorConfig
from .flows import FlowTable
from .rates import Rates
from .health import HealthMonitor
from .detectors.alert import AlertBook
from .detectors.rules import RuleDetector
from .detectors.statistical import StatisticalDetector


class Engine:
    RING = 40000

    def __init__(self, cfg=None, run_id=None, sensor_id="sensor-1", baseline=None, learn_seconds=0,
                 detectors=("rule", "statistical"), keep_packets=True, track_hosts=False):
        self.cfg = cfg or SensorConfig()
        self.sensor_id = sensor_id
        self.run_id = run_id or f"{sensor_id}-{time.strftime('%Y%m%d-%H%M%S')}"
        self.flows = FlowTable(self.cfg, run_prefix="F")
        self.rates = Rates()
        self.book = AlertBook(self.run_id, self.cfg)
        self.rules = RuleDetector(self.cfg, self.book) if "rule" in detectors else None
        self.stat = (StatisticalDetector(self.cfg, self.book, baseline, learn_seconds)
                     if "statistical" in detectors else None)
        self.health = HealthMonitor(self.cfg)
        self.keep_packets = keep_packets
        self.ring = OrderedDict()
        self.sent_evidence = set()
        self.out_seconds, self.out_health, self.out_packets = [], [], []
        self.ticker = deque(maxlen=40)
        self.total_packets = 0
        self.total_bytes = 0
        self.first_ts = None
        self.last_ts = None
        # (host, 10-second window) pairs in which a host sent traffic; used to measure false positives
        self.host_windows = set() if track_hosts else None

    # ---------------- input ----------------
    def process(self, rec):
        if self.first_ts is None:
            self.first_ts = rec.ts
        self.last_ts = rec.ts
        if self.host_windows is not None:
            self.host_windows.add((rec.src, int(rec.ts) // 10))
        self.total_packets += 1
        self.total_bytes += rec.length
        for s in self.rates.add_packet(rec):
            self._close_second(s)
        events = self.flows.update(rec)
        self.health.add(rec)
        for kind, f, r in events:
            self._event(kind, f, r, rec.ts)
        if self.keep_packets:
            self.ring[rec.id] = rec
            if len(self.ring) > self.RING:
                self.ring.popitem(last=False)
            if rec.flow_id is not None and self._flow_wants_packet(rec):
                self.out_packets.append(rec.to_dict())
            self.ticker.append(rec)

    def _flow_wants_packet(self, rec):
        # FlowTable only stores the first N packet ids per flow; send exactly those headers
        for fl in (self.flows.dirty.get(rec.flow_id),):
            if fl is not None and fl.packet_ids and fl.packet_ids[-1] == rec.id:
                return True
        return False

    def advance(self, now):
        for s in self.rates.advance(now):
            self._close_second(s)

    def finish(self, drain=70.0):
        """End of a recording: let time run on so windows empty and alerts clear.
        The empty cool-down seconds are not reported as traffic."""
        self._draining = True
        if self.last_ts is not None and drain:
            self.advance(self.last_ts + drain)
        for s in self.rates.flush():
            self._close_second(s)

    # ---------------- internals ----------------
    def _event(self, kind, f, r, ts):
        src, dst, port = f.a, f.b, f.bp
        if kind == "attempt":
            ids = [r.id] if r is not None else []
            reason = None
        else:
            ids = list(f.syn_ids[:3]) + ([r.id] if r is not None else [])
            if f.proto == "UDP" and f.packet_ids:
                ids = f.packet_ids[:2] + ([r.id] if r is not None else [])
            reason = f.fail_reason
        for s in self.rates.add_event(kind, src, ts, ids, port):
            self._close_second(s)
        if self.rules:
            self.rules.on_event(kind, ts, src, dst, port, ids, reason)

    def _close_second(self, s):
        end = s.sec + 1.0
        for kind, f, r in self.flows.tick(end):
            self._event(kind, f, r, end)
        if self.rules:
            self.rules.on_second(s)
        if self.stat:
            self.stat.on_second(s)
        h = self.health.on_second(s.sec)
        if h and not (getattr(self, "_draining", False) and h["start"] > (self.last_ts or 0)):
            self.out_health.append(h)
        if not (getattr(self, "_draining", False) and s.sec > (self.last_ts or 0)):
            self.out_seconds.append(s.to_dict())

    # ---------------- output ----------------
    @property
    def alerts(self):
        return self.book.all

    def take_batch(self):
        alerts = self.book.take_changed()
        evidence = []
        for a in alerts:
            for pid in a.evidence_ids:
                if pid not in self.sent_evidence:
                    rec = self.ring.get(pid)
                    if rec is not None:
                        evidence.append(rec.to_dict(with_raw=True))
                    self.sent_evidence.add(pid)
        flows = [f.to_dict() for f in self.flows.take_dirty()]
        batch = {
            "run_id": self.run_id, "sensor_id": self.sensor_id,
            "seconds": self.out_seconds, "health": self.out_health, "packets": self.out_packets,
            "flows": flows, "alerts": [a.to_dict() for a in alerts], "evidence": evidence,
            "ticker": [r.to_dict() for r in self.ticker],
            "stats": {"active_flows": self.flows.active_count, "total_packets": self.total_packets,
                      "total_bytes": self.total_bytes, "first_ts": self.first_ts, "last_ts": self.last_ts,
                      "stat_learning": bool(self.stat and self.stat.learning)},
        }
        self.out_seconds, self.out_health, self.out_packets = [], [], []
        self.ticker.clear()
        return batch
