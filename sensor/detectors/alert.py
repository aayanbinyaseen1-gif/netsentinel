"""The Alert object shared by every detector, and a helper that manages alert lifecycles.

One incident gives one alert. While the suspicious behaviour continues, the same alert
is updated (count, evidence, graph). When the condition goes away the alert is cleared.
If it comes back within `reopen_gap` seconds, the same alert re-opens instead of a new one.
"""
import itertools
import uuid

TITLES = {
    "connection_burst": "Connection burst",
    "failed_connections": "Repeated failed connections",
    "high_volume": "High traffic volume",
    "stat_attempts": "Unusual number of connection attempts",
    "stat_failures": "Unusual number of failed connections",
    "stat_bytes": "Unusual amount of data sent",
}


class Alert:
    def __init__(self, run_id, detector, atype, src, first_ts, detected_ts, limit, unit, severity):
        self.id = f"A-{uuid.uuid4().hex[:8]}"
        self.run_id = run_id
        self.detector = detector          # "rule" or "statistical"
        self.type = atype
        self.title = TITLES.get(atype, atype)
        self.src = src
        self.first_ts = first_ts          # first suspicious packet we have evidence for
        self.detected_ts = detected_ts    # when the alert fired
        self.last_ts = detected_ts
        self.cleared_ts = None
        self.limit = limit
        self.unit = unit
        self.observed = 0                 # current value
        self.peak = 0                     # highest value seen
        self.severity = severity
        self.explanation = ""
        self.details = {}
        self.series = []                  # [[sec, value], ...] for the "why" graph
        self.evidence_ids = []
        self._evidence_set = set()
        self.version = 0

    @property
    def active(self):
        return self.cleared_ts is None

    def add_evidence(self, ids, cap):
        for i in ids:
            if i is not None and i not in self._evidence_set and len(self.evidence_ids) < cap:
                self._evidence_set.add(i)
                self.evidence_ids.append(i)

    def to_dict(self):
        return {
            "id": self.id, "run_id": self.run_id, "detector": self.detector, "type": self.type, "title": self.title,
            "src": self.src, "first_ts": self.first_ts, "detected_ts": self.detected_ts, "last_ts": self.last_ts,
            "cleared_ts": self.cleared_ts, "limit": self.limit, "unit": self.unit, "observed": self.observed,
            "peak": self.peak, "severity": self.severity, "explanation": self.explanation, "details": self.details,
            "series": self.series[-600:], "evidence_ids": list(self.evidence_ids), "active": self.active,
            "version": self.version,
        }


class AlertBook:
    """Keeps at most one open alert per (detector, type, source)."""

    def __init__(self, run_id, cfg):
        self.run_id = run_id
        self.cfg = cfg
        self.open = {}       # key -> Alert
        self.recent = {}     # key -> cleared Alert (for re-open)
        self.all = []
        self.changed = {}

    def get_or_create(self, key, factory, now):
        a = self.open.get(key)
        if a:
            return a, False
        old = self.recent.get(key)
        if old and now - old.cleared_ts <= self.cfg.reopen_gap:
            old.cleared_ts = None
            self.open[key] = old
            del self.recent[key]
            return old, False
        a = factory()
        self.open[key] = a
        self.all.append(a)
        return a, True

    def touch(self, a):
        a.version += 1
        self.changed[a.id] = a

    def clear(self, key, now):
        a = self.open.pop(key, None)
        if a:
            a.cleared_ts = now
            self.recent[key] = a
            self.touch(a)
        return a

    def take_changed(self):
        c, self.changed = self.changed, {}
        return list(c.values())
