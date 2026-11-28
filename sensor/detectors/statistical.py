"""Statistical anomaly detector (the advanced extension).

Instead of fixed limits it first LEARNS what normal looks like from clean traffic:
for every active host and every second it records three features, each summed over
the last `window` seconds:

    attempts  connection attempts started by the host
    failures  failed connection attempts
    bytes     bytes sent by the host

Training stores the mean and standard deviation of each feature. Afterwards a value is
flagged when its z-score  z = (value - mean) / std  is above k (default 3, i.e. more than
3 standard deviations above normal). Standard deviations are floored so that a feature
which was always zero in training does not make every single event "infinitely unusual".
"""
import json
import math
from collections import defaultdict, deque

from .alert import Alert

FEATURES = ("attempts", "failures", "bytes")
UNITS = {"attempts": "attempts", "failures": "failures", "bytes": "bytes"}


class Baseline:
    def __init__(self, stats=None, samples=0, source=""):
        self.stats = stats or {}          # feature -> {"mean": m, "std": s}
        self.samples = samples
        self.source = source

    def to_dict(self):
        return {"stats": self.stats, "samples": self.samples, "source": self.source}

    @classmethod
    def from_dict(cls, d):
        return cls(d["stats"], d.get("samples", 0), d.get("source", ""))

    def save(self, path):
        with open(path, "w") as f:
            json.dump(self.to_dict(), f, indent=2)

    @classmethod
    def load(cls, path):
        with open(path) as f:
            return cls.from_dict(json.load(f))


class Welford:
    """Running mean / variance without storing every sample."""

    def __init__(self):
        self.n, self.mean, self.m2 = 0, 0.0, 0.0

    def add(self, x):
        self.n += 1
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)

    @property
    def std(self):
        return math.sqrt(self.m2 / (self.n - 1)) if self.n > 1 else 0.0


class StatisticalDetector:
    name = "statistical"

    def __init__(self, cfg, book, baseline=None, learn_seconds=0):
        self.cfg = cfg
        self.sc = cfg.stat
        self.book = book
        self.baseline = baseline
        self.learn_left = learn_seconds if baseline is None else 0
        self.learning = baseline is None
        self.acc = {f: Welford() for f in FEATURES}
        self.hist = defaultdict(lambda: deque(maxlen=max(1, self.sc.window)))   # src -> per-second tuples
        self.series = defaultdict(lambda: deque(maxlen=240))
        self.idle = defaultdict(int)

    def floor(self, feat):
        return {"attempts": self.sc.std_floor_attempts, "failures": self.sc.std_floor_failures,
                "bytes": self.sc.std_floor_bytes}[feat]

    def finish_learning(self, source="live"):
        stats = {f: {"mean": w.mean, "std": w.std} for f, w in self.acc.items()}
        self.baseline = Baseline(stats, self.acc["bytes"].n, source)
        self.learning = False
        return self.baseline

    def z(self, feat, value):
        st = self.baseline.stats[feat]
        return (value - st["mean"]) / max(st["std"], self.floor(feat))

    def on_second(self, sample):
        sec = sample.sec
        end = sec + 1.0
        srcs = set(sample.hosts) | set(self.hist)
        for src in srcs:
            h = sample.hosts.get(src)
            dq = self.hist[src]
            if h is not None:
                dq.append((sec, h.attempts, h.failures, h.bytes, h.attempt_ids, h.failure_ids, h.sample_ids))
                self.idle[src] = 0
            else:
                dq.append((sec, 0, 0, 0, [], [], []))
                self.idle[src] += 1
            if self.idle[src] >= self.sc.window:
                # host quiet for a whole window: close its alerts and forget it
                for feat in FEATURES:
                    key = ("statistical", "stat_" + feat, src)
                    if key in self.book.open:
                        self.book.clear(key, end)
                del self.hist[src]
                del self.idle[src]
                continue
            vals = {"attempts": sum(x[1] for x in dq), "failures": sum(x[2] for x in dq), "bytes": sum(x[3] for x in dq)}

            if self.learning:
                for feat, v in vals.items():
                    self.acc[feat].add(v)
                continue

            for i, feat in enumerate(FEATURES):
                v = vals[feat]
                z = self.z(feat, v)
                self.series[(src, feat)].append([sec, v])
                key = ("statistical", "stat_" + feat, src)
                if z > self.sc.k:
                    self._raise(key, feat, src, sec, end, v, z, dq)
                else:
                    a = self.book.open.get(key)
                    if a:
                        a.series.append([sec, v])
                        a.observed = v
                        a.details["z"] = round(z, 2)
                        self.book.clear(key, end)

        if self.learning and self.learn_left:
            self.learn_left -= 1
            if self.learn_left <= 0:
                self.finish_learning()

    def _raise(self, key, feat, src, sec, end, v, z, dq):
        st = self.baseline.stats[feat]
        std_used = max(st["std"], self.floor(feat))
        threshold = st["mean"] + self.sc.k * std_used

        def make():
            first = next((x[0] for x in dq if x[{"attempts": 1, "failures": 2, "bytes": 3}[feat]] > 0), sec)
            return Alert(self.book.run_id, "statistical", "stat_" + feat, src, float(first), end, round(threshold, 2),
                         UNITS[feat] + f" / {self.sc.window} s", "medium")
        a, new = self.book.get_or_create(key, make, end)
        a.observed = v
        a.peak = max(a.peak, v)
        a.last_ts = end
        if z > 2 * self.sc.k:
            a.severity = "high"
        unit = UNITS[feat]
        if feat == "bytes":
            vt, mt, stt = f"{v/1e6:.2f} MB", f"{st['mean']/1e6:.3f} MB", f"{std_used/1e6:.3f} MB"
        else:
            vt, mt, stt = f"{v:.0f} {unit}", f"{st['mean']:.2f}", f"{std_used:.2f}"
        a.explanation = (f"{src}: {vt} in the last {self.sc.window} s. Normal traffic averages {mt} ± {stt} "
                         f"(learned from {self.baseline.samples} host-seconds of clean traffic). "
                         f"z = {z:.1f}, which is above the limit z > {self.sc.k:g}.")
        a.details = {"z": round(z, 2), "mean": st["mean"], "std": std_used, "k": self.sc.k, "feature": feat}
        idx = {"attempts": 4, "failures": 5, "bytes": 6}[feat]
        for x in dq:
            a.add_evidence(x[idx], self.cfg.evidence_cap)
        if new:
            a.series = [list(p) for p in self.series[(src, feat)] if p[0] >= int(a.first_ts) - 30]
        else:
            a.series.append([sec, v])
        self.book.touch(a)
