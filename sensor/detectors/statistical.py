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

Traffic counts are heavy-tailed: most seconds are quiet, a page load briefly opens many
connections. A bell curve fitted to the raw numbers puts "3 sigma" far too low. By default
we therefore compute the statistics on log(1 + x) (transform = "log"); the explanation
converts the limit back into normal units ("normal is up to 19 attempts per 5 s").
"""
import json
import math
from collections import defaultdict, deque

from .alert import Alert

FEATURES = ("attempts", "failures", "bytes")
UNITS = {"attempts": "attempts", "failures": "failures", "bytes": "bytes"}


def forward(x, transform):
    return math.log1p(x) if transform == "log" else float(x)


def inverse(y, transform):
    return math.expm1(y) if transform == "log" else y


class Baseline:
    def __init__(self, stats=None, samples=0, source="", transform="log", hosts=None):
        self.stats = stats or {}          # feature -> {"mean": m, "std": s} in transformed units (whole network)
        self.samples = samples
        self.source = source
        self.transform = transform
        self.hosts = hosts or {}          # host -> {"n": samples, feature -> {"mean", "std"}}

    def to_dict(self):
        return {"stats": self.stats, "samples": self.samples, "source": self.source, "transform": self.transform,
                "hosts": self.hosts}

    @classmethod
    def from_dict(cls, d):
        return cls(d["stats"], d.get("samples", 0), d.get("source", ""), d.get("transform", "linear"),
                   d.get("hosts", {}))

    @classmethod
    def from_accumulators(cls, pop, hosts, source, transform, min_host_samples):
        stats = {f: {"mean": w.mean, "std": w.std} for f, w in pop.items()}
        per = {}
        for h, accs in hosts.items():
            n = accs["bytes"].n
            if n >= min_host_samples:
                per[h] = {"n": n} | {f: {"mean": w.mean, "std": w.std} for f, w in accs.items()}
        return cls(stats, pop["bytes"].n, source, transform, per)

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


def merge(accs):
    """Combine Welford accumulators (e.g. from several training runs) with the parallel formula."""
    out = Welford()
    for a in accs:
        if a.n == 0:
            continue
        n = out.n + a.n
        d = a.mean - out.mean
        out.m2 = out.m2 + a.m2 + d * d * out.n * a.n / n
        out.mean = out.mean + d * a.n / n
        out.n = n
    return out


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
        self.host_acc = defaultdict(lambda: {f: Welford() for f in FEATURES})
        self.hist = defaultdict(lambda: deque(maxlen=max(1, self.sc.window)))   # src -> per-second tuples
        self.series = defaultdict(lambda: deque(maxlen=240))
        self.idle = defaultdict(int)

    @property
    def transform(self):
        return self.baseline.transform if self.baseline is not None else self.sc.transform

    def floor(self, feat):
        if self.transform == "log":
            return self.sc.std_floor_log
        return {"attempts": self.sc.std_floor_attempts, "failures": self.sc.std_floor_failures,
                "bytes": self.sc.std_floor_bytes}[feat]

    def finish_learning(self, source="live"):
        self.baseline = Baseline.from_accumulators(self.acc, self.host_acc, source, self.sc.transform,
                                                   self.sc.min_host_samples)
        self.learning = False
        return self.baseline

    def stats_for(self, src, feat):
        """The 'normal' to compare against: this host's own, or the whole network's."""
        if self.sc.per_host:
            h = self.baseline.hosts.get(src)
            if h is not None:
                return h[feat], "host", h["n"]
        return self.baseline.stats[feat], "network", self.baseline.samples

    def z(self, feat, value, src=None):
        st = self.stats_for(src, feat)[0]
        return (forward(value, self.transform) - st["mean"]) / max(st["std"], self.floor(feat))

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
                    x = forward(v, self.transform)
                    self.acc[feat].add(x)
                    self.host_acc[src][feat].add(x)
                continue

            for i, feat in enumerate(FEATURES):
                v = vals[feat]
                z = self.z(feat, v, src)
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
        st, scope, n = self.stats_for(src, feat)
        tf = self.transform
        std_used = max(st["std"], self.floor(feat))
        threshold = inverse(st["mean"] + self.sc.k * std_used, tf)     # the limit in normal units
        typical = inverse(st["mean"], tf)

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

        def show(x):
            return f"{x/1e6:.2f} MB" if feat == "bytes" else f"{x:.1f} {unit}"
        scale = "on a log(1+x) scale" if tf == "log" else "on the raw values"
        who = (f"this host's own normal (learned from {n} of its seconds of clean traffic)" if scope == "host" else
               f"the whole network's normal (host not seen in training; {n} host-seconds of clean traffic)")
        a.explanation = (f"{src}: {show(v)} in the last {self.sc.window} s. Compared with {who}: typically about "
                         f"{show(typical)}, and the normal range ends at {show(threshold)} "
                         f"(mean + {self.sc.k:g} standard deviations {scale}). z = {z:.1f} > {self.sc.k:g}.")
        a.details = {"z": round(z, 2), "mean": st["mean"], "std": std_used, "k": self.sc.k, "feature": feat,
                     "transform": tf, "typical": typical, "limit": threshold, "baseline_scope": scope}
        idx = {"attempts": 4, "failures": 5, "bytes": 6}[feat]
        for x in dq:
            a.add_evidence(x[idx], self.cfg.evidence_cap)
        if new:
            a.series = [list(p) for p in self.series[(src, feat)] if p[0] >= int(a.first_ts) - 30]
        else:
            a.series.append([sec, v])
        self.book.touch(a)
