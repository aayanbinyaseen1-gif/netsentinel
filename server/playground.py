"""Threshold playground: re-analyse a labelled recording with custom limits.

The dashboard sends new limits; we run the same Engine in-process on the cached,
already-parsed packets (fast) and compare the alerts with the ground truth.
"""
import json
import os
from dataclasses import replace

from evaluation import metrics as M
from sensor.config import SensorConfig
from sensor.detectors.statistical import Baseline
from sensor.offline import analyze, load_records

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORDINGS = os.path.realpath(os.path.join(ROOT, "recordings"))


def run_playground(b):
    rel = b.get("recording", "")
    path = os.path.realpath(os.path.join(ROOT, rel))
    if not path.startswith(RECORDINGS) or not os.path.exists(path):
        raise FileNotFoundError("unknown recording")
    cfg = SensorConfig()
    r = b.get("rules", {})
    cfg = replace(cfg, rules=replace(cfg.rules, **{k: type(getattr(cfg.rules, k))(v) for k, v in r.items()
                                                   if hasattr(cfg.rules, k)}))
    if "k" in b:
        cfg = replace(cfg, stat=replace(cfg.stat, k=float(b["k"])))
    bpath = os.path.join(ROOT, "results", "baseline.json")
    baseline = Baseline.load(bpath) if os.path.exists(bpath) else None
    dets = ("rule", "statistical") if baseline else ("rule",)
    e = analyze(load_records(path), cfg, baseline=baseline, detectors=dets, track_hosts=True)
    alerts = [a.to_dict() for a in e.alerts]
    lpath = os.path.splitext(path)[0] + ".json"
    labels = json.load(open(lpath)) if os.path.exists(lpath) else {"incidents": []}
    res = {}
    for det in dets + ("combined",):
        res[det] = M.evaluate_run(alerts, labels, e.host_windows, det)
    t0 = e.first_ts or 0
    return {
        "recording": rel, "start": t0, "end": e.last_ts, "config": cfg.to_dict(),
        "incidents": labels.get("incidents", []), "benign_notes": labels.get("benign_notes", []),
        "alerts": [{k: a[k] for k in ("id", "detector", "type", "title", "src", "detected_ts", "cleared_ts", "first_ts",
                                       "peak", "limit", "explanation", "severity")} for a in alerts],
        "results": res,
    }
