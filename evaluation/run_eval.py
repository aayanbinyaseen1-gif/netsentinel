"""Run the full evaluation on the labelled synthetic lab.

  1. learn the statistical baseline from the TRAINING runs only (clean traffic)
  2. analyse every TEST run with both detectors and compare with the ground truth
  3. sweep the limits (rule scale factor, statistical k) for a ROC-style comparison
  4. check the network-health diagnosis on the health runs
  5. save results/evaluation.json (read by the dashboard) and results/summary.csv

Usage:  python -m evaluation.run_eval            (generates recordings if missing)
        python -m evaluation.run_eval --quick    (skip the sweep)
"""
import argparse
import csv
import json
import os
import time
from dataclasses import replace

from lab import synth
from sensor.config import SensorConfig
from sensor.detectors.statistical import Baseline, FEATURES, merge
from sensor.offline import analyze, load_records
from . import metrics as M

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REC = os.path.join(ROOT, "recordings", "synthetic")
RES = os.path.join(ROOT, "results")
HEALTH_LABELS = ["Healthy", "Bandwidth limit", "High delay", "Random loss", "Congestion", "Unclear"]


def ensure_recordings():
    if not os.path.exists(os.path.join(REC, "manifest.json")):
        print("Generating synthetic recordings ...")
        os.makedirs(REC, exist_ok=True)
        manifest = []
        for run in synth.plan():
            lab = synth.build(run, REC)
            manifest.append(run | {"packets": lab["packets"]})
        with open(os.path.join(REC, "manifest.json"), "w") as f:
            json.dump(manifest, f, indent=2)
    with open(os.path.join(REC, "manifest.json")) as f:
        return json.load(f)


def labels_of(name):
    with open(os.path.join(REC, name + ".json")) as f:
        return json.load(f)


def train_baseline(train_runs, cfg):
    """Learn 'normal' from clean training runs only (never from the runs we test on)."""
    pop = {f: [] for f in FEATURES}
    hosts = {}
    for run in train_runs:
        e = analyze(load_records(os.path.join(REC, run["name"] + ".pcap")), cfg, detectors=("statistical",))
        for f in FEATURES:
            pop[f].append(e.stat.acc[f])
        for h, accs in e.stat.host_acc.items():
            for f in FEATURES:
                hosts.setdefault(h, {g: [] for g in FEATURES})[f].append(accs[f])
    pop_m = {f: merge(v) for f, v in pop.items()}
    host_m = {h: {f: merge(v) for f, v in d.items()} for h, d in hosts.items()}
    return Baseline.from_accumulators(pop_m, host_m, f"{len(train_runs)} clean synthetic training runs",
                                      cfg.stat.transform, cfg.stat.min_host_samples)


def run_detection(test_runs, records, cfg, baseline):
    per = {"rule": {}, "statistical": {}, "combined": {}}
    alerts_by_run = {}
    for run in test_runs:
        name = run["name"]
        e = analyze(records[name], cfg, baseline=baseline, track_hosts=True)
        alerts = [a.to_dict() for a in e.alerts]
        alerts_by_run[name] = alerts
        lab = labels_of(name)
        for det in per:
            per[det][name] = M.evaluate_run(alerts, lab, e.host_windows, det)
    return per, alerts_by_run


def sweep(test_runs, records, base_cfg, baseline, durations):
    pts = {"rule": [], "statistical": []}
    for f in (0.25, 0.4, 0.6, 0.8, 1.0, 1.5, 2.0, 3.0, 5.0):
        rc = base_cfg.rules
        cfg = replace(base_cfg, rules=replace(rc, burst_limit=max(1, round(rc.burst_limit * f)),
                                              fail_limit=max(1, round(rc.fail_limit * f)),
                                              volume_limit=rc.volume_limit * f))
        per = {}
        for run in test_runs:
            e = analyze(records[run["name"]], cfg, detectors=("rule",), track_hosts=True)
            per[run["name"]] = M.evaluate_run([a.to_dict() for a in e.alerts], labels_of(run["name"]), e.host_windows, "rule")
        agg = M.aggregate(per, "rule", durations)
        pts["rule"].append({"param": f, "label": f"limits ×{f:g}", "detection": agg["detection_rate"]["all"],
                            "fpr": agg["fpr"], "false_alerts_per_hour": agg["false_alerts_per_hour"]})
    for k in (1.0, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0, 12.0, 20.0):
        cfg = replace(base_cfg, stat=replace(base_cfg.stat, k=k))
        per = {}
        for run in test_runs:
            e = analyze(records[run["name"]], cfg, baseline=baseline, detectors=("statistical",), track_hosts=True)
            per[run["name"]] = M.evaluate_run([a.to_dict() for a in e.alerts], labels_of(run["name"]), e.host_windows,
                                              "statistical")
        agg = M.aggregate(per, "statistical", durations)
        pts["statistical"].append({"param": k, "label": f"k = {k:g}", "detection": agg["detection_rate"]["all"],
                                   "fpr": agg["fpr"], "false_alerts_per_hour": agg["false_alerts_per_hour"]})
    return pts


def health_eval(health_runs, cfg):
    pairs, windows = [], []
    for run in health_runs:
        lab = labels_of(run["name"])
        e = analyze(load_records(os.path.join(REC, run["name"] + ".pcap")), cfg, detectors=())
        h = lab["health"]
        for s in e.health.samples:
            # judge only windows that lie fully inside the transfer
            if s["start"] >= h["start"] and s["end"] <= h["end"]:
                pairs.append((h["condition"], s["diagnosis"]))
                windows.append({"run": run["name"], "truth": h["condition"]} | s)
    return M.confusion(pairs, HEALTH_LABELS), windows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="skip the threshold sweep")
    a = ap.parse_args()
    t0 = time.time()
    manifest = ensure_recordings()
    cfg = SensorConfig()
    train = [r for r in manifest if r["set"] == "train"]
    test = [r for r in manifest if r["set"] == "test"]
    health = [r for r in manifest if r["set"] == "health"]

    print(f"Learning baseline from {len(train)} training runs ...")
    baseline = train_baseline(train, cfg)
    os.makedirs(RES, exist_ok=True)
    baseline.save(os.path.join(RES, "baseline.json"))
    for f, st in baseline.stats.items():
        print(f"   {f:<9} mean {st['mean']:>12.2f}   std {st['std']:>12.2f}")

    print(f"Parsing {len(test)} test runs ...")
    records = {r["name"]: load_records(os.path.join(REC, r["name"] + ".pcap")) for r in test}
    durations = {r["name"]: labels_of(r["name"])["duration"] for r in test}

    print("Running both detectors ...")
    per, alerts_by_run = run_detection(test, records, cfg, baseline)
    agg = {det: M.aggregate(per[det], det, durations) for det in per}
    paired = M.paired_delays(per["rule"], per["statistical"])

    pts = None if a.quick else (print("Sweeping limits ...") or sweep(test, records, cfg, baseline, durations))

    print("Checking network health diagnosis ...")
    conf, hwin = health_eval(health, cfg)

    out = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"), "config": cfg.to_dict(), "baseline": baseline.to_dict(),
        "summary": agg, "paired_delay": paired, "per_run": per, "sweep": pts, "health": {"confusion": conf, "windows": hwin},
        "runs": [{"name": r["name"], "kind": r["kind"], "attack": r.get("attack"), "level": r.get("level"),
                  "incidents": labels_of(r["name"])["incidents"], "start": labels_of(r["name"])["start"],
                  "duration": durations[r["name"]],
                  "benign": [{"start": n["start"], "end": n.get("end", n["start"] + 20)} for n in labels_of(r["name"])["benign_notes"]],
                  "alerts": [M.summarise(x) | {"detector": x["detector"], "cleared_ts": x["cleared_ts"],
                                               "first_ts": x["first_ts"]} for x in alerts_by_run[r["name"]]]}
                 for r in test],
    }
    with open(os.path.join(RES, "evaluation.json"), "w") as f:
        json.dump(out, f, indent=1)
    write_csv(agg)
    print_summary(agg, conf)
    print(f"Done in {time.time() - t0:.1f} s. Results in results/evaluation.json")


def write_csv(agg):
    keys = sorted({k for d in agg.values() for k in d["detection_rate"]})
    with open(os.path.join(RES, "summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["detector", "group", "incidents", "detected", "detection_rate", "delay_mean_s", "decay_mean_s"])
        for det, d in agg.items():
            for k in keys:
                w.writerow([det, k, d["incidents"].get(k, 0), d["detected"].get(k, 0),
                            round(d["detection_rate"].get(k, 0), 3), round(d["delay_mean"].get(k, float("nan")), 2),
                            round(d["decay_mean"].get(k, float("nan")), 2)])
        w.writerow([])
        w.writerow(["detector", "fpr", "fp_units", "benign_units", "normal_run_fpr", "false_alerts_per_hour"])
        for det, d in agg.items():
            w.writerow([det, round(d["fpr"], 4), d["fp_units"], d["benign_units"], round(d["normal_run_fpr"], 3),
                        round(d["false_alerts_per_hour"], 2)])


def print_summary(agg, conf):
    groups = [g for g in ("scan", "burst", "brute", "flood") ]
    print()
    print(f"{'':<14}" + "".join(f"{g:>12}" for g in groups + ["all"]) + f"{'FPR':>9}{'false/h':>9}")
    for det, d in agg.items():
        row = "".join(f"{d['detection_rate'].get(g, 0) * 100:>11.0f}%" for g in groups + ["all"])
        print(f"{det:<14}{row}{d['fpr'] * 100:>8.2f}%{d['false_alerts_per_hour']:>9.1f}")
    for det, d in agg.items():
        print(f"  {det} by level: " + ", ".join(f"{k}={v*100:.0f}%" for k, v in sorted(d["detection_rate"].items()) if "/" in k))
        print(f"  {det} mean delay (s): " + ", ".join(f"{g}={d['delay_mean'][g]:.1f}" for g in groups if g in d["delay_mean"]))
    print(f"Health diagnosis accuracy: {conf['accuracy'] * 100:.0f}% over {conf['n']} windows")


if __name__ == "__main__":
    main()
