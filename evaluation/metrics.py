"""Compare alerts with the ground truth (what we really sent).

Definitions (also in docs/EXPERIMENTS.md):

  match          an alert matches an incident when it has the same source address and
                 fired between the incident's first packet and 5 s after its last packet
  detection rate incidents with at least one matching alert / all incidents
  false positive an alert that matches no incident
  FPR            benign (host, 10-s window) units in which an alert fired / all benign units.
                 A unit is benign unless it is the attacker during the attack (+5 s)
  normal-run FPR normal runs (no attack) that raised any alert / normal runs
  alert delay    first matching alert's detection time - incident's first packet
  alert decay    when the last matching alert cleared - incident's last packet
                 (our interpretation of "how long after the end did the alert clear")
"""
import statistics

GRACE = 5.0
WINDOW = 10


def matches(alert, inc, grace=GRACE):
    return alert["src"] == inc["src"] and inc["start"] <= alert["detected_ts"] <= inc["end"] + grace


def evaluate_run(alerts, labels, host_windows, detector):
    """alerts: list of alert dicts. Returns per-run metrics for one detector.
    detector "combined" uses the alerts of both detectors together (an alert from either counts)."""
    alerts = [a for a in alerts if detector == "combined" or a["detector"] == detector]
    incidents = labels.get("incidents", [])
    inc_results = []
    matched_ids = set()
    for inc in incidents:
        m = [a for a in alerts if matches(a, inc)]
        matched_ids.update(a["id"] for a in m)
        res = {"type": inc["type"], "level": inc.get("level"), "detected": bool(m),
               "alert_types": sorted({a["type"] for a in m})}
        if m:
            res["delay"] = min(a["detected_ts"] for a in m) - inc["start"]
            cleared = [a["cleared_ts"] for a in m]
            res["decay"] = (max(cleared) - inc["end"]) if all(c is not None for c in cleared) else None
        inc_results.append(res)
    false_alerts = [a for a in alerts if a["id"] not in matched_ids]

    # window-level false positive rate
    def malicious(host, w):
        lo, hi = w * WINDOW, (w + 1) * WINDOW
        return any(inc["src"] == host and inc["start"] < hi and inc["end"] + GRACE >= lo for inc in incidents)

    fired = {(a["src"], int(a["detected_ts"]) // WINDOW) for a in alerts}
    benign = [hw for hw in host_windows if not malicious(*hw)]
    fp_units = [hw for hw in benign if hw in fired]
    return {
        "incidents": inc_results, "false_alerts": [summarise(a) for a in false_alerts],
        "benign_units": len(benign), "fp_units": len(fp_units),
        "alerts": len(alerts),
    }


def summarise(a):
    return {"type": a["type"], "src": a["src"], "detected_ts": a["detected_ts"], "explanation": a["explanation"]}


def aggregate(per_run, detector, duration_by_run):
    """Combine per-run results for one detector into the headline numbers."""
    incs = [i for r in per_run.values() for i in r["incidents"]]
    by = {}
    for i in incs:
        for key in (i["type"], f"{i['type']}/{i['level']}", "all"):
            by.setdefault(key, []).append(i)
    detection = {k: sum(x["detected"] for x in v) / len(v) for k, v in by.items()}
    delays = {k: [x["delay"] for x in v if x.get("delay") is not None] for k, v in by.items()}
    decays = {k: [x["decay"] for x in v if x.get("decay") is not None] for k, v in by.items()}
    benign = sum(r["benign_units"] for r in per_run.values())
    fp = sum(r["fp_units"] for r in per_run.values())
    normal_runs = [n for n in per_run if n.startswith("normal_")]
    normal_fp_runs = [n for n in normal_runs if per_run[n]["alerts"] > 0]
    false_alerts = sum(len(r["false_alerts"]) for r in per_run.values())
    hours = sum(duration_by_run.values()) / 3600
    return {
        "detector": detector,
        "detection_rate": detection,
        "detected": {k: sum(x["detected"] for x in v) for k, v in by.items()},
        "incidents": {k: len(v) for k, v in by.items()},
        "delay_mean": {k: statistics.fmean(v) for k, v in delays.items() if v},
        "delay_median": {k: statistics.median(v) for k, v in delays.items() if v},
        "decay_mean": {k: statistics.fmean(v) for k, v in decays.items() if v},
        "fpr": fp / benign if benign else 0.0,
        "fp_units": fp, "benign_units": benign,
        "normal_run_fpr": len(normal_fp_runs) / len(normal_runs) if normal_runs else 0.0,
        "normal_runs_with_alerts": normal_fp_runs,
        "false_alerts": false_alerts,
        "false_alerts_per_hour": false_alerts / hours if hours else 0.0,
    }


def confusion(pairs, labels):
    """pairs: list of (true, predicted). Returns matrix dict and accuracy."""
    m = {t: {p: 0 for p in labels} for t in labels}
    for t, p in pairs:
        m.setdefault(t, {q: 0 for q in labels})
        m[t][p] = m[t].get(p, 0) + 1
    correct = sum(1 for t, p in pairs if t == p)
    return {"matrix": m, "accuracy": correct / len(pairs) if pairs else 0.0, "n": len(pairs)}


def paired_delays(rule_runs, stat_runs):
    """Alert delay compared fairly: only incidents that BOTH detectors caught.
    (Averaging each detector over its own catches would favour the one that skips hard cases.)"""
    out = {}
    for name, rr in rule_runs.items():
        for ri, si in zip(rr["incidents"], stat_runs[name]["incidents"]):
            if ri["detected"] and si["detected"]:
                for key in (ri["type"], "all"):
                    out.setdefault(key, {"rule": [], "statistical": []})
                    out[key]["rule"].append(ri["delay"])
                    out[key]["statistical"].append(si["delay"])
    return {k: {"n": len(v["rule"]),
                "rule_median": statistics.median(v["rule"]), "statistical_median": statistics.median(v["statistical"]),
                "rule_mean": statistics.fmean(v["rule"]), "statistical_mean": statistics.fmean(v["statistical"])}
            for k, v in out.items()}
