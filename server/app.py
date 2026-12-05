"""Central server: receives sensor results, stores them, serves the dashboard.

  python -m server            (http://127.0.0.1:5050)

Sensors POST batches to /api/ingest with an X-API-Key header. The browser reads JSON
APIs and gets live pushes over Server-Sent Events (/stream): one long HTTP response
in which the server writes an event every time new data arrives.
"""
import glob
import io
import json
import math
import os
import queue
import struct
import subprocess
import sys
import threading
import time

from flask import Flask, Response, abort, jsonify, request, send_file, send_from_directory

from lab import net as labnet
from sensor.config import RuleConfig
from .db import DB

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ROOT, "results")
RECORDINGS = os.path.join(ROOT, "recordings")
SEV_WEIGHT = {"high": 40, "medium": 20, "low": 10}


class Broker:
    """Fan-out of live events to every open dashboard tab."""

    def __init__(self):
        self.subs = []
        self.lock = threading.Lock()

    def subscribe(self):
        q = queue.Queue(maxsize=200)
        with self.lock:
            self.subs.append(q)
        return q

    def unsubscribe(self, q):
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)

    def publish(self, event):
        data = json.dumps(event, separators=(",", ":"))
        with self.lock:
            for q in list(self.subs):
                try:
                    q.put_nowait(data)
                except queue.Full:
                    pass


class SensorProcess:
    """Lets the dashboard start/stop a sensor. The sensor is still a separate program
    that reports over HTTP, exactly as when it is started from a terminal."""

    def __init__(self, server_url, key):
        self.server_url = server_url
        self.key = key
        self.proc = None
        self.args = None
        self.log = []
        self.started = None

    def start(self, args):
        self.stop()
        cmd = [sys.executable, "-u", "-m", "sensor", "--server", self.server_url, "--key", self.key] + args
        self.args = args
        self.log = []
        self.started = time.time()
        self.proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        threading.Thread(target=self._read, args=(self.proc,), daemon=True).start()

    def _read(self, proc):
        for line in proc.stdout:
            self.log.append(line.rstrip())
            del self.log[:-200]

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def status(self):
        running = self.proc is not None and self.proc.poll() is None
        return {"running": running, "args": self.args, "log": self.log[-30:], "started": self.started,
                "exit_code": None if self.proc is None or running else self.proc.returncode}


def pcap_bytes(packets):
    """Evidence as a .pcap: raw IP packets (link type 101 'RAW') that Wireshark opens directly."""
    out = io.BytesIO()
    out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    for p in packets:
        if not p.get("raw_hex"):
            continue
        raw = bytes.fromhex(p["raw_hex"])
        sec = int(p["ts"])
        usec = int(round((p["ts"] - sec) * 1e6)) % 1000000
        out.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)) + raw)
    out.seek(0)
    return out


def recording_labels(rel):
    if not rel:
        return None
    path = os.path.join(ROOT, os.path.splitext(rel)[0] + ".json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return None


def create_app(db_path=None, api_key=None, port=5050):
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.json.sort_keys = False
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0   # browser always revalidates CSS/JS, so edits show up at once
    db = DB(db_path or os.path.join(os.path.dirname(__file__), "netsentinel.sqlite"))
    key = api_key or os.environ.get("NS_API_KEY", "lab-secret-key")
    broker = Broker()
    sensor = SensorProcess(f"http://127.0.0.1:{port}", key)
    app.config.update(DB=db, BROKER=broker, SENSOR=sensor)

    def run_or_latest():
        rid = request.args.get("run")
        if rid:
            return rid
        r = db.one("SELECT id FROM runs ORDER BY created DESC LIMIT 1")
        return r["id"] if r else None

    # ---------------- ingest (sensor -> server) ----------------
    @app.post("/api/ingest")
    def ingest():
        if request.headers.get("X-API-Key") != key:
            abort(401)
        b = request.get_json(force=True)
        db.ingest(b)
        if b.get("recording") and db.labels(b["run_id"]) is None:
            lab = recording_labels(b["recording"])
            if lab:
                off = b.get("time_offset", 0) or 0
                for inc in lab.get("incidents", []):
                    inc["start"] += off
                    inc["end"] += off
                db.set_labels(b["run_id"], lab)
        broker.publish({
            "type": "batch", "run_id": b["run_id"], "sensor_id": b.get("sensor_id"), "source": b.get("source"),
            "seconds": b.get("seconds", []), "health": b.get("health", []), "stats": b.get("stats", {}),
            "backlog": b.get("backlog", 0),
            "ticker": b.get("ticker", [])[-25:],
            "alerts": [{k: a[k] for k in ("id", "detector", "type", "title", "src", "severity", "observed", "limit",
                                          "unit", "peak", "active", "detected_ts", "last_ts", "explanation")}
                       for a in b.get("alerts", [])],
            "flows_changed": len(b.get("flows", [])),
        })
        return jsonify(ok=True)

    @app.post("/api/labels")
    def post_labels():
        if request.headers.get("X-API-Key") != key:
            abort(401)
        b = request.get_json(force=True)
        old = db.labels(b["run_id"]) or {"incidents": []}
        old["incidents"].extend(b.get("incidents", []))
        db.set_labels(b["run_id"], old)
        return jsonify(ok=True)

    # ---------------- live stream ----------------
    @app.get("/stream")
    def stream():
        q = broker.subscribe()

        def gen():
            try:
                yield "retry: 2000\n\n"
                while True:
                    try:
                        data = q.get(timeout=15)
                        yield f"data: {data}\n\n"
                    except queue.Empty:
                        yield ": keep-alive\n\n"
            finally:
                broker.unsubscribe(q)
        return Response(gen(), mimetype="text/event-stream",
                        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})

    # ---------------- read APIs ----------------
    @app.get("/api/runs")
    def runs():
        rows = db.q("SELECT * FROM runs ORDER BY created DESC LIMIT 50")
        for r in rows:
            r["alerts"] = db.one("SELECT COUNT(*) n FROM alerts WHERE run_id=?", (r["id"],))["n"]
            r["online"] = time.time() - (r["last_seen"] or 0) < 5
        return jsonify(rows)

    @app.get("/api/overview")
    def overview():
        rid = run_or_latest()
        if not rid:
            return jsonify(run=None)
        run = db.one("SELECT * FROM runs WHERE id=?", (rid,))
        secs = db.q("SELECT sec, pkts, bytes, by_app, top FROM seconds WHERE run_id=? ORDER BY sec DESC LIMIT 300", (rid,))
        secs.reverse()
        for s in secs:
            s["by_app"] = json.loads(s["by_app"])
            s["top"] = json.loads(s["top"])
        mix = {}
        for row in db.q("SELECT by_app FROM seconds WHERE run_id=?", (rid,)):
            for k, v in json.loads(row["by_app"]).items():
                mix[k] = mix.get(k, 0) + v
        talkers = db.q("""SELECT src AS host, SUM(json_extract(data,'$.bytes_out')) AS bytes_out,
                          SUM(json_extract(data,'$.bytes_in')) AS bytes_in, COUNT(*) AS flows,
                          SUM(failed) AS failed FROM flows WHERE run_id=? GROUP BY src
                          ORDER BY bytes_out DESC LIMIT 8""", (rid,))
        counts = db.one("""SELECT COUNT(*) total, SUM(active) open, SUM(severity='high') high,
                           SUM(detector='rule') rule, SUM(detector='statistical') stat FROM alerts WHERE run_id=?""", (rid,))
        health = [json.loads(h["data"]) for h in db.q("SELECT data FROM health WHERE run_id=? ORDER BY start DESC LIMIT 60", (rid,))]
        health.reverse()
        flows = db.one("SELECT COUNT(*) n, SUM(failed) failed FROM flows WHERE run_id=?", (rid,))
        recent = [json.loads(r["data"]) for r in db.q(
            "SELECT data FROM alerts WHERE run_id=? ORDER BY detected_ts DESC LIMIT 6", (rid,))]
        for a in recent:
            a.pop("series", None)
            a.pop("evidence_ids", None)
        return jsonify(run=run, seconds=secs, protocol_mix=mix, talkers=talkers, alert_counts=counts,
                       health=health, flows=flows, recent_alerts=recent, risk=risk_scores(rid, run),
                       volume_limit=RuleConfig().volume_limit,
                       online=time.time() - (run["last_seen"] or 0) < 5)

    def risk_scores(rid, run):
        """Per-host risk: each alert adds points that fade with a 2-minute half-life."""
        now = (run or {}).get("last_ts") or time.time()
        scores = {}
        for a in db.q("SELECT src, severity, detector, last_ts, active FROM alerts WHERE run_id=?", (rid,)):
            age = max(0.0, now - (a["last_ts"] or now)) if not a["active"] else 0.0
            pts = SEV_WEIGHT.get(a["severity"], 10) * (1.0 if a["detector"] == "rule" else 0.75) * math.pow(0.5, age / 120)
            scores[a["src"]] = scores.get(a["src"], 0) + pts
        out = [{"host": h, "score": round(min(100.0, s), 1)} for h, s in scores.items() if s >= 0.5]
        return sorted(out, key=lambda x: -x["score"])[:8]

    @app.get("/api/flows")
    def flows():
        rid = run_or_latest()
        qtext = (request.args.get("q") or "").strip()
        state = request.args.get("state")
        sort = request.args.get("sort", "bytes")
        order = {"bytes": "bytes DESC", "pkts": "pkts DESC", "start": "start DESC", "last": "last DESC",
                 "duration": "(last-start) DESC"}.get(sort, "bytes DESC")
        where, args = ["run_id=?"], [rid]
        if qtext:
            like = f"%{qtext}%"
            where.append("(src LIKE ? OR dst LIKE ? OR app LIKE ? OR CAST(dport AS TEXT)=? OR CAST(sport AS TEXT)=? OR state LIKE ?)")
            args += [like, like, like, qtext, qtext, like]
        if state == "failed":
            where.append("failed=1")
        elif state:
            where.append("state=?")
            args.append(state)
        limit = min(int(request.args.get("limit", 300)), 2000)
        rows = db.q(f"SELECT data FROM flows WHERE {' AND '.join(where)} ORDER BY {order} LIMIT {limit}", args)
        total = db.one(f"SELECT COUNT(*) n FROM flows WHERE {' AND '.join(where)}", args)["n"]
        return jsonify(total=total, flows=[json.loads(r["data"]) for r in rows])

    @app.get("/api/flows/<path:fid>/packets")
    def flow_packets(fid):
        rid = run_or_latest()
        rows = db.q("SELECT data, raw_hex IS NOT NULL AS has_raw FROM packets WHERE run_id=? AND flow_id=? ORDER BY id",
                    (rid, fid))
        return jsonify([json.loads(r["data"]) | {"evidence": bool(r["has_raw"])} for r in rows])

    @app.get("/api/alerts")
    def alerts():
        rid = run_or_latest()
        det = request.args.get("detector")
        sql, args = "SELECT data FROM alerts WHERE run_id=?", [rid]
        if det:
            sql += " AND detector=?"
            args.append(det)
        rows = [json.loads(r["data"]) for r in db.q(sql + " ORDER BY detected_ts DESC", args)]
        fb = {r["alert_id"]: r["verdict"] for r in db.q("SELECT alert_id, verdict FROM feedback WHERE run_id=?", (rid,))}
        for a in rows:
            a["evidence_count"] = len(a.pop("evidence_ids", []))
            a.pop("series", None)
            a["feedback"] = fb.get(a["id"])
        return jsonify(rows)

    def get_alert(aid):
        r = db.one("SELECT run_id, data FROM alerts WHERE id=?", (aid,))
        if not r:
            abort(404)
        return r["run_id"], json.loads(r["data"])

    def evidence(rid, ids):
        if not ids:
            return []
        out = []
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            out += db.q(f"SELECT data, raw_hex FROM packets WHERE run_id=? AND id IN ({','.join('?' * len(chunk))}) ORDER BY id",
                        [rid] + chunk)
        return [json.loads(p["data"]) | {"raw_hex": p["raw_hex"]} for p in out]

    @app.get("/api/alerts/<aid>")
    def alert_detail(aid):
        rid, a = get_alert(aid)
        a["evidence"] = evidence(rid, a.get("evidence_ids", []))
        # network health around the time of the alert (context only, not proof of cause)
        hs = [json.loads(h["data"]) for h in db.q(
            "SELECT data FROM health WHERE run_id=? AND start BETWEEN ? AND ? ORDER BY start",
            (rid, a["detected_ts"] - 30, a["detected_ts"] + 30))]
        a["health_context"] = hs
        # did the other detector also notice this host at about the same time?
        other = "statistical" if a["detector"] == "rule" else "rule"
        a["corroborated_by"] = [{"id": o["id"], "type": o["type"], "detected_ts": o["detected_ts"]}
                                for o in db.q("""SELECT id, type, detected_ts FROM alerts WHERE run_id=? AND src=? AND
                                                 detector=? AND detected_ts BETWEEN ? AND ?""",
                                              (rid, a["src"], other, a["first_ts"] - 10, (a["cleared_ts"] or a["last_ts"]) + 10))]
        fb = db.one("SELECT verdict, note FROM feedback WHERE alert_id=?", (aid,))
        a["feedback"] = fb
        lab = db.labels(rid)
        if lab:
            a["ground_truth"] = [i for i in lab.get("incidents", []) if i["src"] == a["src"]
                                 and i["start"] <= a["detected_ts"] <= i["end"] + 5]
        return jsonify(a)

    @app.get("/api/alerts/<aid>/pcap")
    def alert_pcap(aid):
        rid, a = get_alert(aid)
        return send_file(pcap_bytes(evidence(rid, a.get("evidence_ids", []))), mimetype="application/vnd.tcpdump.pcap",
                         as_attachment=True, download_name=f"evidence-{aid}.pcap")

    @app.post("/api/alerts/<aid>/feedback")
    def feedback(aid):
        rid, a = get_alert(aid)
        b = request.get_json(force=True)
        verdict = b.get("verdict")
        if verdict is None:
            db.exec("DELETE FROM feedback WHERE alert_id=?", (aid,))
        else:
            db.exec("INSERT OR REPLACE INTO feedback VALUES (?,?,?,?,?,?,?)",
                    (aid, rid, a["type"], a["detector"], verdict, b.get("note", ""), time.time()))
        return jsonify(ok=True)

    @app.get("/api/feedback/summary")
    def feedback_summary():
        rows = db.q("""SELECT type, detector, SUM(verdict='false_alarm') false_alarms, SUM(verdict='confirmed') confirmed
                       FROM feedback GROUP BY type, detector ORDER BY false_alarms DESC""")
        totals = {(r["type"], r["detector"]): r for r in db.q(
            "SELECT type, detector, COUNT(*) alerts FROM alerts GROUP BY type, detector")}
        for r in rows:
            r["alerts"] = totals.get((r["type"], r["detector"]), {}).get("alerts", 0)
        return jsonify(rows)

    @app.get("/api/graph")
    def graph():
        rid = run_or_latest()
        edges = db.q("""SELECT src, dst, SUM(bytes) bytes, SUM(pkts) pkts, COUNT(*) flows, SUM(failed) failed,
                        GROUP_CONCAT(DISTINCT app) apps FROM flows WHERE run_id=? GROUP BY src, dst
                        ORDER BY bytes DESC LIMIT 120""", (rid,))
        alerted = {r["src"]: r for r in db.q("""SELECT src, MAX(severity='high') high, SUM(active) active, COUNT(*) n
                                                FROM alerts WHERE run_id=? GROUP BY src""", (rid,))}
        nodes = {}
        for e in edges:
            for h, role in ((e["src"], "out"), (e["dst"], "in")):
                n = nodes.setdefault(h, {"id": h, "bytes": 0, "flows": 0})
                n["bytes"] += e["bytes"] or 0
                n["flows"] += e["flows"]
        for h, n in nodes.items():
            al = alerted.get(h)
            n["alerts"] = al["n"] if al else 0
            n["active"] = bool(al and al["active"])
            n["internal"] = h.startswith(("192.168.", "10.", "172.16.", "127."))
        return jsonify(nodes=list(nodes.values()), edges=edges)

    @app.get("/api/labels")
    def get_labels():
        return jsonify(db.labels(run_or_latest()) or {})

    # ---------------- experiments ----------------
    @app.get("/api/results")
    def results():
        path = os.path.join(RESULTS, "evaluation.json")
        if not os.path.exists(path):
            return jsonify(available=False)
        with open(path) as f:
            d = json.load(f)
        d.pop("per_run", None)
        d["available"] = True
        live = os.path.join(RESULTS, "live_evaluation.json")
        if os.path.exists(live):
            with open(live) as f:
                d["live"] = json.load(f)
        return jsonify(d)

    @app.get("/api/results.csv")
    def results_csv():
        path = os.path.join(RESULTS, "summary.csv")
        if not os.path.exists(path):
            abort(404)
        return send_file(path, mimetype="text/csv", as_attachment=True, download_name="detector-results.csv")

    @app.get("/api/recordings")
    def recordings():
        out = []
        for p in sorted(glob.glob(os.path.join(RECORDINGS, "**", "*.pcap"), recursive=True)):
            rel = os.path.relpath(p, ROOT)
            lab = recording_labels(rel)
            out.append({"path": rel, "name": os.path.splitext(os.path.basename(p))[0],
                        "folder": os.path.basename(os.path.dirname(p)), "size": os.path.getsize(p),
                        "labelled": lab is not None, "kind": (lab or {}).get("kind"),
                        "incidents": [f"{i['type']} ({i.get('level', '')})" for i in (lab or {}).get("incidents", [])]})
        return jsonify(out)

    @app.post("/api/playground")
    def playground():
        from .playground import run_playground
        b = request.get_json(force=True)
        try:
            return jsonify(run_playground(b))
        except FileNotFoundError as e:
            return jsonify(error=str(e)), 404

    # ---------------- sensor control ----------------
    @app.get("/api/sensor")
    def sensor_status():
        from sensor.capture import list_interfaces
        st = sensor.status()
        others = [i for i in list_interfaces() if i.startswith(("lo", "en", "bridge", "utun")) and i != labnet.IFACE]
        st["interfaces"] = [labnet.IFACE] + others
        st["lab"] = {"iface": labnet.IFACE, "bpf": labnet.BPF, "net": labnet.NET,
                     "baseline_saved": os.path.exists(os.path.join(RESULTS, "lab_baseline.json"))}
        return jsonify(st)

    @app.post("/api/sensor/start")
    def sensor_start():
        b = request.get_json(force=True)
        args = []
        if b.get("mode") == "live":
            iface = b.get("iface") or labnet.IFACE
            args += ["--iface", iface]
            if b.get("bpf"):
                args += ["--bpf", b["bpf"]]
            saved = os.path.join(RESULTS, "lab_baseline.json")
            if b.get("learn"):
                args += ["--learn", str(int(b["learn"]))]
            elif iface == labnet.IFACE and os.path.exists(saved):
                args += ["--baseline", saved]
        else:
            rec = b.get("recording")
            full = os.path.realpath(os.path.join(ROOT, rec or ""))
            if not rec or not full.startswith(os.path.realpath(RECORDINGS)) or not os.path.exists(full):
                return jsonify(error="unknown recording"), 400
            args += ["--pcap", rec, "--speed", str(float(b.get("speed", 1)))]
        sensor.start(args)
        return jsonify(sensor.status())

    @app.post("/api/sensor/stop")
    def sensor_stop():
        sensor.stop()
        return jsonify(sensor.status())

    # ---------------- live loopback lab (traffic stays on this computer, see lab/live.py) ----------------
    lab_procs = []

    @app.post("/api/lab/run")
    def lab_run():
        from lab.live import lab_ready
        kind = (request.get_json(force=True) or {}).get("kind")
        if kind not in ("scan", "burst", "brute", "flood", "normal", "goodput"):
            return jsonify(error="unknown lab action"), 400
        missing = lab_ready()
        if missing:
            return jsonify(error=f"The loopback lab is not set up (missing {', '.join(missing)}). "
                                 f"{labnet.SETUP_HINT}"), 409
        args = [sys.executable, "-m", "lab.live", "run", kind] + (["--seconds", "60"] if kind == "normal" else [])
        lab_procs.append(subprocess.Popen(args, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        return jsonify(ok=True, kind=kind)

    @app.get("/api/lab")
    def lab_status():
        from lab.live import lab_ready
        missing = lab_ready()
        running = sum(1 for p in lab_procs if p.poll() is None)
        return jsonify(ready=not missing, missing=missing, running=running, hint=labnet.SETUP_HINT)

    @app.get("/api/config")
    def config():
        from sensor.config import SensorConfig
        return jsonify(SensorConfig().to_dict())

    # ---------------- pages ----------------
    @app.get("/")
    def index():
        return send_from_directory(app.template_folder, "index.html")

    return app


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5050)
    ap.add_argument("--host", default="127.0.0.1", help="127.0.0.1 = only this Mac can open the dashboard")
    a = ap.parse_args()
    app = create_app(port=a.port)
    print(f"Dashboard: http://{a.host}:{a.port}")
    try:
        app.run(host=a.host, port=a.port, threaded=True, debug=False, use_reloader=False)
    finally:
        app.config["SENSOR"].stop()


if __name__ == "__main__":
    main()
