"""SQLite storage for the central server.

One database holds results from any number of sensors. Every row carries a run_id
(one sensor session = one run), so recordings and live sessions never mix.
WAL mode lets the dashboard read while a sensor is writing.
"""
import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY, sensor_id TEXT, source TEXT, recording TEXT, time_offset REAL DEFAULT 0,
  first_ts REAL, last_ts REAL, packets INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, active_flows INTEGER DEFAULT 0,
  stat_learning INTEGER DEFAULT 0, created REAL, last_seen REAL, backlog INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS seconds (
  run_id TEXT, sec INTEGER, pkts INTEGER, bytes INTEGER, by_app TEXT, top TEXT, PRIMARY KEY (run_id, sec));
CREATE TABLE IF NOT EXISTS flows (
  run_id TEXT, id TEXT, proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, app TEXT, state TEXT,
  failed INTEGER, pkts INTEGER, bytes INTEGER, start REAL, last REAL, data TEXT, PRIMARY KEY (run_id, id));
CREATE INDEX IF NOT EXISTS flows_src ON flows (run_id, src);
CREATE TABLE IF NOT EXISTS packets (
  run_id TEXT, id INTEGER, flow_id TEXT, ts REAL, src TEXT, dst TEXT, data TEXT, raw_hex TEXT,
  PRIMARY KEY (run_id, id));
CREATE INDEX IF NOT EXISTS packets_flow ON packets (run_id, flow_id);
CREATE TABLE IF NOT EXISTS alerts (
  run_id TEXT, id TEXT, detector TEXT, type TEXT, src TEXT, severity TEXT, detected_ts REAL, last_ts REAL,
  cleared_ts REAL, active INTEGER, data TEXT, PRIMARY KEY (run_id, id));
CREATE TABLE IF NOT EXISTS health (run_id TEXT, start REAL, data TEXT, PRIMARY KEY (run_id, start));
CREATE TABLE IF NOT EXISTS labels (run_id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS feedback (alert_id TEXT PRIMARY KEY, run_id TEXT, type TEXT, detector TEXT,
  verdict TEXT, note TEXT, ts REAL);
"""


class DB:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.executescript(SCHEMA)

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.q(sql, args)
        return rows[0] if rows else None

    def exec(self, sql, args=()):
        with self.lock:
            self.conn.execute(sql, args)

    # ---------------- ingest ----------------
    def ingest(self, b):
        run = b["run_id"]
        st = b.get("stats", {})
        now = time.time()
        with self.lock:
            c = self.conn
            c.execute("BEGIN")
            try:
                c.execute("""INSERT INTO runs (id, sensor_id, source, recording, time_offset, created, last_seen)
                             VALUES (?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING""",
                          (run, b.get("sensor_id"), b.get("source"), b.get("recording"), b.get("time_offset", 0), now, now))
                c.execute("""UPDATE runs SET last_seen=?, first_ts=COALESCE(first_ts, ?), last_ts=COALESCE(?, last_ts),
                             packets=?, bytes=?, active_flows=?, stat_learning=?, backlog=? WHERE id=?""",
                          (now, st.get("first_ts"), st.get("last_ts"), st.get("total_packets", 0), st.get("total_bytes", 0),
                           st.get("active_flows", 0), int(bool(st.get("stat_learning"))), b.get("backlog", 0), run))
                c.executemany("INSERT OR REPLACE INTO seconds VALUES (?,?,?,?,?,?)",
                              [(run, s["sec"], s["pkts"], s["bytes"], json.dumps(s["by_app"]), json.dumps(s["top"]))
                               for s in b.get("seconds", [])])
                c.executemany("INSERT OR REPLACE INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              [(run, f["id"], f["proto"], f["src"], f["sport"], f["dst"], f["dport"], f["app"], f["state"],
                                int(f["failed"]), f["pkts"], f["bytes"], f["start"], f["last"], json.dumps(f))
                               for f in b.get("flows", [])])
                rows = [(run, p["id"], p.get("flow_id"), p["ts"], p["src"], p["dst"],
                         json.dumps({k: v for k, v in p.items() if k != "raw_hex"}), p.get("raw_hex"))
                        for p in b.get("packets", []) + b.get("evidence", [])]
                c.executemany("""INSERT INTO packets VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(run_id, id)
                                 DO UPDATE SET raw_hex=COALESCE(excluded.raw_hex, packets.raw_hex)""", rows)
                c.executemany("INSERT OR REPLACE INTO alerts VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                              [(run, a["id"], a["detector"], a["type"], a["src"], a["severity"], a["detected_ts"],
                                a["last_ts"], a["cleared_ts"], int(a["active"]), json.dumps(a)) for a in b.get("alerts", [])])
                c.executemany("INSERT OR REPLACE INTO health VALUES (?,?,?)",
                              [(run, h["start"], json.dumps(h)) for h in b.get("health", [])])
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def set_labels(self, run_id, labels):
        self.exec("INSERT OR REPLACE INTO labels VALUES (?,?)", (run_id, json.dumps(labels)))

    def labels(self, run_id):
        r = self.one("SELECT data FROM labels WHERE run_id=?", (run_id,))
        return json.loads(r["data"]) if r else None
