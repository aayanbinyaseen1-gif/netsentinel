"""Send result batches from the sensor to the central server.

Every batch is first written to a local SQLite "spool" (a queue on disk), then a
background thread sends the oldest batch with an HTTP POST and the API key.
Only after the server answers 200 OK is the batch removed from the spool. If the
server is down, batches simply pile up and are sent, in order, once it is back:
nothing is lost, and the dashboard catches up.
"""
import json
import sqlite3
import threading
import time

import requests


class Uploader:
    def __init__(self, server, key, spool_path, timeout=5.0):
        self.url = server.rstrip("/") + "/api/ingest"
        self.key = key
        self.timeout = timeout
        self.db = sqlite3.connect(spool_path, check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS spool (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)")
        self.lock = threading.Lock()
        self.status = "starting"
        self.sent = 0
        self.last_error = None
        self._stop = threading.Event()
        self.session = requests.Session()
        self.thread = threading.Thread(target=self._loop, daemon=True, name="uploader")

    def start(self):
        self.thread.start()
        return self

    def enqueue(self, batch):
        with self.lock:
            self.db.execute("INSERT INTO spool (body) VALUES (?)", (json.dumps(batch, separators=(",", ":")),))

    @property
    def backlog(self):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM spool").fetchone()[0]

    def _next(self):
        with self.lock:
            return self.db.execute("SELECT id, body FROM spool ORDER BY id LIMIT 1").fetchone()

    def _loop(self):
        delay = 0.2
        while not self._stop.is_set():
            row = self._next()
            if row is None:
                self._stop.wait(0.2)
                continue
            rid, body = row
            try:
                # tell the server how many batches are still waiting (shown as "buffering")
                payload = body[:-1] + f',"backlog":{max(0, self.backlog - 1)}}}'
                r = self.session.post(self.url, data=payload, timeout=self.timeout,
                                      headers={"X-API-Key": self.key, "Content-Type": "application/json"})
                if r.status_code == 200:
                    with self.lock:
                        self.db.execute("DELETE FROM spool WHERE id=?", (rid,))
                    self.sent += 1
                    self.status = "online"
                    delay = 0.2
                    continue
                if r.status_code in (401, 403):
                    self.status = "rejected (wrong API key)"
                else:
                    self.status = f"server error {r.status_code}"
                self.last_error = r.text[:200]
            except requests.RequestException as e:
                self.status = "buffering (server unreachable)"
                self.last_error = str(e)[:200]
            self._stop.wait(delay)
            delay = min(delay * 2, 5.0)

    def flush(self, timeout=30.0):
        """Wait until the spool is empty (used at the end of a replay)."""
        end = time.time() + timeout
        while self.backlog and time.time() < end:
            time.sleep(0.2)
        return self.backlog == 0

    def stop(self):
        self._stop.set()
