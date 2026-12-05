import socket
import struct
import threading
import time

from werkzeug.serving import make_server

from sensor.config import SensorConfig
from sensor.engine import Engine
from sensor.uploader import Uploader
from server.app import create_app
from tests.helpers import Feed

A, V = "10.10.1.2", "10.10.2.2"
KEY = "test-key"


def scan_batch():
    e = Engine(SensorConfig(), run_id="run-1", sensor_id="s1", detectors=("rule",))
    f = Feed(e)
    for i in range(15):
        f.refused(10 + i, A, 40000 + i, V, 1000 + i)
    return e.take_batch()


def app(tmp_path):
    return create_app(str(tmp_path / "t.sqlite"), KEY)


def test_ingest_requires_key_and_stores_everything(tmp_path):
    a = app(tmp_path)
    c = a.test_client()
    b = scan_batch()
    assert c.post("/api/ingest", json=b, headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.post("/api/ingest", json=b, headers={"X-API-Key": KEY}).status_code == 200
    alerts = c.get("/api/alerts?run=run-1").get_json()
    assert [x["type"] for x in alerts] == ["failed_connections"]
    detail = c.get(f"/api/alerts/{alerts[0]['id']}").get_json()
    assert len(detail["evidence"]) == 30 and all(p["raw_hex"] for p in detail["evidence"])
    flows = c.get("/api/flows?run=run-1&state=failed").get_json()
    assert flows["total"] == 15
    pk = c.get(f"/api/flows/{flows['flows'][0]['id']}/packets?run=run-1").get_json()
    assert [p["flags"] for p in pk] == ["S", "AR"]


def test_evidence_pcap_is_valid(tmp_path):
    a = app(tmp_path)
    c = a.test_client()
    c.post("/api/ingest", json=scan_batch(), headers={"X-API-Key": KEY})
    aid = c.get("/api/alerts?run=run-1").get_json()[0]["id"]
    data = c.get(f"/api/alerts/{aid}/pcap").data
    magic, _, _, _, _, _, linktype = struct.unpack("<IHHiIII", data[:24])
    assert magic == 0xA1B2C3D4 and linktype == 101
    # read it back with Scapy
    from scapy.utils import rdpcap
    p = tmp_path / "e.pcap"
    p.write_bytes(data)
    pkts = rdpcap(str(p))
    assert len(pkts) == 30 and pkts[0].src == A   # 15 attempts x (SYN + RST)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_uploader_buffers_while_server_is_down_then_delivers(tmp_path):
    port = free_port()
    up = Uploader(f"http://127.0.0.1:{port}", KEY, str(tmp_path / "spool.sqlite")).start()
    for i in range(3):
        b = scan_batch()
        b["run_id"] = f"run-{i}"
        up.enqueue(b)
    time.sleep(1.0)
    assert up.backlog == 3 and up.status.startswith("buffering")
    a = app(tmp_path)
    srv = make_server("127.0.0.1", port, a, threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        assert up.flush(timeout=15)
        assert up.status == "online"
        runs = {r["id"] for r in a.test_client().get("/api/runs").get_json()}
        assert runs == {"run-0", "run-1", "run-2"}
    finally:
        up.stop()
        srv.shutdown()


def test_presentation_page_and_its_scripts_are_served(tmp_path):
    c = app(tmp_path).test_client()
    page = c.get("/present")
    assert page.status_code == 200 and b"/static/js/present/main.js" in page.data
    for f in ("main.js", "slides.js", "theater.js", "fx.js"):
        assert c.get(f"/static/js/present/{f}").status_code == 200
    assert c.get("/static/css/present.css").status_code == 200
