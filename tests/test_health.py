from sensor.config import SensorConfig
from sensor.health import HealthMonitor, diagnose
from tests.helpers import Feed

C, S = "10.10.1.2", "10.10.2.2"
MSS = 1000


def transfer(rtt, seconds=5, seg_per_s=500, lose_every=0):
    hm = HealthMonitor(SensorConfig())
    f = Feed()
    hm.add(f.tcp(0.0, C, 40000, S, 5201, "S", 0))
    hm.add(f.tcp(rtt, S, 5201, C, 40000, "SA", 0, 1))
    seq = 1
    n = int(seconds * seg_per_s)
    for i in range(n):
        t = rtt + 0.001 + i / seg_per_s
        hm.add(f.tcp(t, C, 40000, S, 5201, "A", seq, 1, b"x" * MSS))
        if lose_every and i % lose_every == 0:
            hm.add(f.tcp(t + 0.0005, C, 40000, S, 5201, "A", seq, 1, b"x" * MSS))   # retransmission
        seq += MSS
        hm.add(f.tcp(t + rtt, S, 5201, C, 40000, "A", 1, seq))
    return hm.on_second(max(int(seconds + rtt + 1), 4))   # a sample needs a full 5 s window


def test_goodput_rtt_and_loss_measurement():
    m = transfer(0.010)
    assert abs(m["rtt_ms"] - 10.0) < 0.5
    # goodput = new bytes / time the transfer was active (about 5 s), not the whole window
    assert abs(m["goodput_mbps"] - 500 * MSS * 8 / 1e6) < 0.1
    assert m["measured"] == f"{C}:40000 -> {S}:5201"
    assert m["loss"] == 0 and m["jitter_ms"] < 0.5


def test_retransmissions_count_as_loss_but_not_as_goodput():
    m = transfer(0.010, lose_every=20)
    assert 0.04 < m["loss"] < 0.06
    clean = transfer(0.010)
    assert abs(m["goodput_mbps"] - clean["goodput_mbps"]) < 0.01


def _m(**kw):
    base = dict(measured="a:1 -> b:2", goodput_mbps=50, rtt_ms=5, jitter_ms=1, loss=0.0, data_segments=1000, rtt_samples=200)
    base.update(kw)
    return base


def test_diagnosis_rule_table():
    hc = SensorConfig().health
    assert diagnose(_m(), hc)[0] == "Healthy"
    assert diagnose(_m(goodput_mbps=2), hc)[0] == "Bandwidth limit"
    assert diagnose(_m(rtt_ms=150), hc)[0] == "High delay"
    assert diagnose(_m(loss=0.05), hc)[0] == "Random loss"
    assert diagnose(_m(goodput_mbps=2, rtt_ms=200, jitter_ms=40), hc)[0] == "Congestion"
    assert diagnose(_m(data_segments=3), hc)[0] == "Unclear"


def test_light_traffic_is_unclear_not_bandwidth_limit():
    """A few small requests: low speed because of low demand, so no diagnosis."""
    m = transfer(0.010, seconds=1, seg_per_s=10)
    assert m["diagnosis"] == "Unclear" and "No large, sustained transfer" in m["reason"]


def test_biggest_transfer_is_measured_not_a_mix():
    hm = HealthMonitor(SensorConfig())
    f = Feed()
    # bulk upload with 10 ms RTT ...
    seq = 1
    for i in range(400):
        t = 0.01 + i / 100
        hm.add(f.tcp(t, C, 40000, S, 5201, "A", seq, 1, b"x" * MSS))
        seq += MSS
        hm.add(f.tcp(t + 0.010, S, 5201, C, 40000, "A", 1, seq))
    # ... while a tiny chatty connection has 200 ms RTT
    seq2 = 1
    for i in range(10):
        hm.add(f.tcp(0.5 + i * 0.3, C, 41000, S, 80, "PA", seq2, 1, b"q"))
        seq2 += 1
        hm.add(f.tcp(0.7 + i * 0.3, S, 80, C, 41000, "A", 1, seq2))
    m = hm.on_second(4)
    assert abs(m["rtt_ms"] - 10) < 0.5 and m["jitter_ms"] < 0.5


def test_short_burst_with_many_segments_is_not_measured():
    """40 segments in 0.4 s: plenty of data but not sustained, so it must say so (regression test)."""
    m = transfer(0.010, seconds=0.4, seg_per_s=100)
    assert m["measured"] is None
    assert m["diagnosis"] == "Unclear" and "No large, sustained transfer" in m["reason"]
