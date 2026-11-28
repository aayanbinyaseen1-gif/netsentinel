from lab import pktgen as G
from sensor.config import SensorConfig
from sensor.detectors.statistical import Baseline
from sensor.engine import Engine
from tests.helpers import Feed

A, V = "10.10.1.2", "10.10.2.2"


def engine(cfg=None, **kw):
    return Engine(cfg or SensorConfig(), run_id="t", **kw)


def linear_cfg():
    cfg = SensorConfig()
    cfg.stat.transform = "linear"
    return cfg


def types(e, detector=None):
    return sorted(a.type for a in e.alerts if detector is None or a.detector == detector)


def test_connection_burst_fires_above_limit_only():
    e = engine(detectors=("rule",))
    f = Feed(e)
    for i in range(50):                       # exactly 50 attempts in 10 s: at the limit, no alert
        f.connect(100 + i * 0.15, A, 40000 + i, V, 80)
    assert types(e) == []
    f.connect(100 + 50 * 0.15, A, 41000, V, 80)   # the 51st
    assert types(e) == ["connection_burst"]
    a = e.alerts[0]
    assert a.observed == 51 and a.limit == 50 and a.src == A
    assert "51 connection attempts in 10 s" in a.explanation
    assert len(a.evidence_ids) == 51           # every SYN is evidence


def test_failed_connections_rule_matches_doc_example():
    e = engine(detectors=("rule",))
    f = Feed(e)
    for i in range(11):
        f.refused(10 + i * 2, A, 40000 + i, V, 3389)
    assert types(e) == ["failed_connections"]
    a = e.alerts[0]
    assert "had 11 failed connections in 60 s (limit 10)" in a.explanation
    # SYN + RST of every attempt are kept as proof
    assert len(a.evidence_ids) == 22
    # the count keeps updating while the attempts continue
    for i in range(11, 20):
        f.refused(10 + i * 2, A, 40000 + i, V, 3389)
    assert len(e.alerts) == 1 and e.alerts[0].observed == 20


def test_alert_clears_when_window_empties():
    e = engine(detectors=("rule",))
    f = Feed(e)
    for i in range(12):
        f.refused(10 + i, A, 40000 + i, V, 3389)
    e.advance(200)
    a = e.alerts[0]
    assert not a.active
    # failures at t=10..21; at t=72 the two oldest have left the 60 s window,
    # so the count is back to 10 (= the limit, not above it) and the alert clears
    assert a.cleared_ts == 72


def test_high_volume_needs_five_consecutive_seconds():
    e = engine(detectors=("rule",))
    f = Feed(e)
    t = 50.0
    payload = b"x" * 1400
    for sec in range(4):                     # 4 s at ~1.4 MB/s: not enough
        for k in range(1000):
            f.udp(t + sec + k / 1000, A, 5000, V, 9999, payload)
    e.advance(54)                            # closes seconds 50-53 only
    assert types(e) == []
    for sec in range(4, 6):
        for k in range(1000):
            f.udp(t + sec + k / 1000, A, 5000, V, 9999, payload)
    e.advance(57)
    assert types(e) == ["high_volume"]
    assert "5 seconds in a row" in e.alerts[0].explanation or "6 seconds in a row" in e.alerts[0].explanation


def test_benign_traffic_raises_nothing():
    e = engine(detectors=("rule",))
    f = Feed(e)
    for i in range(30):
        f.connect(10 + i * 2, A, 40000 + i, V, 443)
    for i in range(5):
        f.refused(20 + i * 5, A, 45000 + i, V, 9100)
    e.finish()
    assert types(e) == []


def test_statistical_detector_flags_far_above_normal():
    base = Baseline({"attempts": {"mean": 1.0, "std": 1.0}, "failures": {"mean": 0.0, "std": 0.0},
                     "bytes": {"mean": 10_000, "std": 20_000}}, 1000, "test", transform="linear")
    e = engine(detectors=("statistical",), baseline=base)
    f = Feed(e)
    for i in range(3):                         # 3 attempts in 5 s: z = 2, below 3
        f.connect(10 + i, A, 40000 + i, V, 80)
    e.advance(20)
    assert types(e) == []
    for i in range(10):                        # 10 attempts in ~2 s: z = 9
        f.connect(30 + i * 0.2, A, 41000 + i, V, 80)
    e.advance(40)
    assert "stat_attempts" in types(e)
    a = next(a for a in e.alerts if a.type == "stat_attempts")
    assert a.details["z"] > 3 and "z =" in a.explanation


def test_statistical_detector_learns_baseline():
    e = engine(linear_cfg(), detectors=("statistical",), learn_seconds=30)
    f = Feed(e)
    for i in range(30):
        f.connect(100 + i, A, 40000 + i, V, 80)
    e.advance(140)
    b = e.stat.baseline
    assert b is not None and not e.stat.learning
    # every active host is a sample: the client (~5 attempts per 5 s) and the server (0),
    # so the population mean is about half of 5
    assert 2.0 <= b.stats["attempts"]["mean"] <= 3.0


def test_log_scale_limit_is_reported_in_normal_units():
    import math
    # log-scale baseline: typical host ~2 attempts per 5 s, std 0.5 log units
    base = Baseline({"attempts": {"mean": math.log1p(2), "std": 0.5}, "failures": {"mean": 0.0, "std": 0.0},
                     "bytes": {"mean": math.log1p(10_000), "std": 1.0}}, 1000, "test", transform="log")
    e = engine(detectors=("statistical",), baseline=base)
    f = Feed(e)
    for i in range(25):
        f.connect(30 + i * 0.1, A, 41000 + i, V, 80)
    e.advance(40)
    a = next(a for a in e.alerts if a.type == "stat_attempts")
    expected_limit = math.expm1(math.log1p(2) + 3 * 0.5)      # about 12.4 attempts
    assert abs(a.limit - expected_limit) < 0.01
    assert "normal range ends at 12.4 attempts" in a.explanation
