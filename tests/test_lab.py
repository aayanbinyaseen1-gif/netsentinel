import argparse

import pytest

from lab import live, net
from sensor.__main__ import source_name
from sensor.config import SensorConfig
from sensor.engine import Engine
from tests.helpers import Feed

A, V = "10.10.1.66", "10.10.2.2"


def test_resent_syn_after_a_refusal_is_the_same_attempt():
    """Windows sends the same SYN again after a RST: one connection attempt, one failure."""
    e = Engine(SensorConfig(), run_id="t", detectors=("rule",))
    f = Feed(e)
    for i in range(8):                       # 8 refused connections, each SYN sent three times
        for retry in range(3):
            f.refused(10 + i + retry * 0.5, A, 40000 + i, V, 2222)
    e.finish()
    assert e.flows.finished == 8
    assert e.alerts == []                    # 8 failures are under the limit of 10 (24 would not be)


def test_new_syn_on_reused_ports_is_still_a_new_attempt():
    e = Engine(SensorConfig(), run_id="t", detectors=("rule",))
    f = Feed(e)
    for i in range(12):                      # same ports each time, but a new sequence number
        f.tcp(10 + i, A, 40000, V, 2222, "S", 1000 + i)
        f.tcp(10.001 + i, V, 2222, A, 40000, "RA", 0, 1001 + i)
    assert [a.type for a in e.alerts] == ["failed_connections"]


def test_traffic_outside_the_lab_is_refused():
    assert live.in_lab(net.SERVER) == net.SERVER
    for ip in ("127.0.0.1", "192.168.1.1", "8.8.8.8"):
        with pytest.raises(SystemExit):
            live.in_lab(ip)


def test_windows_device_name_is_safe_in_web_addresses():
    a = argparse.Namespace(pcap=None, iface=r"\Device\NPF_Loopback")
    assert source_name(a) == "loopback"


def test_attack_options_state_the_rule_limit():
    _, what, limit = live.plan_attack("flood", rate=0.5, seconds=8)
    assert "0.5 MB/s for 8 s" in what and "1 MB/s" in limit
    _, what, limit = live.plan_attack("burst", count=40, rate=4)
    assert "40 web requests" in what and "50" in limit
