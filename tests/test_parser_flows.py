from lab import pktgen as G
from sensor.config import SensorConfig
from sensor.flows import FlowTable
from tests.helpers import Feed

C, S = "10.10.1.2", "10.10.2.2"


def test_parser_reads_tcp_fields_and_http():
    f = Feed()
    rec = f.tcp(1.0, C, 40000, S, 80, "PA", 10, 20, b"GET /x HTTP/1.1\r\n\r\n")
    assert (rec.src, rec.dst, rec.sport, rec.dport, rec.proto) == (C, S, 40000, 80, "TCP")
    assert rec.flag_text == "AP" and rec.seq == 10 and rec.ack == 20
    assert rec.app == "HTTP" and rec.payload_len == 19
    assert rec.raw[:1] == b"\x45"           # raw starts at the IP header


def test_classifier_uses_payload_before_port():
    f = Feed()
    assert f.tcp(1, C, 40000, S, 9999, "PA", 1, 1, b"\x16\x03\x01\x00\x10").app == "HTTPS/TLS"
    assert f.tcp(1, C, 40000, S, 2222, "PA", 1, 1, b"SSH-2.0-x\r\n").app == "SSH"
    assert f.tcp(1, C, 40000, S, 443, "S", 1).app == "HTTPS/TLS"      # no payload: port fallback
    assert f.tcp(1, C, 40000, S, 7777, "S", 1).app == "Other TCP"
    assert f.udp(1, C, 5000, S, 53, G.dns_query_payload(1, "nust.edu.pk")).app == "DNS"
    assert f.frame(1, G.icmp(C, S, 8)).app == "ICMP"


def test_icmp_unreachable_inner_header():
    f = Feed()
    u = G.udp(C, 40000, S, 161, b"x")
    rec = f.frame(1.0, G.icmp_port_unreachable(None, u))
    assert rec.inner == ("UDP", C, 40000, S, 161)


def _table():
    return FlowTable(SensorConfig())


def test_flow_is_bidirectional_and_tracks_handshake():
    ft = _table()
    f = Feed()
    evs = []
    for rec in (f.tcp(1.0, C, 40000, S, 80, "S", 100), f.tcp(1.01, S, 80, C, 40000, "SA", 500, 101),
                f.tcp(1.011, C, 40000, S, 80, "A", 101, 501), f.tcp(1.02, C, 40000, S, 80, "PA", 101, 501, b"hi")):
        evs += ft.update(rec)
    assert len(ft.flows) == 1
    flow = next(iter(ft.flows.values()))
    assert flow.state == "ESTABLISHED" and flow.a == C and flow.pkts_ab == 3 and flow.pkts_ba == 1
    assert [e[0] for e in evs] == ["attempt"]
    assert abs(flow.to_dict()["handshake_rtt_ms"] - 10.0) < 0.01


def test_refused_connection_is_a_failure():
    ft = _table()
    f = Feed()
    evs = ft.update(f.tcp(1.0, C, 40000, S, 3389, "S", 100)) + ft.update(f.tcp(1.001, S, 3389, C, 40000, "RA", 0, 101))
    assert [e[0] for e in evs] == ["attempt", "failed"]
    assert evs[1][1].fail_reason.startswith("refused")


def test_unanswered_syn_times_out_once_and_retransmits_are_not_new_attempts():
    ft = _table()
    f = Feed()
    evs = []
    for t in (1.0, 2.0, 4.0):
        evs += ft.update(f.tcp(t, C, 40000, S, 22, "S", 100))
    assert [e[0] for e in evs] == ["attempt"]
    assert ft.tick(3.5) == []          # 2.5 s since first SYN, not yet
    out = ft.tick(4.5)
    assert len(out) == 1 and out[0][0] == "failed" and out[0][1].fail_reason == "no reply to SYN"
    assert ft.tick(10) == []           # reported only once


def test_udp_flow_and_icmp_unreachable_failure():
    ft = _table()
    f = Feed()
    u = G.udp(C, 40000, S, 161, b"x")
    evs = ft.update(f.frame(1.0, u)) + ft.update(f.frame(1.001, G.icmp_port_unreachable(None, u)))
    assert [e[0] for e in evs] == ["attempt", "failed"]
    assert evs[1][1].fail_reason == "ICMP port unreachable"


def test_port_reuse_after_reset_starts_new_flow():
    ft = _table()
    f = Feed()
    ft.update(f.tcp(1.0, C, 40000, S, 80, "S", 1))
    ft.update(f.tcp(1.001, S, 80, C, 40000, "RA", 0, 2))
    evs = ft.update(f.tcp(2.0, C, 40000, S, 80, "S", 99))
    assert [e[0] for e in evs] == ["attempt"]
    assert ft.finished == 1
