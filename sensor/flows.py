"""Group packets into bidirectional flows and follow the TCP connection state.

A flow = all packets with the same protocol and the same two (address, port) endpoints,
in either direction. The side that sent the first packet (or the SYN) is the initiator.

The flow table emits two kinds of events used by the detectors:
  * "attempt"  a new connection was started (TCP SYN, or the first packet of a new UDP flow)
  * "failed"   that connection did not work: refused (RST to a SYN), timed out (no SYN-ACK),
               or the destination answered ICMP port unreachable (UDP)
"""
import itertools

from .parser import SYN, ACK, RST, FIN
from .protocols import flow_app


class Flow:
    __slots__ = ("id", "key", "proto", "a", "ap", "b", "bp", "start", "last", "pkts_ab", "bytes_ab",
                 "pkts_ba", "bytes_ba", "state", "app", "syn_ts", "synack_ts", "failed", "fail_reason",
                 "closed_ts", "syn_ids", "packet_ids", "is_attempt", "syn_seq")

    def __init__(self, fid, key, proto, a, ap, b, bp, ts):
        self.id, self.key, self.proto = fid, key, proto
        self.a, self.ap, self.b, self.bp = a, ap, b, bp
        self.start = self.last = ts
        self.pkts_ab = self.bytes_ab = self.pkts_ba = self.bytes_ba = 0
        self.state = "ACTIVE"
        self.app = None
        self.syn_ts = self.synack_ts = self.closed_ts = self.syn_seq = None
        self.failed = False
        self.fail_reason = None
        self.syn_ids = []
        self.packet_ids = []
        self.is_attempt = False

    def to_dict(self):
        return {
            "id": self.id, "proto": self.proto, "src": self.a, "sport": self.ap, "dst": self.b, "dport": self.bp,
            "start": round(self.start, 6), "last": round(self.last, 6), "duration": round(self.last - self.start, 6),
            "pkts_out": self.pkts_ab, "bytes_out": self.bytes_ab, "pkts_in": self.pkts_ba, "bytes_in": self.bytes_ba,
            "pkts": self.pkts_ab + self.pkts_ba, "bytes": self.bytes_ab + self.bytes_ba,
            "state": self.state, "app": self.app or "Other", "failed": self.failed, "fail_reason": self.fail_reason,
            "handshake_rtt_ms": round((self.synack_ts - self.syn_ts) * 1000, 3) if self.syn_ts and self.synack_ts else None,
        }


def make_key(proto, src, sport, dst, dport):
    e1, e2 = (src, sport), (dst, dport)
    return (proto,) + ((e1, e2) if e1 <= e2 else (e2, e1))


class FlowTable:
    def __init__(self, cfg, run_prefix="f"):
        self.cfg = cfg
        self.flows = {}
        self.dirty = {}
        self.finished = 0
        self._ids = itertools.count(1)
        self._prefix = run_prefix
        self._pending_syn = {}     # key -> flow, waiting for a SYN-ACK

    def _new(self, key, rec, ts):
        fid = f"{self._prefix}{next(self._ids)}"
        f = Flow(fid, key, rec.proto, rec.src, rec.sport, rec.dst, rec.dport, ts)
        self.flows[key] = f
        return f

    def update(self, rec):
        """Add one packet. Returns a list of (event, flow, rec) tuples."""
        events = []
        proto = rec.proto if rec.proto in ("TCP", "UDP", "ICMP") else "OTHER"
        key = make_key(proto, rec.src, rec.sport, rec.dst, rec.dport)
        f = self.flows.get(key)
        ts = rec.ts

        if proto == "TCP":
            syn_only = (rec.flags & SYN) and not (rec.flags & ACK)
            # A new SYN on a finished conversation (same ports reused) starts a new flow. A SYN with
            # the SAME sequence number is the old one sent again (Windows retries refused connections).
            resent = f is not None and f.state in ("REFUSED", "TIMEOUT") and rec.seq == f.syn_seq
            if (f is not None and syn_only and not resent and rec.src == f.a
                    and f.state in ("CLOSED", "RESET", "REFUSED", "TIMEOUT")):
                self._finish(f)
                f = None
            if f is None:
                f = self._new(key, rec, ts)
                if syn_only:
                    f.state, f.syn_ts, f.is_attempt = "SYN_SENT", ts, True
                    f.syn_seq = rec.seq
                    self._pending_syn[key] = f
                    events.append(("attempt", f, rec))
                else:
                    f.state = "ESTABLISHED"      # capture started mid-conversation
            self._tcp_state(f, rec, events)
        else:
            if f is None:
                f = self._new(key, rec, ts)
                if proto == "UDP":
                    f.is_attempt = True
                    events.append(("attempt", f, rec))
            if proto == "ICMP" and rec.icmp_type == 3 and rec.inner:
                ip, isrc, isport, idst, idport = rec.inner
                inner = self.flows.get(make_key(ip, isrc, isport, idst, idport))
                if inner is not None and not inner.failed and inner.proto == "UDP":
                    inner.failed, inner.fail_reason, inner.state = True, "ICMP port unreachable", "UNREACHABLE"
                    self.dirty[inner.id] = inner
                    events.append(("failed", inner, rec))

        forward = rec.src == f.a and rec.sport == f.ap
        if forward:
            f.pkts_ab += 1
            f.bytes_ab += rec.length
        else:
            f.pkts_ba += 1
            f.bytes_ba += rec.length
        f.last = ts
        f.app = flow_app(f.app, rec.app)
        if len(f.packet_ids) < self.cfg.packets_per_flow:
            f.packet_ids.append(rec.id)
        rec.flow_id = f.id
        self.dirty[f.id] = f
        return events

    def _tcp_state(self, f, rec, events):
        fl = rec.flags
        from_a = rec.src == f.a and rec.sport == f.ap
        if fl & SYN and not fl & ACK and from_a:
            f.syn_ids.append(rec.id)
            if len(f.syn_ids) > 1:
                return                   # SYN retransmission, same attempt
        if fl & RST:
            if f.state == "SYN_SENT" and not from_a:
                f.state, f.failed, f.fail_reason = "REFUSED", True, "refused (RST to SYN)"
                f.closed_ts = rec.ts
                self._pending_syn.pop(f.key, None)
                events.append(("failed", f, rec))
            elif f.state not in ("REFUSED", "TIMEOUT"):
                f.state, f.closed_ts = "RESET", rec.ts
                self._pending_syn.pop(f.key, None)
            return
        if fl & SYN and fl & ACK and not from_a:
            if f.state in ("SYN_SENT", "TIMEOUT"):
                if f.state == "TIMEOUT":
                    f.failed, f.fail_reason = False, None   # late answer; it did work after all
                f.state, f.synack_ts = "SYN_ACKED", rec.ts
                self._pending_syn.pop(f.key, None)
            return
        if fl & FIN:
            f.state = "CLOSING" if f.state != "CLOSING" else "CLOSED"
            if f.state == "CLOSED":
                f.closed_ts = rec.ts
            return
        if fl & ACK and f.state == "SYN_ACKED" and from_a:
            f.state = "ESTABLISHED"

    def tick(self, now):
        """Time passes: time out unanswered SYNs and retire idle flows. Returns events."""
        events = []
        for key, f in list(self._pending_syn.items()):
            if f.state == "SYN_SENT" and now - f.syn_ts >= self.cfg.syn_timeout:
                f.state, f.failed, f.fail_reason = "TIMEOUT", True, "no reply to SYN"
                self.dirty[f.id] = f
                del self._pending_syn[key]
                events.append(("failed", f, None))
            elif f.state != "SYN_SENT":
                del self._pending_syn[key]
        for key, f in list(self.flows.items()):
            idle = now - f.last
            if f.state in ("CLOSED", "RESET", "REFUSED", "TIMEOUT", "UNREACHABLE") and idle > self.cfg.closed_linger:
                self._finish(f)
            elif f.proto == "TCP" and idle > self.cfg.tcp_idle:
                self._finish(f)
            elif f.proto != "TCP" and idle > self.cfg.udp_idle:
                self._finish(f)
        return events

    def _finish(self, f):
        self.flows.pop(f.key, None)
        self._pending_syn.pop(f.key, None)
        self.dirty[f.id] = f
        self.finished += 1

    def take_dirty(self):
        d, self.dirty = self.dirty, {}
        return list(d.values())

    @property
    def active_count(self):
        return len(self.flows)
