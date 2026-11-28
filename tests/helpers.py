"""Small helpers so tests can describe traffic in a few lines."""
from scapy.all import Ether

from lab import pktgen as G
from sensor.parser import parse


class Feed:
    """Builds packets, parses them with the real Scapy-based parser, and feeds an Engine."""

    def __init__(self, engine=None):
        self.engine = engine
        self.pid = 0
        self.records = []

    def frame(self, ts, frame):
        self.pid += 1
        pkt = Ether(frame)
        pkt.time = ts
        rec = parse(pkt, self.pid)
        self.records.append(rec)
        if self.engine is not None:
            self.engine.process(rec)
        return rec

    def tcp(self, ts, *a, **kw):
        return self.frame(ts, G.tcp(*a, **kw))

    def udp(self, ts, *a, **kw):
        return self.frame(ts, G.udp(*a, **kw))

    def refused(self, ts, c, cp, s, sp, rtt=0.001):
        self.tcp(ts, c, cp, s, sp, "S", 1000)
        self.tcp(ts + rtt, s, sp, c, cp, "RA", 0, 1001)

    def connect(self, ts, c, cp, s, sp, rtt=0.001):
        self.tcp(ts, c, cp, s, sp, "S", 1000)
        self.tcp(ts + rtt, s, sp, c, cp, "SA", 5000, 1001)
        self.tcp(ts + rtt + 0.0001, c, cp, s, sp, "A", 1001, 5001)
