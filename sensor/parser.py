"""Turn a Scapy packet into a small, plain PacketRecord used by the rest of the sensor."""
from scapy.layers.inet import IP, TCP, UDP, ICMP, IPerror, TCPerror, UDPerror
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.layers.dns import DNS

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def flag_str(f):
    out = ""
    for bit, ch in ((SYN, "S"), (ACK, "A"), (FIN, "F"), (RST, "R"), (PSH, "P"), (URG, "U")):
        if f & bit:
            out += ch
    return out or "."


class PacketRecord:
    __slots__ = ("id", "ts", "src", "dst", "sport", "dport", "proto", "flags", "length", "seq", "ack",
                 "payload_len", "app", "ttl", "info", "raw", "icmp_type", "icmp_code", "inner", "flow_id")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))

    @property
    def flag_text(self):
        return flag_str(self.flags or 0) if self.proto == "TCP" else ""

    def to_dict(self, with_raw=False):
        d = {
            "id": self.id, "ts": round(self.ts, 6), "src": self.src, "dst": self.dst,
            "sport": self.sport, "dport": self.dport, "proto": self.proto, "app": self.app,
            "flags": self.flag_text, "length": self.length, "seq": self.seq, "ack": self.ack,
            "payload_len": self.payload_len, "ttl": self.ttl, "info": self.info, "flow_id": self.flow_id,
        }
        if with_raw and self.raw is not None:
            d["raw_hex"] = self.raw.hex()
        return d


def parse(pkt, pid):
    """Return a PacketRecord, or None for frames we do not analyse."""
    from .protocols import classify

    ts = float(pkt.time)
    length = len(pkt)

    ip = pkt.getlayer(IP)
    if ip is None:
        ip = pkt.getlayer(IPv6)
    if ip is None:
        arp = pkt.getlayer(ARP)
        if arp is not None:
            op = "who-has" if arp.op == 1 else "is-at"
            return PacketRecord(id=pid, ts=ts, src=arp.psrc, dst=arp.pdst, sport=0, dport=0, proto="ARP",
                                flags=0, length=length, seq=0, ack=0, payload_len=0, app="ARP", ttl=None,
                                info=f"ARP {op} {arp.pdst}", raw=None)
        return None

    is_v6 = isinstance(ip, IPv6)
    src, dst = ip.src, ip.dst
    ttl = ip.hlim if is_v6 else ip.ttl
    raw = bytes(ip)
    rec = PacketRecord(id=pid, ts=ts, src=src, dst=dst, sport=0, dport=0, proto="Other", flags=0,
                       length=length, seq=0, ack=0, payload_len=0, ttl=ttl, raw=raw, info="")

    tcp = pkt.getlayer(TCP)
    udp = pkt.getlayer(UDP)
    icmp = pkt.getlayer(ICMP)
    # TCPerror/UDPerror are subclasses that live inside ICMP errors; skip them here
    if tcp is not None and not isinstance(tcp, TCPerror):
        payload = bytes(tcp.payload)
        rec.proto, rec.sport, rec.dport = "TCP", int(tcp.sport), int(tcp.dport)
        rec.flags, rec.seq, rec.ack = int(tcp.flags), int(tcp.seq), int(tcp.ack)
        rec.payload_len = len(payload)
        rec.app = classify("TCP", rec.sport, rec.dport, payload[:16])
        rec.info = f"[{flag_str(rec.flags)}] seq={rec.seq} ack={rec.ack} len={rec.payload_len}"
        if rec.app == "HTTP" and payload:
            first = payload.split(b"\r\n", 1)[0][:80]
            rec.info += "  " + first.decode("latin-1", "replace")
    elif udp is not None and not isinstance(udp, UDPerror):
        payload = bytes(udp.payload)
        rec.proto, rec.sport, rec.dport = "UDP", int(udp.sport), int(udp.dport)
        rec.payload_len = len(payload)
        dns = pkt.getlayer(DNS)
        rec.app = classify("UDP", rec.sport, rec.dport, b"", has_dns=dns is not None)
        rec.info = f"len={rec.payload_len}"
        if dns is not None:
            try:
                q = dns.qd[0].qname.decode() if dns.qdcount else "?"
            except Exception:
                q = "?"
            rec.info = ("DNS response " if dns.qr else "DNS query ") + q
    elif icmp is not None:
        rec.proto, rec.app = "ICMP", "ICMP"
        rec.icmp_type, rec.icmp_code = int(icmp.type), int(icmp.code)
        names = {0: "echo reply", 8: "echo request", 3: "destination unreachable", 11: "time exceeded"}
        rec.info = f"ICMP {names.get(rec.icmp_type, 'type ' + str(rec.icmp_type))}"
        if rec.icmp_type == 3:
            inner = pkt.getlayer(IPerror)
            if inner is not None:
                inner_l4 = pkt.getlayer(UDPerror) or pkt.getlayer(TCPerror)
                if inner_l4 is not None:
                    proto = "UDP" if isinstance(inner_l4, UDPerror) else "TCP"
                    rec.inner = (proto, inner.src, int(inner_l4.sport), inner.dst, int(inner_l4.dport))
                    rec.info += f" (port {inner_l4.dport} unreachable)"
    else:
        rec.app = "Other"
        rec.info = f"IP proto {getattr(ip, 'proto', getattr(ip, 'nh', '?'))}"
    return rec
