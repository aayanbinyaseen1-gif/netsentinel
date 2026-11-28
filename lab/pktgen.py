"""Fast raw packet builder + .pcap writer for the synthetic lab.

Scapy needs ~250 us to build one packet, too slow for recordings with hundreds of
thousands of packets. These helpers pack real Ethernet/IPv4/TCP/UDP/ICMP headers with
correct checksums using `struct`, so the result is a normal pcap that Scapy, tshark and
Wireshark all read. Analysis always goes through Scapy; this is only for generation.
"""
import socket
import struct
from array import array

ETH_IP = b"\x08\x00"


def _csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(array("H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    # summed as native (little-endian) words; packing the result with native "H"
    # puts the bytes back in network order, so no byte swap is needed here
    return ~s & 0xFFFF


def mac_for(ip):
    return b"\x02\x00" + socket.inet_aton(ip)


_ipid = [0]


def ipv4(src, dst, proto, l4, ttl=64):
    _ipid[0] = (_ipid[0] + 1) & 0xFFFF
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), _ipid[0], 0x4000, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    c = _csum(hdr)
    return hdr[:10] + struct.pack("H", c) + hdr[12:] + l4


def _pseudo(src, dst, proto, length):
    return socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, proto, length)


FLAGS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10}


def tcp(src, sport, dst, dport, flags, seq=0, ack=0, payload=b"", win=64240, ttl=64):
    fl = 0
    for ch in flags:
        fl |= FLAGS[ch]
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, fl, win, 0, 0) + payload
    c = _csum(_pseudo(src, dst, 6, len(seg)) + seg)
    seg = seg[:16] + struct.pack("H", c) + seg[18:]
    return frame(src, dst, ipv4(src, dst, 6, seg, ttl))


def udp(src, sport, dst, dport, payload=b"", ttl=64):
    dg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    c = _csum(_pseudo(src, dst, 17, len(dg)) + dg) or 0xFFFF
    dg = dg[:6] + struct.pack("H", c) + dg[8:]
    return frame(src, dst, ipv4(src, dst, 17, dg, ttl))


def icmp(src, dst, itype, code=0, rest=b"\x00\x00\x00\x00", payload=b"", ttl=64):
    msg = struct.pack("!BBH", itype, code, 0) + rest + payload
    c = _csum(msg)
    msg = msg[:2] + struct.pack("H", c) + msg[4:]
    return frame(src, dst, ipv4(src, dst, 1, msg, ttl))


def icmp_port_unreachable(router, orig_frame):
    """Destination answers a UDP datagram to a closed port (inner header + 8 bytes)."""
    inner = orig_frame[14:14 + 28]
    src = socket.inet_ntoa(orig_frame[14 + 16:14 + 20])
    orig_src = socket.inet_ntoa(orig_frame[14 + 12:14 + 16])
    return icmp(src if router is None else router, orig_src, 3, 3, b"\x00\x00\x00\x00", inner)


def frame(src, dst, ip_bytes):
    return mac_for(dst) + mac_for(src) + ETH_IP + ip_bytes


def dns_query_payload(qid, name, response=False, answer_ip=None):
    flags = 0x8180 if response else 0x0100
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)
    an = 1 if response and answer_ip else 0
    body = struct.pack("!HHHHHH", qid, flags, 1, an, 0, 0) + q
    if an:
        body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(answer_ip)
    return body


class PcapWriter:
    def __init__(self, path):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.count = 0

    def write(self, ts, data):
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1000000:
            sec, usec = sec + 1, usec - 1000000
        self.f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)
        self.count += 1

    def close(self):
        self.f.close()
