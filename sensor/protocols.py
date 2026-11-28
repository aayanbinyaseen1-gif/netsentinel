"""Label each packet with an application protocol.

Order of checks: real protocol layer / payload signature first, well-known port last.
That way an HTTP request on port 8080 is still HTTP, and random bytes on port 80 are not.
"""

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")

TCP_PORTS = {80: "HTTP", 8080: "HTTP", 8000: "HTTP", 443: "HTTPS/TLS", 8443: "HTTPS/TLS", 22: "SSH", 53: "DNS"}
UDP_PORTS = {53: "DNS", 5353: "DNS", 443: "QUIC", 123: "NTP"}

APPS = ["ICMP", "DNS", "HTTP", "HTTPS/TLS", "SSH", "QUIC", "NTP", "Other TCP", "Other UDP", "ARP", "Other"]


def classify(proto, sport, dport, payload, has_dns=False):
    if proto == "ICMP":
        return "ICMP"
    if proto == "ARP":
        return "ARP"
    if proto == "TCP":
        if payload:
            if payload.startswith(HTTP_METHODS) or payload.startswith(b"HTTP/1."):
                return "HTTP"
            if len(payload) >= 3 and payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0x03 and payload[2] <= 0x04:
                return "HTTPS/TLS"
            if payload.startswith(b"SSH-"):
                return "SSH"
        for p in (dport, sport):
            if p in TCP_PORTS:
                return TCP_PORTS[p]
        return "Other TCP"
    if proto == "UDP":
        if has_dns:
            return "DNS"
        for p in (dport, sport):
            if p in UDP_PORTS:
                return UDP_PORTS[p]
        return "Other UDP"
    return "Other"


def flow_app(current, new):
    """A flow keeps the most specific label seen (a payload match beats a port guess)."""
    if current in (None, "Other TCP", "Other UDP", "Other"):
        return new
    return current
