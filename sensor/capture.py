"""Packet sources: live capture (Scapy AsyncSniffer) and saved .pcap files."""
import queue
import sys
import time

from scapy.all import AsyncSniffer, PcapReader, conf

from .parser import parse


def list_interfaces():
    try:
        return sorted(conf.ifaces.keys()) if hasattr(conf.ifaces, "keys") else []
    except Exception:
        return []


def read_pcap(path, start_id=1):
    """Yield PacketRecords from a .pcap file."""
    pid = start_id
    with PcapReader(path) as reader:
        for pkt in reader:
            rec = parse(pkt, pid)
            if rec is not None:
                pid += 1
                yield rec


class LiveCapture:
    """Capture on an interface in a background thread; records arrive in self.queue."""

    def __init__(self, iface, bpf=None):
        self.iface = iface
        self.bpf = bpf
        self.queue = queue.Queue(maxsize=200000)
        self.dropped = 0
        self._pid = 0
        self.sniffer = None

    def _cb(self, pkt):
        self._pid += 1
        try:
            rec = parse(pkt, self._pid)
        except Exception:
            return
        if rec is None:
            return
        try:
            self.queue.put_nowait(rec)
        except queue.Full:
            self.dropped += 1

    def start(self):
        if sys.platform.startswith("linux") and self.iface == "lo":
            # Linux shows every loopback packet twice (sent and received). Scapy's two-way
            # socket drops the "sent" copy, so each packet is counted once.
            sock = conf.L2socket(iface=self.iface, filter=self.bpf)
            self.sniffer = AsyncSniffer(opened_socket=sock, prn=self._cb, store=False)
        else:
            self.sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf, prn=self._cb, store=False)
        self.sniffer.start()
        time.sleep(0.3)
        if getattr(self.sniffer, "exception", None):
            raise self.sniffer.exception

    def stop(self):
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception:
                pass
