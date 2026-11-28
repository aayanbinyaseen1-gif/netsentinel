"""Network health estimated passively from captured TCP traffic.

Health is judged only during LARGE data transfers. Ordinary browsing uses little
bandwidth because nobody asks for more, so its low speed says nothing about the
network. For every 5-second window we therefore look at each transfer (one direction
of one TCP connection) separately, pick the largest bulk transfer (at least
`min_segments` data segments, sending for at least half the window) and measure:

  goodput  useful (new, not retransmitted) payload bytes per second while it was active
  RTT      time from a data segment to the ACK that covers it (median), plus SYN->SYN-ACK
           (Karn's rule: retransmitted segments are never used for RTT)
  jitter   mean change between consecutive RTT samples of the same transfer
  loss     share of its data segments that were retransmissions

Explicit rules then turn the measurements into a diagnosis.
RTT is measured from the sensor's position: it is the full round trip when the sensor
sits next to the sender (e.g. on the machine running the transfer), as in our lab.
"""
import statistics
from collections import OrderedDict

from .parser import SYN, ACK

MOD = 1 << 32


class Dir:
    """One direction of one TCP connection."""
    __slots__ = ("isn", "max_end", "outstanding", "last_ack", "last", "w_new", "w_segs", "w_retx", "w_rtts",
                 "w_first", "w_last", "w_dupacks", "handshake_rtt")

    def __init__(self, isn, ts):
        self.isn = isn
        self.max_end = 0
        self.outstanding = OrderedDict()   # relative end seq -> send time
        self.last_ack = None
        self.last = ts
        self.handshake_rtt = None
        self.reset_window()

    def reset_window(self):
        self.w_new = self.w_segs = self.w_retx = self.w_dupacks = 0
        self.w_rtts = []
        self.w_first = self.w_last = None


def diagnose(m, hc):
    """Rule table from project_explained.md section 7. Returns (label, reason)."""
    if m.get("measured") is None or m["data_segments"] < hc.min_segments:
        return "Unclear", ("No large, sustained transfer to measure in this window (need at least "
                           f"{hc.min_segments} data segments over {hc.min_active * hc.window:g} s or more). "
                           "Light or bursty traffic says nothing about the network's capacity.")
    if m["rtt_samples"] < hc.min_rtt_samples:
        return "Unclear", f"Only {m['rtt_samples']} RTT samples (need {hc.min_rtt_samples})."
    low = m["goodput_mbps"] < hc.low_goodput_mbps
    delay = m["rtt_ms"] > hc.rtt_high_ms
    jitter = m["jitter_ms"] > hc.jitter_high_ms
    loss = m["loss"] > hc.loss_high
    signs = (f"goodput {m['goodput_mbps']:.2f} Mbit/s, RTT {m['rtt_ms']:.1f} ms, jitter {m['jitter_ms']:.1f} ms, "
             f"loss {m['loss']*100:.1f} %")
    if low and delay and jitter:
        return "Congestion", f"Low speed with high and varying delay ({signs}): queues are filling up."
    if loss and not delay:
        return "Random loss", f"Retransmissions are high but delay is normal ({signs})."
    if delay and not jitter and not low:
        return "High delay", f"Delay is long but steady and speed is fine ({signs})."
    if low and not delay and not loss:
        return "Bandwidth limit", f"Speed is low while delay and loss stay normal ({signs})."
    if not (low or delay or jitter or loss):
        return "Healthy", f"Everything is near normal ({signs})."
    return "Unclear", f"Signs do not match one clear pattern ({signs})."


class HealthMonitor:
    def __init__(self, cfg):
        self.hc = cfg.health
        self.dirs = {}
        self.syns = {}
        self.window_start = None
        self.samples = []

    def add(self, rec):
        if rec.proto != "TCP":
            return
        ts = rec.ts
        if self.window_start is None:
            self.window_start = int(ts)
        fwd = (rec.src, rec.sport, rec.dst, rec.dport)
        rev = (rec.dst, rec.dport, rec.src, rec.sport)
        fl = rec.flags

        if fl & SYN:
            d = self.dirs[fwd] = Dir((rec.seq + 1) % MOD, ts)
            if not fl & ACK:
                self.syns[fwd] = ts
            else:
                t0 = self.syns.pop(rev, None)
                r = self.dirs.get(rev)
                if t0 is not None and r is not None:
                    r.handshake_rtt = (ts - t0) * 1000   # the client's handshake RTT
            return

        d = self.dirs.get(fwd)
        if d is None:
            d = self.dirs[fwd] = Dir(rec.seq % MOD, ts)
        d.last = ts

        if rec.payload_len > 0:
            d.w_segs += 1
            if d.w_first is None:
                d.w_first = ts
            d.w_last = ts
            rel = (rec.seq - d.isn) % MOD
            end = rel + rec.payload_len
            if end <= d.max_end:
                d.w_retx += 1
                d.outstanding.pop(end, None)        # Karn: no RTT from a retransmitted segment
            else:
                d.w_new += end - max(rel, d.max_end)
                d.max_end = end
                d.outstanding[end] = ts
                if len(d.outstanding) > 4000:
                    d.outstanding.popitem(last=False)

        if fl & ACK:
            r = self.dirs.get(rev)
            if r is not None:
                ack = (rec.ack - r.isn) % MOD
                sample = None
                while r.outstanding:
                    end, t = next(iter(r.outstanding.items()))
                    if end > ack:
                        break
                    r.outstanding.popitem(last=False)
                    sample = t
                if sample is not None:
                    r.w_rtts.append((ts - sample) * 1000)
                elif rec.payload_len == 0 and r.last_ack == ack and r.max_end > ack:
                    r.w_dupacks += 1
                r.last_ack = ack

    def on_second(self, sec):
        """Called when a second closes. Every `window` seconds emits a health sample."""
        if self.window_start is None:
            return None
        if sec + 1 - self.window_start < self.hc.window:
            return None
        start, end = self.window_start, sec + 1
        active = [(k, d) for k, d in self.dirs.items() if d.w_segs > 0]
        need_span = self.hc.min_active * self.hc.window
        bulk = [x for x in active if x[1].w_segs >= self.hc.min_segments
                and (x[1].w_last - x[1].w_first) >= need_span]
        m = {"start": start, "end": end, "transfers": len(active), "bulk_transfers": len(bulk)}
        if bulk:
            (s, sp, dst, dp), d = max(bulk, key=lambda x: x[1].w_new)
            rtts = d.w_rtts
            span = max(d.w_last - d.w_first, 1.0) if d.w_first is not None else self.hc.window
            jitter = (statistics.fmean(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts)))
                      if len(rtts) > 1 else 0.0)
            m.update({
                "measured": f"{s}:{sp} -> {dst}:{dp}",
                "goodput_mbps": d.w_new * 8 / span / 1e6,
                "rtt_ms": statistics.median(rtts) if rtts else 0.0,
                "rtt_p90_ms": sorted(rtts)[int(0.9 * (len(rtts) - 1))] if rtts else 0.0,
                "handshake_rtt_ms": d.handshake_rtt,
                "jitter_ms": jitter,
                "loss": d.w_retx / d.w_segs,
                "data_segments": d.w_segs, "retransmissions": d.w_retx, "dup_acks": d.w_dupacks,
                "rtt_samples": len(rtts),
            })
        else:
            biggest = max((d.w_segs for _, d in active), default=0)
            m.update({"measured": None, "goodput_mbps": 0.0, "rtt_ms": 0.0, "rtt_p90_ms": 0.0, "handshake_rtt_ms": None,
                      "jitter_ms": 0.0, "loss": 0.0, "data_segments": biggest, "retransmissions": 0, "dup_acks": 0,
                      "rtt_samples": 0})
        m["diagnosis"], m["reason"] = diagnose(m, self.hc)
        self.samples.append(m)
        for d in self.dirs.values():
            d.reset_window()
        self.window_start = end
        for k in [k for k, d in self.dirs.items() if end - d.last > 120]:
            del self.dirs[k]
        for k in [k for k, t in self.syns.items() if end - t > 30]:
            del self.syns[k]
        return m
