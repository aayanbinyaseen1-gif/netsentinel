"""Network health estimated passively from captured TCP traffic.

For every 5-second window we measure, over all TCP data transfers:
  goodput  useful (new, not retransmitted) payload bytes delivered per second
  RTT      time from a data segment (or SYN) to the ACK (or SYN-ACK) that answers it
           (Karn's rule: retransmitted segments are never used for RTT)
  jitter   mean change between consecutive RTT samples
  loss     share of data segments that were retransmissions

Then explicit rules turn the measurements into a diagnosis.
These are estimates from what the sensor sees. RTT is measured from the sensor's position.
"""
import statistics
from collections import OrderedDict

from .parser import SYN, ACK

MOD = 1 << 32


class Dir:
    __slots__ = ("isn", "max_end", "outstanding", "last_ack", "last", "last_win")

    def __init__(self, isn, ts):
        self.isn = isn
        self.max_end = 0
        self.outstanding = OrderedDict()   # relative end seq -> send time
        self.last_ack = None
        self.last = ts


def diagnose(m, hc):
    """Rule table from project_explained.md section 7. Returns (label, reason)."""
    if m["data_segments"] < hc.min_segments or m["rtt_samples"] < hc.min_rtt_samples:
        return "Unclear", (f"Not enough data: {m['data_segments']} data segments and {m['rtt_samples']} RTT samples "
                           f"(need {hc.min_segments} and {hc.min_rtt_samples}). Run a large transfer to measure health.")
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
        self._reset()
        self.window_start = None
        self.samples = []

    def _reset(self):
        self.new_bytes = 0
        self.data_segs = 0
        self.retrans = 0
        self.dupacks = 0
        self.rtts = []
        self.flows = set()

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
            if not fl & ACK:
                self.syns[fwd] = ts
            else:
                t0 = self.syns.pop(rev, None)
                if t0 is not None:
                    self.rtts.append((ts - t0) * 1000)
            self.dirs[fwd] = Dir((rec.seq + 1) % MOD, ts)
            return

        d = self.dirs.get(fwd)
        if d is None:
            d = self.dirs[fwd] = Dir(rec.seq % MOD, ts)
        d.last = ts

        if rec.payload_len > 0:
            self.data_segs += 1
            self.flows.add(fwd)
            rel = (rec.seq - d.isn) % MOD
            end = rel + rec.payload_len
            if end <= d.max_end:
                self.retrans += 1
                d.outstanding.pop(end, None)        # Karn: no RTT from a retransmitted segment
            else:
                self.new_bytes += end - max(rel, d.max_end)
                d.max_end = end
                d.outstanding[end] = ts
                if len(d.outstanding) > 2000:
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
                    self.rtts.append((ts - sample) * 1000)
                elif rec.payload_len == 0 and r.last_ack == ack and r.max_end > ack:
                    self.dupacks += 1
                r.last_ack = ack

    def on_second(self, sec):
        """Called when a second closes. Every `window` seconds emits a health sample."""
        if self.window_start is None:
            return None
        if sec + 1 - self.window_start < self.hc.window:
            return None
        start, end = self.window_start, sec + 1
        span = max(end - start, 1)
        rtts = self.rtts
        jitter = statistics.fmean(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))) if len(rtts) > 1 else 0.0
        m = {
            "start": start, "end": end,
            "goodput_mbps": self.new_bytes * 8 / span / 1e6,
            "rtt_ms": statistics.median(rtts) if rtts else 0.0,
            "rtt_p90_ms": sorted(rtts)[int(0.9 * (len(rtts) - 1))] if rtts else 0.0,
            "jitter_ms": jitter,
            "loss": self.retrans / self.data_segs if self.data_segs else 0.0,
            "data_segments": self.data_segs, "retransmissions": self.retrans, "dup_acks": self.dupacks,
            "rtt_samples": len(rtts), "transfers": len(self.flows),
        }
        m["diagnosis"], m["reason"] = diagnose(m, self.hc)
        self.samples.append(m)
        self._reset()
        self.window_start = end
        # forget idle connections
        for k in [k for k, d in self.dirs.items() if end - d.last > 120]:
            del self.dirs[k]
        for k in [k for k, t in self.syns.items() if end - t > 30]:
            del self.syns[k]
        return m
