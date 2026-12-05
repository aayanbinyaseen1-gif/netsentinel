"""The sensor program.

  Live capture (loopback lab; on Windows the interface is \\Device\\NPF_Loopback, see lab/net.py):
      python -m sensor --iface lo0 --learn 30
  Analyse / replay a recording (speed 1 = real time, 0 = as fast as possible):
      python -m sensor --pcap recordings/synthetic/demo_mixed.pcap --speed 1

Results go to the central server (default http://127.0.0.1:5050) with an API key.
If the server is unreachable they are kept in a local spool and sent later.
"""
import argparse
import json
import os
import re
import signal
import sys
import time

from .config import SensorConfig
from .detectors.statistical import Baseline
from .engine import Engine
from .uploader import Uploader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BASELINE = os.path.join(ROOT, "results", "baseline.json")


def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog="python -m sensor", description="Network traffic analyzer sensor")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="capture live on this interface (e.g. lo0, en0)")
    src.add_argument("--pcap", help="analyse a saved .pcap file")
    ap.add_argument("--bpf", help="capture filter, e.g. 'net 10.10.0.0/16'")
    ap.add_argument("--speed", type=float, default=1.0, help="replay speed for --pcap (0 = as fast as possible)")
    ap.add_argument("--no-retime", action="store_true", help="keep the recording's original timestamps")
    ap.add_argument("--server", default=os.environ.get("NS_SERVER", "http://127.0.0.1:5050"))
    ap.add_argument("--key", default=os.environ.get("NS_API_KEY", "lab-secret-key"))
    ap.add_argument("--sensor-id", default="lab-sensor-1")
    ap.add_argument("--run-id")
    ap.add_argument("--baseline", default=None, help="statistical baseline .json (default results/baseline.json)")
    ap.add_argument("--learn", type=int, default=0, help="learn the statistical baseline from the first N seconds")
    ap.add_argument("--config", help="JSON file with limits (see sensor/config.py)")
    ap.add_argument("--save-pcap", help="live mode: also record the capture to this .pcap")
    return ap.parse_args(argv)


def source_name(a):
    """Short name of what is being analysed. It becomes part of run and alert ids, which are
    used in web addresses, so device names such as Windows' \\Device\\NPF_Loopback are cleaned up."""
    if a.pcap:
        name = os.path.splitext(os.path.basename(a.pcap))[0]
    elif a.iface.endswith("NPF_Loopback"):
        name = "loopback"
    else:
        name = a.iface
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-")


def load_baseline(a):
    if a.learn:
        return None
    path = a.baseline or DEFAULT_BASELINE
    if os.path.exists(path):
        return Baseline.load(path)
    print(f"[sensor] no baseline at {path}: statistical detector will learn for 60 s first")
    a.learn = 60
    return None


def main(argv=None):
    a = parse_args(argv)
    cfg = SensorConfig.from_dict(json.load(open(a.config))) if a.config else SensorConfig()
    baseline = load_baseline(a)
    label = source_name(a)
    run_id = a.run_id or f"{a.sensor_id}-{label}-{time.strftime('%H%M%S')}"
    eng = Engine(cfg, run_id=run_id, sensor_id=a.sensor_id, baseline=baseline, learn_seconds=a.learn)
    spool = os.path.join(ROOT, "sensor", f"{a.sensor_id}.spool.sqlite")
    up = Uploader(a.server, a.key, spool).start()
    meta = {"source": f"replay {os.path.basename(a.pcap)}" if a.pcap else f"live {label}",
            "recording": os.path.relpath(a.pcap, ROOT) if a.pcap else None}

    stopping = {"flag": False}

    def stop(*_):
        stopping["flag"] = True
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    def ship():
        b = eng.take_batch()
        b.update(meta)
        up.enqueue(b)

    print(f"[sensor] run {run_id}  ->  {a.server}   (statistical: "
          f"{'learning ' + str(a.learn) + ' s' if baseline is None else 'baseline ' + baseline.source})")
    if a.pcap:
        replay(a, eng, ship, meta, stopping)
    else:
        live(a, eng, ship, stopping)
    ship()
    ok = up.flush(timeout=30)
    up.stop()
    print(f"[sensor] done: {eng.total_packets} packets, {len(eng.alerts)} alerts, "
          f"{'all results delivered' if ok else str(up.backlog) + ' batches still spooled'}")


def replay(a, eng, ship, meta, stopping):
    from .capture import read_pcap
    offset = None
    wall0 = time.time()
    last_ship = time.time()
    for rec in read_pcap(a.pcap):
        if stopping["flag"]:
            break
        if offset is None:
            offset = 0.0 if a.no_retime else (wall0 - rec.ts)
            meta["time_offset"] = offset
            first = rec.ts
        rec.ts += offset
        if a.speed > 0:
            due = wall0 + (rec.ts - offset - first) / a.speed
            while True:
                wait = due - time.time()
                if wait <= 0:
                    break
                if time.time() - last_ship >= 0.5:
                    if a.speed >= 1:
                        eng.advance(wall0 + (time.time() - wall0) * a.speed - 0.5)
                    ship()
                    last_ship = time.time()
                time.sleep(min(wait, 0.05))
        eng.process(rec)
        if time.time() - last_ship >= 0.5:
            ship()
            last_ship = time.time()
    eng.finish(drain=70.0 if not stopping["flag"] else 0)


def live(a, eng, ship, stopping):
    import queue
    from .capture import LiveCapture
    cap = LiveCapture(a.iface, a.bpf)
    writer = None
    if a.save_pcap:
        from scapy.utils import PcapWriter
        writer = PcapWriter(a.save_pcap, append=False, sync=True)
    try:
        cap.start()
    except Exception as e:
        print(f"[sensor] cannot capture on {a.iface}: {e}", file=sys.stderr)
        sys.exit(2)
    print(f"[sensor] capturing on {a.iface}" + (f" filter '{a.bpf}'" if a.bpf else ""))
    last_ship = time.time()
    try:
        while not stopping["flag"]:
            try:
                rec = cap.queue.get(timeout=0.2)
                eng.process(rec)
                if writer is not None and rec.raw is not None:
                    from scapy.layers.inet import IP
                    p = IP(rec.raw)
                    p.time = rec.ts
                    writer.write(p)
            except queue.Empty:
                pass
            if time.time() - last_ship >= 0.5:
                eng.advance(time.time() - 0.5)
                ship()
                last_ship = time.time()
    finally:
        cap.stop()
        if writer is not None:
            writer.close()
        eng.finish(drain=0)


if __name__ == "__main__":
    main()
