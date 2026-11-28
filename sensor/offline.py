"""Analyse a saved recording in one go (used by experiments, tests and the playground).

Parsing with Scapy is the slow part, so parsed records can be cached on disk:
re-running the detectors with different limits then takes a fraction of the time.
The cache is only a speed-up; delete results/cache/ and everything is re-parsed.
"""
import hashlib
import os
import pickle

from .capture import read_pcap
from .config import SensorConfig
from .engine import Engine

CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results", "cache")


def load_records(path, use_cache=True):
    st = os.stat(path)
    tag = hashlib.sha1(f"{os.path.abspath(path)}|{st.st_size}|{st.st_mtime_ns}|v2".encode()).hexdigest()[:16]
    cpath = os.path.join(CACHE_DIR, os.path.basename(path) + "." + tag + ".pkl")
    if use_cache and os.path.exists(cpath):
        with open(cpath, "rb") as f:
            return pickle.load(f)
    recs = list(read_pcap(path))
    if use_cache:
        os.makedirs(CACHE_DIR, exist_ok=True)
        with open(cpath, "wb") as f:
            pickle.dump(recs, f, protocol=pickle.HIGHEST_PROTOCOL)
    return recs


def analyze(path_or_records, cfg=None, baseline=None, detectors=("rule", "statistical"), learn_seconds=0,
            run_id=None, keep_packets=False, track_hosts=False):
    recs = load_records(path_or_records) if isinstance(path_or_records, str) else path_or_records
    eng = Engine(cfg or SensorConfig(), run_id=run_id or "offline", baseline=baseline, learn_seconds=learn_seconds,
                 detectors=detectors, keep_packets=keep_packets, track_hosts=track_hosts)
    for r in recs:
        eng.process(r)
    eng.finish()
    return eng
