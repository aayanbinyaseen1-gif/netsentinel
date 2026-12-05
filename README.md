# NetSentinel: Network Traffic Analyzer with Explainable Alerts

Computer Networks (EE347) project #5. NetSentinel captures packets, groups them into
flows, measures traffic rates, labels protocols, and raises alerts for **connection bursts**,
**repeated failed connections** and **unusually high traffic volume**. Every alert says *why*
it fired in plain words and keeps the packets that prove it. A second, **statistical**
detector learns what normal traffic looks like and is compared with the rule-based one on
labelled lab traffic. A health monitor estimates goodput, RTT, jitter and loss during large
transfers.

All detection logic is our own code. No intrusion detection system is used.

## Run it

```bash
./run.sh
```

The first run creates the Python virtual environment, generates the labelled lab recordings
and runs the evaluation (about 3 minutes). After that it starts the dashboard at
http://127.0.0.1:5050 in a few seconds. Nothing in `run.sh` needs administrator rights.

For a presentation, open http://127.0.0.1:5050/present (or **Present** in the sidebar): an
animated slideshow that explains the project and runs the live demo. See
`docs/PRESENTATION_GUIDE.md`.

In the dashboard, choose **Start a session**, then **Replay a recording**, then
**Office day with four attacks**, and watch the alerts arrive.

## What is where

| Folder | What it does |
|---|---|
| `sensor/` | The sensor program: capture, parsing, flows, rates, both detectors, health, evidence, upload |
| `server/` | The central server: Flask API with an API key, SQLite storage, live push (SSE), dashboard |
| `lab/` | The isolated lab: synthetic labelled recordings and the live loopback lab scripts |
| `evaluation/` | Detection rate, false-positive rate, alert delay and decay; threshold sweeps |
| `tests/` | 25 unit and integration tests (`.venv/bin/python -m pytest`) |
| `docs/` | Architecture, detection logic, experiment results, lab setup, presentation guide |
| `results/` | Evaluation output (`evaluation.json`, `summary.csv`, learned `baseline.json`) |

## Commands

| Command | Purpose |
|---|---|
| `./run.sh` | Set up (first time), then start the dashboard |
| `.venv/bin/python -m evaluation.run_eval` | Regenerate the labelled lab and re-run the full evaluation |
| `.venv/bin/python -m sensor --pcap FILE --speed 1` | Replay a recording through the sensor (in real time) |
| `.venv/bin/python -m sensor --iface lo0 --bpf 'net 10.10.0.0/16' --learn 60` | Capture live on the loopback lab |
| `./lab/setup_lab.sh` / `./lab/teardown_lab.sh` | Add / remove the loopback lab addresses (needs sudo) |
| `.venv/bin/python -m lab.live demo` | Real attacks on the loopback lab, while the sensor captures |
| `.venv/bin/python -m lab.live experiment` | Labelled live experiment, evaluated like the synthetic one |
| `./lab/impair.sh delay` (then `off`) | Add delay / loss / a speed limit to lab transfers (needs sudo) |

## Requirements

macOS (built and tested on a MacBook Air M4, Apple Silicon) with Python 3.14. Linux also
works for everything except `impair.sh`, which uses macOS dummynet. Python packages are
pinned in `requirements.txt` and installed only inside `.venv/`: Scapy 2.8.0, Flask 3.1.3,
requests 2.34.2, pytest 9.2.0. Live capture needs permission to read `/dev/bpf*`; installing
Wireshark grants this through its ChmodBPF helper, which is why no `sudo` is needed to capture.
No virtual machine is needed (see `docs/LAB_SETUP.md`).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the sensor and the server fit together
- [docs/DETECTION_LOGIC.md](docs/DETECTION_LOGIC.md): every rule, the statistical detector and the health rules
- [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md): methodology and results
- [docs/LAB_SETUP.md](docs/LAB_SETUP.md): the isolated lab without a VM (and with one, optionally)
- [docs/PRESENTATION_GUIDE.md](docs/PRESENTATION_GUIDE.md): a demo script and likely viva questions
