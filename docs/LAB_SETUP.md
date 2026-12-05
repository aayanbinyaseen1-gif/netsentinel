# The isolated lab (no virtual machine needed)

The design document used an Ubuntu VM purely as a safe testing ground. On macOS each of its
jobs has a built-in replacement, so the whole project runs natively on the MacBook Air M4.

| What the VM was for | What we use instead |
|---|---|
| Separate pretend computers (Linux network namespaces) | Extra addresses on the loopback interface `lo0`: 10.10.1.2 (client), 10.10.1.66 (attacker), 10.10.2.2 (server) |
| tc/netem delay, loss and speed limits | macOS **dummynet** (`dnctl` pipes, fed by a `pf` rule), wrapped in `lab/impair.sh` |
| nmap, hping3, iperf3 for test traffic | Our own Python scripts in `lab/live.py` (no installs needed) |
| Knowing exactly what was sent | Every attack records its start and end time (ground truth) |
| Repeatable experiments | The synthetic lab, `lab/synth.py`: labelled `.pcap` recordings, no sudo, seconds to build |

**Why this is isolated.** `lo0` is an internal interface: packets sent between these
addresses never reach Wi-Fi or any real network. The traffic scripts also refuse any
destination outside 10.10.0.0/16.

**Why the attacks are real.** The scripts open ordinary sockets. The macOS kernel builds every
SYN, closed ports really answer with RST, and HTTP requests really complete. The sensor
captures them from `lo0` exactly as Wireshark would.

## Two levels of lab

### 1. Synthetic lab (default, nothing to set up)

```bash
.venv/bin/python -m evaluation.run_eval
```

This generates 49 recordings in `recordings/synthetic/` and evaluates both detectors.
Replay any of them from the dashboard.

### 2. Live loopback lab (needs administrator rights once per boot)

```bash
./lab/setup_lab.sh
```

This adds the three addresses. It is the only step that needs `sudo`: changing an interface
is an administrator action. They disappear on restart, or remove them with
`./lab/teardown_lab.sh`.

Then either use the dashboard (**Start a session**, then **Capture live** on `lo0`, then the
lab traffic buttons), or a terminal:

```bash
.venv/bin/python -m sensor --iface lo0 --bpf 'net 10.10.0.0/16' --learn 60
```

and, in a second terminal:

```bash
.venv/bin/python -m lab.live demo
```

`--learn 60` makes the statistical detector learn this lab's normal traffic for the first
60 s; run `lab.live run normal --seconds 90` during that minute. The capture filter keeps
other loopback traffic (such as the dashboard itself) out of the analysis.

**Labelled live experiment** (records a clean capture, then eight labelled attacks, then
evaluates both detectors into `results/live_evaluation.json`, shown on the Results page):

```bash
.venv/bin/python -m lab.live experiment
```

### Network conditions with dummynet

```bash
./lab/impair.sh delay
./lab/impair.sh off
```

The modes are `healthy`, `bandwidth`, `delay`, `loss`, `congestion` and `off`.

Only TCP to and from the lab server's test port (10.10.2.2:5201) is affected. The rules are
loaded into their own pf anchor (`com.apple/netsentinel`), which the default macOS `pf.conf`
already includes, so your own firewall rules are untouched. `off` (also run by
`teardown_lab.sh`) removes the rules and pipes and releases the pf reference we took.

```bash
.venv/bin/python -m lab.live health
```

This runs a 20-second speed test under each condition in turn. Compare the dashboard's
health panel with `results/live_health_phases.json`.

## Live demo on Windows

No addresses need to be added: every 127.x.x.x address already works, so the lab uses
127.10.1.2 (client), 127.10.1.66 (attacker) and 127.10.2.2 (server). This traffic never leaves
the computer.

1. Install [Npcap](https://npcap.com) once. It lets programs capture packets.
2. Start the dashboard, then in a second terminal in the project folder:

   ```
   .\attack check      (confirms that capture works)
   .\attack learn      (once: 90 s of normal traffic for the statistical detector)
   ```

3. In the dashboard: **Start a session**, **Capture live**, **Loopback (lab)**, **Start sensor**.
4. Send traffic:

   | Command | What is sent | Rule limit it tests |
   |---|---|---|
   | `.\attack burst --count 40 --rate 4` | slow web requests | stays under the burst limit |
   | `.\attack burst` | 150 requests at 30 per second | more than 50 attempts in 10 s |
   | `.\attack brute` | 30 connections to a closed port | more than 10 failures in 60 s |
   | `.\attack flood --rate 0.5` | UDP at 0.5 MB/s | stays under the volume limit |
   | `.\attack flood` | UDP at 3 MB/s for 12 s | more than 1 MB/s for 5 s |
   | `.\attack scan` | 1024 ports | burst and failed connections |

All attacks come from one address, so a repeat within a short time extends the same alert, and
failures are counted over 60 s. Start a new session for a clean slate.

## Optional: a Linux VM (only if your instructor asks for tc/netem)

The code is unchanged in a VM. With the free UTM app on Apple Silicon:

1. Install Ubuntu Server 24.04 for ARM.
2. In the VM, install the tools:

   ```bash
   sudo apt install python3-venv tshark
   ```

3. Copy the project into the VM and run `./run.sh`.
4. Create namespaces with `ip netns add client` (and so on), connect them with a veth pair, and
   use `tc qdisc add dev veth0 root netem delay 100ms loss 2%` instead of `impair.sh`.
5. Capture on the veth interface:

   ```bash
   python -m sensor --iface veth0
   ```
