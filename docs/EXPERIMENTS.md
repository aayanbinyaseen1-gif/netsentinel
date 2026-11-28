# Experiments and results

Reproduce everything with `.venv/bin/python -m evaluation.run_eval` (about 3 minutes the
first time). Raw numbers: `results/evaluation.json` and `results/summary.csv`.
The dashboard's **Results** page draws the same data.

## Lab traffic and labels

`lab/synth.py` generates labelled `.pcap` recordings of a small office LAN (192.168.10.0/24,
eight clients, web/file/SSH servers, Internet HTTPS sites). Background traffic is realistic
and bursty:

- page loads (DNS, then 1–8 parallel HTTPS downloads),
- SSH typing, NTP, ping,
- a broken printer that refuses connections,
- in some runs, a large legitimate backup download.

| Set | Runs | Used for |
|---|---|---|
| Training | 6 normal runs | learning the statistical baseline only |
| Test, normal | 8 normal runs (two include a 6 Mbit/s backup, one a 12 Mbit/s backup) | false positives |
| Test, attacks | 4 attack types × 3 intensities × 2 seeds = 24 runs | detection rate, delay, decay |
| Health | 5 network conditions × 2 seeds | diagnosis accuracy |

Attacks, from 192.168.10.66:

| Attack | Strong | Medium | Low |
|---|---|---|---|
| Port scan (SYN to many ports) | 500 ports at 200/s | 60 ports at 5/s | 16 ports, one every 6 s |
| Connection flood (full HTTP requests) | 400 at 50/s | 40 at 4/s | 20 at 2/s |
| Failed logins (refused or filtered) | 80 at 2/s | 20 at one per 4 s | 14 at one per 7 s |
| Volume flood (UDP) | 4 MB/s for 15 s | 1.5 MB/s for 8 s | 0.7 MB/s for 15 s |

"Medium" sits near the rule limits and "low" deliberately below them, to show where fixed limits stop working.

## Metrics

| Metric | Definition |
|---|---|
| Detection rate | incidents with at least one matching alert / incidents. A match has the same source, and fires between the first attack packet and 5 s after the last |
| False-positive rate | benign (host, 10-second window) units in which an alert fired / all benign units (5,430 units) |
| False alerts per hour | alerts matching no incident, per hour of test traffic |
| Alert delay | first matching alert − first attack packet. Detectors are compared only on attacks **both** caught |
| Alert decay | when the matching alert cleared − last attack packet (our interpretation of "how long after the end did the alert clear") |

## Results

| | Rule-based | Statistical (k = 3) | Both together |
|---|---|---|---|
| Detection rate, all attacks | **67 %** (16/24) | 42 % (10/24) | 67 % (16/24) |
| False-positive rate | 0.018 % (1 unit) | 0.018 % (1 unit) | 0.037 % |
| False alerts per hour | 0.9 | 0.9 | 1.9 |
| Normal runs with any alert | 1 of 8 | 0 of 8 | 1 of 8 |

Detected out of 2 runs each:

| Attack | Rule strong / medium / low | Statistical strong / medium / low |
|---|---|---|
| Port scan | 2 / 2 / 2 | 2 / 2 / 0 |
| Connection flood | 2 / 0 / 0 | 2 / 0 / 0 |
| Failed logins | 2 / 2 / 0 | 2 / 0 / 0 |
| Volume flood | 2 / 2 / 0 | 2 / 0 / 0 |

**Alert delay** (median, on the 10 attacks both detectors caught): rules 2.0 s,
statistical 1.5 s. Port scans: 1.02 s and 0.82 s. Failed logins: 6.7 s and 4.2 s.
The statistical detector reacts sooner because its 5-second window fills faster than the
rule's 60-second failure count. Neither is dramatically faster.

**Alert decay.** Rule alerts stay open for roughly their window length after an attack
ends (about 60 s for failures, 10 s for bursts), because the count has to drop back under
the limit. Statistical alerts clear after about 4–6 s (their 5-second window). Longer
windows give steadier alerts but slower clearing: a design trade-off.

**The false alerts, explained:**

- Rule: `normal_5`, a legitimate 12 Mbit/s (1.5 MB/s) backup from the file server. By
  volume alone it is indistinguishable from a flood. An allow-list of known servers would fix it.
- Statistical: in `brute_strong_1`, a normal client (192.168.10.14) opened more connections
  in 5 s than its own learned normal allows, during ordinary page loads.

## Threshold sweep (the trade-off curve)

| Rule limits | ×0.25 | ×0.4 | ×0.6 | ×0.8 | **×1** | ×1.5 | ×2 | ×5 |
|---|---|---|---|---|---|---|---|---|
| Detection | 100 % | 92 % | 92 % | 75 % | **67 %** | 50 % | 42 % | 33 % |
| False alerts / h | 439 | 127 | 10.3 | 1.9 | **0.9** | 0.9 | 0 | 0 |

| Statistical k | 1 | 1.5 | 2 | **3** | 4 | 6 | 8 |
|---|---|---|---|---|---|---|---|
| Detection | 100 % | 83 % | 75 % | **42 %** | 33 % | 17 % | 8 % |
| False alerts / h | 1564 | 549 | 104 | **0.9** | 0 | 0 | 0 |

At equal false-alarm rates the rules catch more in this lab: for example ×0.6 gives 92 % at
10 alerts/h, while the statistical detector needs k = 2 (104 alerts/h) for 75 %.

## Network health

40 five-second windows of the health recordings: **100 % diagnosed correctly** (8 windows each
of Healthy, Bandwidth limit, High delay, Random loss, Congestion). These synthetic conditions
are clean by construction, so this checks the measurement and the rule table. The live
dummynet test (`python -m lab.live health`) checks them against a real TCP stack.

## Conclusions

1. Well-chosen fixed limits are precise and easy to explain, but blind below the limit:
   every "low" attack except the slow scan was missed by both detectors.
2. The statistical detector needs no hand-picked limits and adapts per host, but in a
   bursty network it must be tuned (log scale, per-host baselines) to avoid many false
   alarms. Its weak spot is a **new** host, which can only be compared with the
   whole-network normal.
3. Combining both keeps the rules' coverage and adds the statistical detector's slightly
   faster reaction, for about one extra false alert per hour.
4. No detector separates a legitimate large backup from a slow flood by volume alone.

## Limitations

- Synthetic traffic is modelled, not recorded from a real office. The live loopback lab runs
  real TCP/IP stacks but on one machine.
- Two seeds per attack level gives small samples; percentages move in steps of 50 % per level.
- The IPv4 path is tested; IPv6 is parsed and counted but not exercised in the experiments.
