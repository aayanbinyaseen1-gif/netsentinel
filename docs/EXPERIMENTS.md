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
are clean by construction, so this checks the measurement and the rule table.

### Live health test (real TCP through dummynet on lo0)

`python -m lab.live health` runs a 20-second upload under each condition, created with
`lab/impair.sh`. Only 5-second windows entirely inside a condition are scored. Per-window data
is in `results/live_health.json`.

| Condition (what dummynet did) | Diagnoses, run 1 | Measured |
|---|---|---|
| Healthy (50 Mbit/s link) | Healthy ×3 | 49.8 Mbit/s, loss 0.1 % |
| High delay (+75 ms each way) | High delay ×3 | RTT 75 ms, jitter 0.2 ms |
| Random loss (3 % of data packets dropped) | Random loss ×3 | 6 % retransmitted |
| Bandwidth limit (3 Mbit/s, 10-packet queue) | Random loss, Bandwidth limit, Random loss | 2.9 Mbit/s, loss 1.7–7.6 % |
| Congestion (3 Mbit/s, long queue, two flows) | Bandwidth limit ×2, Congestion | RTT 40 ms, then over 4 s |
| **Total** | **11 of 15 correct (73 %)** | |

What the live test taught us:

- **Measurement works on a real TCP stack.** Speed, delay and loss came out where dummynet set them.
- **A real bottleneck also drops packets.** A full queue at the speed limit drops the
  overflow, so a bandwidth limit shows 2–8 % loss. Our rule table calls any loss above 2 %
  without high delay "Random loss", so it cannot always tell the two apart. The synthetic test
  missed this because its bandwidth limit had no loss.
- **Congestion depends on the queue filling up.** On loopback each segment is 16 KB, so the
  queue first stays short (looks like a bandwidth limit), then becomes huge (RTT over 4 s).
- **The RTT is one-way delay plus a little.** dummynet adds 75 ms to each direction, but the
  sensor sees the data after its delay and the ACK before its delay, so it measures 75 ms, not
  150 ms. This is the "it depends where the sensor sits" effect described in DETECTION_LOGIC.md.

A second run clamped segments to Ethernet size (1448 bytes). On loopback that capped the sender
near 8 Mbit/s, right at the "low speed" limit, and only 8 of 15 windows were correct, so the
change was reverted. The diagnosis rules were not changed to fit these results.

## Live loopback lab

`python -m lab.live experiment` repeats the test with real kernel TCP/IP on `lo0`
(attacker 10.10.1.66, client 10.10.1.2, server 10.10.2.2). The statistical baseline is learned
from a separate 90 s clean live capture. Eight labelled attacks run over normal browsing:
four "strong" ones above the rule limits and four slower ones near or below them.

| Attack | Rule | Statistical |
|---|---|---|
| Port scan, 400 ports at 200/s | caught, 0.06 s | caught, 0.75 s |
| Failed logins, 25 at 2/s | caught, 5.1 s | caught, 2.2 s |
| Volume flood, 3 MB/s for 10 s | caught, 4.6 s | **missed** |
| Connection flood, 120 HTTP requests at 30/s | caught, 1.9 s | caught, 2.5 s |
| Slow scan, 40 ports at 3/s | caught, 3.4 s | caught, 2.0 s |
| Slow failed logins, 14 at one per 4 s | caught, 40 s | missed |
| Low flood, 0.7 MB/s for 12 s | missed (below 1 MB/s) | missed |
| Low connection flood, 40 at 4/s | missed (below 50 per 10 s) | missed |
| **Total** | **6 of 8, 0 false alerts** | **4 of 8, 0 false alerts** |

The live results follow the same pattern as the synthetic ones: the rules miss exactly what is
below their limits, and the statistical detector reacts slightly faster when it does fire.

**Why the statistical detector missed the 3 MB/s flood.** The attacker is a new host, so it is
compared with the whole network's normal. That normal mixes the lab server's large HTTP replies
with the client's small requests, so the spread is wide and the 3σ limit lands at about
17 MB per 5 s, above the flood's 15 MB. This is the "new host" weakness described in the conclusions.

**A test-design lesson.** The first version of this experiment ran the attacks 15 s apart,
all from the same attacker address. The failure rule counts over 60 s, so its alert from the
first scan stayed open and the later failed-login attacks only extended that alert. One alert
per ongoing incident is the intended behaviour, but the matching then credited only the first
attack (rules 3 of 8). The current version leaves 70 s of quiet after each attack that causes
failed connections. No limit was changed. The first run is kept in
`results/live_evaluation_v1_overlapping.json`.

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

- Synthetic traffic is modelled, not recorded from a real office. The live loopback lab (one run, eight attacks) runs
  real TCP/IP stacks but on one machine.
- Two seeds per attack level gives small samples; percentages move in steps of 50 % per level.
- The IPv4 path is tested; IPv6 is parsed and counted but not exercised in the experiments.
- Live health diagnosis is 73 % (11 of 15 windows): bandwidth limits with packet drops and
  congestion are the weak cases (see "Live health test").
