# Detection logic

Everything below is implemented in `sensor/` and covered by tests in `tests/`.
Limits live in `sensor/config.py` and can be changed in the dashboard's threshold playground.

## What counts as an attempt and as a failure

These events come from the flow table (`sensor/flows.py`):

| Event | When |
|---|---|
| **Connection attempt** | A TCP SYN (without ACK) that starts a new flow, or the first packet of a new UDP flow. A retransmitted SYN (same sequence number) is the *same* attempt, also when it is sent again after a refusal, as Windows does |
| **Failed: refused** | The other side answers the SYN with RST, meaning the port is closed |
| **Failed: no reply** | No SYN-ACK within 3 s, meaning the port is filtered or the host is down |
| **Failed: unreachable** | The destination answers a UDP packet with ICMP port unreachable (matched using the original header carried inside the ICMP message) |

## Rule-based detector (`sensor/detectors/rules.py`)

All rules count **per source address**, using sliding windows.

| Alert | Fires when | Checked | Evidence kept |
|---|---|---|---|
| Connection burst | more than **50** attempts in the last **10 s** | on every attempt | every SYN in the window |
| Repeated failed connections | more than **10** failures in the last **60 s** | on every failure | the SYN and the RST of each failed attempt |
| High traffic volume | more than **1 MB/s** sent for **5 seconds in a row** | when each second closes | sample packets from each of those seconds |

**Lifecycle.** One incident gives one alert. While the condition stays true, the same alert
updates its count, graph and evidence (up to 300 packets). It **clears** as soon as the
value falls back to the limit. If it comes back within 10 s, the same alert re-opens.

**Explanations** are built from the same numbers the rule used, plus hints about the pattern:

- Many ports on one host: *looks like a port scan*.
- Many hosts: *host sweep*.
- One service: *connection flood or brute-force tool*.
- Nearly all failures to one host:port: *like repeatedly trying a locked door*.

A port scan usually triggers both the burst and the failure rule, as the design document predicted.

## Statistical detector (`sensor/detectors/statistical.py`)

The advanced extension. Instead of fixed limits it **learns what normal looks like** from
clean traffic and flags values far above it.

1. **Features.** For every active host, every second, summed over the last 5 s: connection
   attempts, failures, and bytes sent.
2. **Learning.** On clean training traffic only (never on the traffic being tested), it stores
   the mean and standard deviation of each feature, both for the whole network and for each
   host seen at least 30 times. Running mean and variance use Welford's method, and several
   training recordings are merged with the parallel-variance formula.
3. **Detection.** `z = (value − mean) / std`. If `z > k` (default **k = 3**, the design
   document's "more than 3 standard deviations"), an alert fires. Known hosts are compared
   with their **own** normal; unknown hosts (such as a new attacker) with the whole network's.

Two refinements were needed, and both came out of the experiments:

- **Log scale.** Traffic counts are heavy-tailed: a browser opening 8 parallel connections
  is normal but rare. On raw numbers, "3 σ" lands at only 12.6 attempts per 5 s, and the
  detector raised **268 false alerts per hour**. Computing the statistics on `log(1 + x)`
  fixed that while keeping k = 3. Explanations convert the limit back into normal units
  ("the normal range ends at 26.5 attempts").
- **Per-host baselines.** Servers and laptops behave very differently. One shared normal for
  bytes sent gave a useless limit of 16.5 MB per 5 s. With per-host baselines, the false
  positive rate at k = 2 fell from 8.8 % to 1.9 %.

A standard deviation floor (0.5 in log units) stops a feature that was always 0 in training
from making every single event "infinitely unusual".

## Network health (`sensor/health.py`)

Health is judged only during **large, sustained transfers** (at least 30 data segments, sending
for at least half of a 5-second window). Light browsing uses little bandwidth because nobody
asks for more, so its low speed says nothing about the network.

For the largest such transfer in each window:

| Measure | How |
|---|---|
| Goodput | New (not retransmitted) payload bytes per second while the transfer was active |
| RTT | Time from a data segment to the ACK that covers it (median), and SYN to SYN-ACK. Karn's rule: retransmitted segments are never timed |
| Jitter | Mean change between consecutive RTT samples of that transfer |
| Loss | Retransmitted segments / data segments |

Diagnosis (thresholds in `HealthConfig`: low speed < 8 Mbit/s, high delay > 60 ms, high jitter > 15 ms, high loss > 2 %):

| Result | Rule |
|---|---|
| Unclear | no large sustained transfer, or too few RTT samples |
| Congestion | low speed **and** high delay **and** high jitter |
| Random loss | high loss without high delay |
| High delay | high delay, steady, speed fine |
| Bandwidth limit | low speed, normal delay and loss |
| Healthy | nothing abnormal |

RTT is measured from the sensor's position. It is the full round trip when the sensor sits
next to the sender, as on the loopback lab, and only the local part when it sits next to the
receiver. The dashboard shows health at the time of an alert *for context only*: it does
not prove the alert caused it.

## Risk score (dashboard)

Each alert adds points to its source host: high 40, medium 20, times 0.75 for statistical
alerts. Points fade with a 2-minute half-life once the alert has cleared, capped at 100.
