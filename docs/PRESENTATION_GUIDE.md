# Presentation guide

A running order for a 7–10 minute demo, with the questions examiners are
likely to ask.

## Before you start (5 minutes before)

1. Run `./run.sh`. The dashboard opens at http://127.0.0.1:5050.
2. Optional, for the live part: `./lab/setup_lab.sh` (asks for your password once).
3. Set the browser to full screen. The layout is designed for 1280–1920 px wide.
4. If anything misbehaves, the replayed recordings need no network, no sudo and no setup.
   They are your safe fallback.

## Presentation mode (recommended)

Open **http://127.0.0.1:5050/present**, or click **Present** at the bottom of the dashboard's
sidebar. It is a full-screen slideshow built into the app: every slide has one animation that
explains one idea, using the project's real data, and slide 8 runs the live demo inside the slides.

| Key | Does |
|---|---|
| → or Space (or click) | next animation step, then the next slide |
| ← | back |
| F | full screen |
| N | "what to say" notes for the current slide (they show on the same screen, so only open them when the projector isn't mirroring your laptop, or rehearse with them) |
| D | back to the dashboard |

| Slide | Shows | Steps |
|---|---|---|
| 1 NetSentinel | title; packets streaming past, an attacker caught | – |
| 2 What a packet is | a real captured packet splitting into its header fields | 4 |
| 3 The TCP handshake | open port (SYN, SYN-ACK, ACK, data) next to closed port (SYN, RST) | 1 |
| 4 What an attack looks like | an office network, then a port scan, failed logins and a flood (illustration) | 3 |
| 5 Detector 1: rules | a sliding 10-second window counting attempts until the alert fires | 2 |
| 6 Detector 2: learning normal | normal traffic piling into a bell curve, the attacker far outside 3σ | 2 |
| 7 Network health | a pipe under five conditions, with the real live measurements | 4 |
| 8 Live demo | click **Start the live demo**: the real sensor replays the office recording at 2× speed | – |
| 9 Results | detection rates counting up, the caught/missed grid, the live lab | 3 |
| 10 The trade-off | the threshold curve drawing itself; drag the slider | 2 |
| 11 What we learned | four conclusions, then questions | 4 |

On the live demo slide the four attacks arrive about 12 s, 25 s, 55 s and 70 s after you click
Start. Each alert appears as a red banner with the analyzer's own sentence, and as a card on the
right; clicking a card opens its "Why this alert?" page in a new tab, which is a good moment to
show the evidence packets. The demo needs the recordings that `./run.sh` generates on its first run.

## Demo script (dashboard only)

The recording's four attacks happen **25 s, 50 s, 110 s and 140 s** after you start the replay
(port scan, failed logins, volume flood, connection flood), each from its own attacker address.

| When | Do | Say |
|---|---|---|
| Start | Show the Overview | "NetSentinel is a security camera for a network: it watches packets, groups them into conversations, raises alerts and explains why." |
| 0:00 replay | Start a session, Replay a recording, *Office day with four attacks*, real time | "This is a recording of an office LAN with eight people browsing. We know exactly what was sent, which is the ground truth." |
| 0:10 | Point at the trace and the live packets | "Each spike is someone loading a web page: a DNS query, then several parallel HTTPS connections." |
| 0:25 | The port scan starts: the headline turns red, a toast appears | "192.168.10.66 is probing 500 ports. Closed ports answer RST, so it trips both the burst rule and the failed-connections rule." |
| 0:35 | Click the toast to open **Why this alert?** | Walk down the page: the sentence, the measurement crossing the amber limit, the alert firing within a fraction of a second, the ground truth, the second opinion from the statistical detector |
| 1:20 | Click an RST evidence packet | "Here are the raw bytes: IP header in blue, TCP header in amber. The flags are ACK + RST, the closed port answering." Download the `.pcap` and open it in Wireshark if there is time |
| 1:50 | **Overview** again (the failed-logins alert from .77 has arrived), then **Flows**, filter *Failed* | "These refused connections are the evidence the rule counted." Open a normal HTTP flow: "This ladder is the TCP handshake from the textbook: SYN, SYN-ACK, ACK, then the request." |
| 1:50–2:30 | Back to the Overview for the volume flood | Point at the flood plateau in the trace and the network map, where attackers turn red |
| 3:00 | **Results** while the connection flood plays out | "We evaluated on 32 labelled runs. Rules caught 67 %, the statistical detector 42 %, both with under one false alert per hour." Then the trade-off curve: "lowering limits catches more but costs false alarms" |
| 4:30 | Threshold playground: *burst medium 1*, burst limit 50 → 30, Re-analyse | "With the default limit this medium-intensity flood was missed. Lowering the limit catches it, and here without new false alarms." |
| 5:30 | Optional live part: Capture live on lo0, then **Port scan** in the lab traffic buttons | "These are real packets from the macOS kernel on an isolated loopback lab." |
| 6:30 | Results again: the timelines and the health confusion matrix | Conclusions (below) |

**Health demo, if asked:** replay *Speed test through five network conditions* at 2×. The
health card walks through Healthy, Bandwidth limit, High delay, Random loss and Congestion.

## Key messages

1. Every alert is explainable: a sentence, the number against its limit, and the packets as proof.
2. Two detectors compared honestly on labelled data, with training and test traffic kept separate.
3. Neither detector catches attacks designed to stay under the limits. We show that instead of hiding it.
4. Experiment-driven fixes: the statistical detector first raised 268 false alerts per hour.
   Log-scaling and per-host baselines brought that down to about 1.

## Likely questions

**Is this a real IDS like Snort?** No. Snort matches signatures of known attacks; we detect
behaviour (rates, failures, volume) with our own code. The assignment requires our own
logic, and behaviour-based rules are easier to explain.

**How do you know a connection failed?** The TCP handshake. SYN answered by RST means
refused. No SYN-ACK within 3 s means timeout. For UDP, an ICMP port-unreachable message,
which we match to the original flow using the header copy inside the ICMP packet.

**Why does a port scan trigger two rules?** It makes many connection attempts (burst) and
most ports are closed, so most attempts fail (failures).

**What is a flow exactly?** All packets sharing protocol, source and destination addresses
and ports, in both directions. We sort the two endpoints so A→B and B→A map to the same key.

**Why log scale for the statistical detector?** Counts are heavy-tailed: mostly small,
occasionally large but harmless. A normal distribution fitted to raw numbers puts the 3σ
limit too low. On a log scale ten times more traffic is a fixed step, which matches how
traffic actually varies.

**Why not just learn per host?** We do, for known hosts. A brand-new host (like an attacker)
has no history, so it is compared with the whole network: that is the main weakness.

**How is the evaluation fair?** The baseline is learned only from training runs. Each
detector is judged on the same test recordings. Delays are compared only on attacks both
caught. False positives are counted on normal runs too.

**What is alert decay?** How long after the attack ends the alert clears. Rules clear after
about their window length (60 s for failures), statistical alerts after about 5 s.

**How do you measure RTT without sending probes?** By timing each data segment until the ACK
that covers it, and SYN to SYN-ACK. Retransmitted segments are skipped (Karn's rule) because
we cannot tell which copy was acknowledged.

**Why is Unclear shown during browsing?** Low traffic does not mean a slow network; nobody is
asking for more. We only judge health during large, sustained transfers.

**Did you need a VM?** No. Loopback aliases replace the namespaces and macOS dummynet replaces
tc/netem. The traffic is real kernel TCP/IP and never leaves the Mac.

**What happens if the server is down?** The sensor keeps analysing and stores batches in a
local SQLite spool, then delivers them in order when the server returns. This is tested
automatically.

**Could it run on a real network?** Yes. Point the sensor at `en0`, or at a switch mirror
port, or upload a `.pcap`. Only monitor networks you own or are allowed to monitor.

## If something goes wrong

| Problem | Fix |
|---|---|
| Dashboard shows nothing | Start a session, then replay *Office day with four attacks* |
| "Sensor starting" never turns online | Open the session menu; the sensor's last log lines are shown there |
| Lab buttons are disabled | Run `./lab/setup_lab.sh`, then reopen the menu |
| A stale page after editing files | Reload the browser (static files are never cached) |
| Port 5050 busy | Run `PORT=5051 ./run.sh` |
