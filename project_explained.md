# Network Traffic Analyzer with Explainable Alerts

A from-scratch explanation in simple language. This describes the **planned design**. Numbers are starting values that we will tune by testing.

## 1. What are we building?

A **security camera for a network**. It:

1. Watches data moving to and from a computer.
2. Summarises who is talking to whom.
3. Raises an alert when something looks suspicious.
4. Explains **why**, and shows the proof.
5. Estimates whether the network is healthy.

It is a lightweight monitor for small labs and offices. It is not a full intrusion detection system, and it does not block attacks.

## 2. Basic words

| Word | Simple meaning |
|---|---|
| Packet | A small parcel of data sent over a network |
| IP address | A computer's address |
| Port | A numbered door on a computer, used by a particular service |
| Protocol | The rules two computers use to talk (TCP, UDP, DNS, HTTP) |
| Flow | All packets belonging to one conversation |
| Alert | A warning that something looks unusual |
| Evidence | The packets that caused an alert |
| `.pcap` file | A saved recording of packets |

## 3. The flow: from packet to dashboard

```text
  Network traffic  (live, or a saved .pcap file)
          |
          v
  1. Capture packets
          |
          v
  2. Group them into flows
          |
          v
  3. Calculate rates and identify protocols
          |
          v
  4. Detect: rules + statistics + network health
          |
          v
  5. Save results and evidence
          |
          v
  6. Show everything on a web dashboard
```

| Step | What happens |
|---|---|
| Capture | Read each packet's time, addresses, ports, protocol, size and TCP flags |
| Flows | Packets with the same two addresses, two ports and protocol form one conversation, in both directions |
| Rates | Count packets and bytes per second |
| Protocols | Label traffic as ICMP, DNS, HTTP, HTTPS/TLS, SSH or other TCP/UDP |
| Detect | Check for suspicious behaviour and network problems |
| Save | Store flows, alerts and evidence packets in a database |
| Show | Display charts, tables and explanations in the browser |

### Example

1. A computer tries to connect to a closed port 30 times.
2. The analyzer sees 30 requests, each refused.
3. The rule allows only 10 failures in 60 seconds.
4. An alert appears: "10.10.1.2 had 11 failed connections in 60 s (limit 10)."
5. The count keeps updating while the attempts continue.
6. Clicking the alert shows the packets that prove it.

## 4. Architecture

The project has two programs.

```text
   SENSOR                                   CENTRAL SERVER
   (watches traffic)                        (shows results)

   Capture packets                          Receives data (Flask API)
   Build flows              HTTP + key      Stores it (SQLite)
   Run detectors        ------------------> Serves the dashboard
   Collect evidence                                  |
                                                     v
                                                  Browser
```

| Part | Job |
|---|---|
| **Sensor** | Does the capturing and analysis. Needs administrator permission |
| **Central server** | Receives results, stores them and shows the website |

Why separate them?

- Later, the server can be online while sensors run elsewhere.
- Several sensors can report to one dashboard, each with its own `sensor_id`.
- If the server is unreachable, the sensor saves data and sends it later.

## 5. What is the VM for?

Capturing packets does **not** require a VM. The VM is our **safe testing ground**.

A **virtual machine (VM)** is a pretend computer running inside a real one. We run Ubuntu Linux in a VM on the MacBook.

We use it to:

- create suspicious traffic without affecting anyone,
- know exactly what we sent, so we can judge each alert,
- use Linux tools that add delay, packet loss and speed limits.

### Inside the VM

Linux **network namespaces** act as separate pretend computers. We need only one VM.

```text
 Ubuntu VM

   client  ------------->  router  ------------->  server
   10.10.1.2                                       10.10.2.2
   creates traffic         can add delay,          test services
                           loss, speed limits      + SENSOR
                                                       |
                                                       | separate link
                                                       v
                                                   central server
                                                   and dashboard
```

The lab has no route from these pretend computers to outside networks. The separate link carries results from the sensor to the dashboard.

## 6. What it detects

### Rule-based detector

We set clear limits. Crossing one raises an alert.

| Alert | Starting rule, per source address | Like in real life |
|---|---|---|
| Connection burst | More than 50 connection attempts in 10 s | Ringing a doorbell rapidly |
| Repeated failed connections | More than 10 failures in 60 s | Repeatedly trying a locked door |
| High traffic volume | More than 1 MB/s for 5 s in a row | A flood of parcels |

A **port scan** (trying many ports) can trigger the first two.

### Statistical detector

Instead of fixed limits, it first **learns what normal looks like** from clean traffic. It then flags values far above normal, more than 3 standard deviations. It watches connection attempts, failures and bytes sent.

We compare both detectors on the same recordings.

## 7. Network health

The analyzer also estimates the network's condition during large data transfers.

| Measure | Meaning |
|---|---|
| Goodput | Useful data delivered per second |
| RTT | Time for data to go out and a reply to return |
| Jitter | How much that time varies |
| Loss | How often data appears to need resending |

| Result | Typical signs |
|---|---|
| Healthy | Everything near normal |
| Bandwidth limit | Low speed, normal delay and loss |
| High delay | Long, steady delay with normal speed |
| Random loss | High loss without high delay |
| Congestion | Low speed, high delay and high variation |
| Unclear | Not enough data, or no clear match |

These are estimates from captured traffic. The categories are inspired by a friend's Bifrost proposal, which sends its own test traffic. Our method and code are separate.

## 8. Features

### Core

- Live capture and `.pcap` file analysis
- Flow summaries, traffic rates and protocol labels
- Three rule-based alerts
- Statistical anomaly detector
- Packet evidence for every alert
- Web dashboard

### What makes it stand out

- **"Why this alert?" page:** plain explanation, observed value against the limit, a graph and the evidence
- **Evidence download:** open an alert's packets in Wireshark
- **Network health panel:** see network condition at the time of an alert (this does not prove the alert caused it)

### Optional, after the core works

- **Threshold playground:** change limits, replay a recording and compare results
- **Attack timeline:** real attack periods beside detected alerts
- **Risk score:** a score per computer that fades over time
- **False alarm button:** track which rule is wrong most often
- **Live network map**

### Dashboard pages

| Page | Shows |
|---|---|
| Overview | Traffic chart, protocols, active alerts, health |
| Flows | List of conversations |
| Alerts | Current and past alerts |
| Why this alert? | Reason and evidence |
| Results | Comparison of the two detectors |

## 9. Testing and evaluation

```text
Start recording -> run normal or suspicious traffic -> note start and end times
        -> analyze the recording -> compare alerts with what really happened
```

| Metric | Question it answers |
|---|---|
| Detection rate | What share of suspicious runs did we catch? |
| False positive rate | How often did normal traffic raise an alert? |
| Alert delay | How long after the start did the alert appear? |
| Alert decay | How long after the end did the alert clear? (our interpretation, to confirm) |

For network health, we create each condition on the router and check how often the diagnosis is correct.

## 10. Tools

| Tool | Used for |
|---|---|
| Python | Main programming language |
| Scapy | Reading packets |
| tcpdump, tshark | Recording packets and checking our counts |
| SQLite | Database |
| Flask | API and website |
| nmap, curl, iperf3, hping3 | Creating test traffic |
| tc/netem | Adding delay, loss and speed limits |

All detection logic is our own project code. We do not use a ready-made intrusion detection system.

## 11. Future deployment

| Place the sensor on | It can see |
|---|---|
| A server | That server's traffic |
| A Linux gateway, such as a Raspberry Pi | Traffic of devices connected through it |
| A switch mirror port | Copies of traffic from chosen ports |
| An uploaded `.pcap` file | Whatever was recorded |

Later we can package it with Docker, add HTTPS and logins, and use a larger database. Only monitor networks you own or are authorized to monitor.

## 12. Build order

1. Set up the project and the lab.
2. Capture packets and build flows.
3. Add the database, API and basic dashboard.
4. Add the three rules and evidence.
5. Write traffic scripts and labels.
6. Measure the rule-based results.
7. Add and compare the statistical detector.
8. Add network health.
9. Add extra features and deployment.

## 13. Explain it in 30 seconds

> Our project captures network packets and groups them into conversations. It detects connection bursts, repeated failures and unusually high traffic using both rules and statistics. Each alert explains why it appeared and shows the packets as proof, on a web dashboard. We test it in an isolated lab inside a virtual machine, where we know exactly which traffic is normal and which is suspicious.
