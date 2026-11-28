# Architecture

Two programs, as planned in `project_explained.md`: a **sensor** that watches traffic and
a **central server** that stores results and shows the dashboard.

```text
                 SENSOR  (python -m sensor)                              CENTRAL SERVER  (python -m server)
 ┌──────────────────────────────────────────────────────────┐        ┌───────────────────────────────────┐
 │ capture.py   Scapy AsyncSniffer (live) / PcapReader      │        │ app.py    Flask                   │
 │      │                                                   │        │   POST /api/ingest  (X-API-Key)   │
 │ parser.py    packet -> PacketRecord (addresses, ports,   │  HTTP  │   REST read APIs for the pages    │
 │              flags, seq/ack, raw IP bytes)               │  JSON  │   GET /stream  (Server-Sent Events)│
 │ protocols.py label: DNS, HTTP, HTTPS/TLS, SSH, ICMP ...  │ ─────► │ db.py     SQLite (WAL)            │
 │ flows.py     bidirectional flows + TCP state machine     │ batch  │   runs, seconds, flows, packets,  │
 │ rates.py     1-second counters per host                  │ every  │   alerts, health, labels, feedback│
 │ detectors/   rules.py + statistical.py -> Alert          │ 0.5 s  │ playground.py  re-analyse a       │
 │ health.py    goodput, RTT, jitter, loss -> diagnosis     │        │   recording with new limits       │
 │ engine.py    runs all of the above in time order         │        └──────────────┬────────────────────┘
 │ uploader.py  spool.sqlite queue -> POST, retry when down │                       │
 └──────────────────────────────────────────────────────────┘                       ▼
                                                                     Browser dashboard (static/js)
                                                                     Overview · Flows · Alerts · Why? · Results
```

## The path of one packet

1. **Capture**: Scapy delivers the packet. `parser.parse()` copies the fields we need into a
   small `PacketRecord` and keeps the raw IP bytes (needed later as evidence).
2. **Flow**: `FlowTable.update()` finds the conversation by its 5-tuple, in either direction,
   and advances the TCP state: `SYN_SENT → SYN_ACKED → ESTABLISHED → CLOSING → CLOSED`, or
   `REFUSED` (RST to a SYN), `TIMEOUT` (no SYN-ACK within 3 s), `RESET`. It emits an
   **attempt** event for every new connection and a **failed** event when one does not work.
3. **Rates**: `Rates` adds the packet to the current one-second bin (packets, bytes, per
   protocol, and per source host).
4. **Detection**: attempt and failure events go straight to the rule detector, so a burst
   alert can fire within the same second. When a second closes, the volume rule, the
   statistical detector and the health monitor look at that second.
5. **Output**: every 0.5 s the engine produces a batch (new seconds, changed flows, changed
   alerts with their evidence packets, health samples). The uploader stores it in the spool
   and sends it to the server.

## Design decisions

| Decision | Why |
|---|---|
| Time comes from packet timestamps | A saved `.pcap` and live capture run through identical code, so experiments on recordings are valid for live traffic too |
| Sensor and server are separate programs | Matches the design document; several sensors can report to one dashboard, each with its own `sensor_id` |
| Spool before sending | If the server is down the sensor keeps working; batches are delivered in order once it is back (tested in `tests/test_server.py`) |
| API key on ingest | Only our sensors can write results |
| Server listens on 127.0.0.1 | The dashboard is reachable only from this Mac |
| Server-Sent Events for live updates | One long HTTP response the server keeps writing to; simpler than WebSockets and enough for one-way pushes |
| Evidence stored as raw IP bytes | The alert's packets can be exported as a real `.pcap` (link type RAW) and opened in Wireshark |
| One alert per incident | An alert updates while the behaviour continues and clears when it stops, instead of flooding the page |
| Packet headers kept for the first 100 packets of each flow | Enough for the packet ladder on the Flows page without storing every flood packet |

## Dashboard pages

| Page | Shows | Main API |
|---|---|---|
| Overview | A one-sentence summary of what is happening, the live traffic trace with alert markers, protocol mix, top talkers, per-host risk, network health, the host map, live packets | `/api/overview`, `/api/graph`, `/stream` |
| Flows | Every conversation, searchable; click one to see its packet ladder | `/api/flows`, `/api/flows/<id>/packets` |
| Alerts | Every alert with its measured peak against its limit; false alarm tracker | `/api/alerts`, `/api/feedback/summary` |
| Why this alert? | The reason in words, the measurement crossing the limit, ground truth when known, the other detector's opinion, health at the time, evidence packets decoded byte by byte, `.pcap` download | `/api/alerts/<id>`, `/api/alerts/<id>/pcap` |
| Results | Detection rate, false-positive rate, delay, trade-off curve, attack timelines, health confusion matrix, threshold playground | `/api/results`, `/api/playground` |

## Security notes

- Ingest requires the API key (`NS_API_KEY`, default `lab-secret-key` for the lab; change it for anything else).
- The server only listens on localhost; the dashboard has no login because nobody else can reach it.
- Recordings the dashboard may open are restricted to the `recordings/` folder (path traversal is checked).
- Lab traffic generators refuse any destination outside `10.10.0.0/16`.
