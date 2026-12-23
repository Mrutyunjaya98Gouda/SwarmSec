# Benchmarks

Measured on 23 December 2026 on a shared cloud machine: Intel Xeon at 2.30 GHz, 4 cores, 15 GB memory, Linux, Node 22.24.0, Python 3.12.3. All programs ran on this one machine, so no real network is included. Other machines give other numbers. Repeat them with:

```bash
npm run benchmark                             # desktop app and relay, about 30 seconds
PYTHONPATH=src python -m tests.benchmark      # node and registrar, about 30 seconds, needs requirements-dev.txt
```

## Desktop app and relay

| What | Result |
|---|---|
| Check and store reports, up to 1,000 in the store | 1,407 per second |
| Check and store reports, up to 20,000 in the store | 2,205 per second |
| Rank 250 indicators from 1,000 reports | 16 ms |
| Rank 5,000 indicators from 20,000 reports, the most that the app keeps | 248 ms |
| Save an own report with 20,000 in the store | 62 ms |
| Open that store at the start | 159 ms (31 MB) |
| 31 members join a session, one after the other | 228 ms |
| Relay, 5 reports per second to 31 members | All arrive, 99 % within 5 ms |
| Relay, 100 reports per second to 31 members | All arrive, 99 % within 3 ms |

## Node and registrar

| What | Result |
|---|---|
| Check a registrar's log with 5,000 credentials at the first contact | 1.2 s |
| Registrations, 8 at a time | 173 per second |
| Reports checked, stored and passed on, 8 at a time | 253 per second |
| Health check in the meantime | 112 ms, worst 168 ms |
| Rank 700 indicators from 2,000 reports | 117 ms |
| Flood of reports with wrong signatures, 32 at a time | 612 per second refused |
| Health check in the meantime | 53 ms, worst 156 ms |
| Memory of the node with 2,000 reports | 85 MB |
| Restart with all reports, until healthy | 0.9 s |

A node with many reports, measured with Python 3.13.18 and `python -m tests.benchmark_full 100000`, while somebody watches the ranking and new reports arrive:

| What | 20,000 reports | 100,000 reports, the most that a node keeps |
|---|---|---|
| Any other answer in the meantime | 15 ms, worst 139 ms | 17 ms, worst 446 ms |
| Ranking after a change | 1.1 s | 6.0 s |

## What happens under load

- **App:** a sender can store at most 2,000 reports and all together 20,000. Then the oldest reports of the loudest senders make room. Own reports are always kept. A report from somebody else is on the disk within half a second. After a crash in that time, the other members send it again.
- **Relay:** a member may send 30 frames per second, twice as many for a moment. More are dropped, with an error to the sender. The host may send that many for each member, because it writes to all of them when somebody comes or leaves. One address may open 30 connections per minute.
- **Node:** a sender may send 5 reports per minute. The node fetches what it missed from its peers every minute. It keeps at most 10,000 reports from one sender and 100,000 in all. Then the oldest report of the loudest sender makes room. If there is none, it answers 507.
- **LAN session:** the host's laptop passes messages on. This was tested with 32 participants on one machine, not on a real network.

## What the first run found

Ranking 20,000 reports took 74 seconds, and the window did not react in the meantime. A few hostile members could have caused that. It now takes a quarter of a second, with the same scores in 3,000 random cases.

A session over the relay could not hold 31 members. The host had to write more messages than the relay allowed, and the relay dropped the rest. Members who missed a new key that way would have received nothing more.

A full node ranked everything again for each new report and did nothing else meanwhile. With 20,000 reports, other questions waited half a second each time. Now one ranking serves all changes that came before it, and runs beside the rest.
