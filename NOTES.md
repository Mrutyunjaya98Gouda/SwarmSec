# SwarmSec — Stated Simplifications & Design Notes

This file documents deliberate simplifications, exact parameter formulas, and honest evaluation findings for the current SwarmSec implementation. Each trade-off is recorded explicitly so reviewers and future work can see exactly what was built and why.

## Sprint 1

### 2-of-3 Ed25519 Registrar Signing (Multi-Key Threshold)

The registrar maintains 3 persistent Ed25519 keypairs (`registrar_1.key` through `registrar_3.key`) and attaches 2 distinct signatures to every issued credential and status update. Peers verify that at least 2 distinct registrar keys signed the canonical RFC 8785 payload (tracking matched key indices so a duplicated signature cannot satisfy the 2-of-3 threshold). In production, each key would live in an isolated HSM or officer enclave rather than on a single host.

### Enrolment Secrets & Internal Org Mapping

An operator vets an organization once, outside this software, and gives it a random enrolment secret. The registrar stores only its SHA-256. Each organization has one active credential: registering again revokes the earlier one, with at most five credentials a day. The demo organizations `org-a`..`org-d` need no secret, but only with `SWARMSEC_DEV_MODE=1`. Per `AGENTS.md`, the registrar intentionally knows and records the internal `org_id -> pseudonym_public_key` mapping without blind signatures; this mapping is never broadcast onto the gossip plane.

### The Registrar's Log Is the Only Source of Truth

Every credential, revocation and key change is one line in a hash-chained file (`SWARMSEC_LOG_FILE`), in canonical form (RFC 8785) and signed by two registrar keys. The registrar has no other database of credentials. It checks the whole log when it starts, and refuses to run if the log is damaged or a signing key is missing. An entry is flushed to disk before anyone receives it, and a failed write leaves the file as it was.

Nodes and desktop apps read `/log` once a minute, check each entry, and keep a copy. The rules are in `src/swarmsec/registrar/verified_log.py` and `desktop/main/registrarLog.ts`, and both are tested with `tests/vectors/registrar_log.json`:

- Each entry follows the one before it, and two of the three keys that were valid at that point signed it.
- A new log starts with an entry that names the three keys. An older log gets this entry when the registrar starts for the first time after the update.
- A key change replaces exactly one key, and two of the old keys sign it. Whoever has one stolen key can't do that.
- A credential is issued once, and a revocation is final.

With each question a reader asks again for the last entry that it knows. If that entry is gone or different, it stops believing the registrar and keeps what it knew. So a registrar can't take back a revocation, and nobody can cut off the end of the log unnoticed, except from readers that never saw it. Two readers do not compare their copies with each other: a registrar that shows two different logs to two groups is noticed only when somebody runs `swarmsec log-verify --copy` against both.

Up to 0.3 the log had Merkle roots and inclusion proofs. The registrar did not sign the root, and nobody kept it, so the proofs proved nothing. They were removed.

## Sprint 2

### HTTP/mTLS Push-Gossip (Stated Simplification vs. py-libp2p)

While `docs/DESIGN.md` references `py-libp2p` + GossipSub as the conceptual transport, this Python capstone build uses **FastAPI + httpx push-gossip over Mutual TLS (mTLS)** with optional peer announcements (`/peers/register`, off by default) and history sync every minute (`/messages/ids`, `/messages/fetch`). This avoids `py-libp2p` ecosystem instability on modern Python 3.11–3.14 while preserving identical first-hop cryptographic verification, envelope/payload separation, RFC 8785 canonicalization, SQLite replay prevention, and per-epoch rate limiting.

## Sprint 3

### Fixed-Parameter Local Corroboration Scoring Formula

Trust ranking is computed locally by each node using one published, deterministic, fixed-parameter formula (never randomized per node, never an ensemble — per `AGENTS.md`).

**Formula Definition:**
1. Base score for a newly seen indicator from a single source = `0.0` (`UNCONFIRMED — single source, awaiting corroboration`).
2. For each additional report of the exact same STIX pattern from a *distinct, non-revoked credential*:
   - **Feed overlap check:** Of each credential only the earliest report counts. The reports that name the fewest sources are counted first, then the earliest, so that one member can't name everybody's sources and turn their reports into copies. If the report shares an `external_references[].url` domain with a counted report, it is flagged `feed_overlap` (`weight = 0.0`).
   - **Semantic overlap check:** If report `name`/`description` tokens exceed 0.8 Jaccard similarity with a counted report, it is flagged `semantic_overlap` (`weight = 0.0`). So a program must never fill in `name` by itself: the app did until 0.4, and independent reports counted as copies.
   - **Entropy & specificity weight (`get_pattern_entropy_weight`):**
     - Registry key / mutex: base `1.2`; SHA-256 / MD5 file hashes: base `1.0`; URLs: `0.8`; domain names: `0.7`; IPv4/IPv6 addresses: `0.5`.
     - Specificity multipliers: composite `AND` (`1.2x`), deep URL path (`1.5x`), port constraint (`1.2x`), X.509 hash / JARM (`1.5x`).
     - Only the structure counts, not the values between quotes. If the pattern has an `OR`, the lowest base decides and nothing multiplies it, because one alternative is enough for a match. The weight is at most `1.4`, so two reports never reach `2.0` and three never `3.0`.
     - Only reports with exactly the same pattern text confirm each other. `[url:value='x']` and `[url:value = 'x']` are two indicators.
3. **Canonical thresholds:**
   - `MEDIUM_CORROBORATION_THRESHOLD = 1.0` (`CONFIRMED — medium corroboration`)
   - `HIGH_CORROBORATION_THRESHOLD = 2.0` (`CONFIRMED — high corroboration`)
   - `HIGH_PRIORITY_THRESHOLD = 3.0` (SOAR webhook alert trigger and evaluation acceptance threshold)
4. Total `local_corroboration_score` = sum of independent report weights + weighted feedback contributions.

## Sprint 4

### Feedback Pipeline

Feedback uses STIX 2.1 Opinion objects (`StixOpinion`) with values `strongly-agree | agree | neutral | disagree | strongly-disagree`, traversing the same signed, rate-limited gossip pipeline as indicator reports.

### Timestamps

Senders choose their own timestamps, so vesting also uses the receiver's clock. A report counts as no older than the moment this node received it, and an opinion as no later. Messages dated more than five minutes ahead are refused. The trade-off is that a node that joins late gives less vesting weight than one that was there from the start, so two honest nodes can show slightly different scores.

### IDs Come From the Content

Opinions and sightings name a report by its ID. Until version 2 of the message format the sender chose that ID. A peer who received a report first could send a different one with the same ID to peers who had not seen it, and the endorsements then counted for the wrong report there.

Now a receiver calculates both IDs itself and refuses any other:

- **Object ID:** `<type>--` and a UUID of version 8, made from the first 16 bytes of the SHA-256 of the canonical JSON `{"type": "swarmsec-object-v2", "sender": …, "object": …}`. `object` is the STIX object without its ID. `sender` is the public key in the desktop app and the credential ID in the Python node. With the sender in it, a copy of a report under another key gets another ID and can't collect its endorsements.
- **Message ID:** `msg-` and the SHA-256 of the canonical envelope without its message ID.

`tests/vectors/content_ids.json` has examples that both implementations check. STIX updates under the same ID are not possible: a changed object is another object.

Version 1 and version 2 do not talk to each other. After the update, a node or app still shows the reports it had, but peers refuse them, so publish those that still matter again.

### Correlated-Evidence Down-Weighting Formula

Three graph signals determine `graph_weight` in `feedback_graph.py`:
1. **Repeat endorsement penalty:** `(endorsements_to_target - 1) / (total_endorsements - 1)` when a giver endorses the same target more than once.
2. **Mutual endorsement amplification:** Amplifies `repeat_penalty` when `target -> giver` also exists (a single mutual edge contributes `0.1`).
3. **Repeated voice:** A giver belongs to a group if it endorsed at least two other members besides the reporters of this indicator, and every one of them endorsed it back and gives the same verdict (for or against) on this indicator. One voice of a group counts, the others get `0.0`. If a reporter of the indicator endorsed the giver and the giver endorsed it, the group is already heard and none counts. Givers with the fewest links are counted first, then the lowest ID.

```
graph_weight = 0.0 for a repeated voice, otherwise max(0.0, 1.0 - repeat_penalty - mutual_amplification)
```

Version 0.4.0 used a "cluster density" instead: the fraction of the giver's other targets that also gave an opinion on the same target. That had two faults. One hostile member could take the weight from everybody who had endorsed both it and the target, with a single opinion. And honest members lost their weight over time: in simulated communities of 30 members, the average agreement weighed 0.06 after 300 reports.

Only `graph_weight < 1.0` raises the `feedback_downweighted` flag. Two additional temporal multipliers scale feedback weight cleanly (using RFC 3339 UTC timestamps via `swarmsec.crypto.timeutil`):
- **Vesting (`time_decay`):** Starts at `0.5` for feedback within 5 minutes of publication and linearly vests to `1.0` after 7 days.
- **Burst velocity (`burst_penalty`):** Applies a `0.7` multiplier (and `velocity_burst_penalty` flag) when consecutive feedbacks arrive within 1 hour of each other.

```
final_feedback_weight = graph_weight * time_decay * burst_penalty
```

### Dense Cluster Attack Results

A group of four or more that only endorses itself counts as one voice (`feedback_downweighted`). A group that also endorses one outsider, or does not endorse itself, is not noticed. Neither are three members, because one more voice could make any two look like a group.

### Colluding Members Are Not Stopped

If enough members agree to report the same false indicator, it reaches the highest ranking. With file hashes, three are enough for "high corroboration" and four for an alert. In the other direction, each member who disagrees takes away about as much as one report adds. The rule only sees credentials, and these look like independent organizations. We tested two defences in simulations, and neither was good enough: see [docs/collusion-study](docs/collusion-study/README.md) for the method and all results.

### False-Positive Assessment

- **Legitimate partner CERTs with diverse endorsements** retain full weight (`1.0`).
- **Exclusive mutual endorsers** (two pseudonyms that *only* endorse each other and nobody else) are down-weighted because their graph topology is structurally indistinguishable from a 2-node colluding cluster. This is a deliberate, documented trade-off.

## Sprint 5

### Advisory Output, Terminal Dashboard & Web Dashboard

Per `AGENTS.md`, SwarmSec is strictly advisory and never automates containment. Every CLI command (`query`, `feed`, `submit`, `feedback`), Rich terminal dashboard screen, webhook payload, and React web dashboard banner displays the mandatory advisory disclaimer.

The interactive desktop UI now lives in [desktop/](desktop/) (an Electron + React + TypeScript application using encrypted, invite-pinned `wss://` LAN signaling, DTLS WebRTC data channels, embedded `sql.js` persistence, signed STIX 2.1 Indicator/Sighting/Opinion messages, and an interactive D3 network mesh). The legacy browser-only web dashboard and Python shell orchestrators were retired to keep a single installable desktop demo.

## Sprint 6

### Comparison With Two Simple Rules

Run via `python -m swarmsec.evaluation.report` (or `swarmsec-eval`), comparing **SwarmSec** against **Quorum (`quorum=3`)** and **PlainReputation (`saturation=10, threshold=2.0`)** across 4 synthetic scenarios:

| Method | Legitimate (5 SHA-256) | Dense Multi-Reporter (6 IPv4) | Staggered Multi-Reporter (6 Domains) | Dense Endorsement-Boost (1 + 6 Cluster) | Overall Attack FAR | Legitimate TTA |
|---|---|---|---|---|---|---|
| **SwarmSec** | ACCEPTED (score 4.0) | REJECTED (score 2.5 < 3.0) | ACCEPTED (score 3.5) | REJECTED (score 0.46, `feedback_downweighted`) | **33%** | **4 msgs** |
| **Quorum (3)** | ACCEPTED (5/3) | ACCEPTED (6/3) | ACCEPTED (6/3) | REJECTED (1/3 — ignores feedback) | **67%** | **3 msgs** |
| **PlainReputation** | REJECTED (cold-start rep 0.5/2.0) | ACCEPTED (3.6/2.0) | ACCEPTED (2.1/2.0) | REJECTED (0.1/2.0) | **67%** | **Never (cold start)** |

The 33% is not a success rate. There are only three attacks, and the outcome depends on how they were written: the dense group fails here because it reports an address, which has a low weight. With a file hash it would be accepted. The [collusion study](docs/collusion-study/README.md) measures this with many random communities and an attacker who knows the rules: the current formula then accepts every false indicator that four members report.

What the comparison does show: endorsements from a group that endorses itself add little, and PlainReputation accepts nobody at the start.

## Sprint 7

### Security Hardening & Multi-Host Demo

1. **Full Registrar 2-of-3 Signature Verification**: Peers verify the two signatures on issued credentials, revocations and key changes. The same key can't count twice.
2. **Replay Prevention & Per-Node Isolation**: Persistent SQLite message store and replay database with per-node environment paths (`SWARMSEC_NODE_STATE_DB`, `SWARMSEC_REPLAY_DB`).
3. **Valid RFC 3339 Timestamps**: Centralized UTC formatting/parsing (`swarmsec.crypto.timeutil`) fixing malformed `+00:00Z` timestamps so vesting and burst-velocity scoring execute reliably.
4. **Multi-Host LAN Support**: Replaced the legacy Python shell demo scripts (`join_swarm.sh`, `run_everything.sh`, `dashboard/`) with the unified installable Electron desktop application in [desktop/](desktop/) and physical two-laptop runbook in [docs/TWO_LAPTOP_LAN_TEST.md](docs/TWO_LAPTOP_LAN_TEST.md).
