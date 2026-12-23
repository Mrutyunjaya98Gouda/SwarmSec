# Changes

Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a new minor version may break compatibility. This list begins with 0.4.0. Earlier versions were never released.

## Unreleased

### Fixed
- The terminal dashboard still named the "cluster density" when an opinion counted less. It now names what 0.4.1 checks: repeated, mutual or same-group endorsements.

## 0.4.1 (23 Dec 2026)

A beta with the same limits as 0.4.0: the packages are not signed, so Windows and macOS warn about them, and there has been no independent security review.

**Update from 0.4.0, all members of a community together.** In 0.4.0, one hostile member could remove the confirmations of all others from a report. In a test, the score of a report that six members confirmed fell from 1.9 to 0. To do this, the member only had to give one opinion on another report of the same author, after the others had once agreed with a report of that member. 0.4.0 and 0.4.1 still understand each other, but they can show different scores for the same report.

### Changed
- The weight of an opinion no longer depends on the "cluster density". A group that only endorses itself counts as one voice instead. The messages did not change.

### Fixed
- One member could take away every confirmation that others gave by agreeing with a report, with one opinion on another report of the same author. Opinions of honest members also lost their weight over time.
- The Windows installer has a name without spaces. In 0.4.0 the checksum list had another name for it than GitHub. That list was replaced on 23 December 2026. The programs did not change.

## 0.4.0 (23 Dec 2026)

A beta. The packages are not signed, so Windows and macOS warn about them. There has been no independent security review.

**All members of a community have to update together.** Version 0.4 does not accept messages of 0.3 or older, and the other way around. Reports that you already have stay visible. Publish those again that others should still see.

### Added
- Packages for Linux, Windows and macOS, tested by exchanging a report between two copies.
- Members get what they missed while they were away, and come back by themselves after a lost connection.
- Warnings about reports that must not be blocked: private and reserved addresses, public DNS servers and your own addresses.
- Registrar: replacing a key, encrypted backup and restore, a signed log that every reader checks and copies.
- Node and registrar: JSON logs, health checks, limits for requests, messages and peers.
- A [comparison](docs/COMPARISON.md) with MISP, OpenCTI and TAXII.
- Benchmarks, and a study of two defences against colluding members. Neither is good enough, so nothing was added against them.

### Changed
- The IDs of reports and messages come from their content. A sender can't choose them any more.
- Everything from a revoked sender leaves the ranking, also earlier reports.
- No relay is set at the start. Until now, new sessions between networks used a server whose operator nobody had confirmed.
- STUN is off at the start.
- Node: `GET /messages` is replaced by `/messages/ids` and `/messages/fetch`. The STIX feed leaves out revoked senders and reports with a warning. `reputation_score` is gone.
- The weight of a pattern depends on its structure only and is at most 1.4. Two members can no longer reach "high corroboration".
- Node: only members can fetch reports. A node without an identity receives what others send, but can't fetch.
- Node: the STIX feed has only indicators with a score from 1.0, unless you set `min_score`, and only valid STIX.
- A full app or node drops the oldest reports of the loudest senders. Before, it refused everything new.
- Members whose credential is revoked have to leave a running session.
- Relay: listens only on this machine, unless `BIND_HOST` says otherwise. The container is set to all addresses.

### Fixed
- One member could turn the reports of others into copies by naming their sources first.
- The endorsements of a revoked member still had an effect.
- With many reports, each new one stopped the node for seconds.
- A slow or hostile peer could stop a node from starting, from reading revocations or from getting reports.
- The warning about addresses that must not be blocked did not see lists, networks and comments in a pattern.
- Independent reports of the same indicator counted as copies of each other if they had no description, so they never raised the score.
- The app never showed the category, severity, context and reference that a member entered. They are now under "Why?".
- Sessions failed in the real app, because Electron did not accept the host's certificate. Only the tests worked.
- The app downloaded a spelling dictionary from Google.
- Any member of a session over a relay could end it for everybody.
- A session over a relay could not hold 31 guests.
- The app and the node gave different scores for some reports.
- 20,000 reports froze the window for more than a minute.
- The node's terminal dashboard hid most patterns, and a report could stop it.
