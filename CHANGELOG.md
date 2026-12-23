# Changes

Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a new minor version may break compatibility. This list begins with 0.4.0. Earlier versions were never released.

## 0.4.0 (not released)

A beta. The packages are not signed, so Windows and macOS warn about them. There has been no independent security review.

**All members of a community have to update together.** Version 0.4 does not accept messages of 0.3 or older, and the other way around. Reports that you already have stay visible. Publish those again that others should still see.

### Added
- Packages for Linux, Windows and macOS, tested by exchanging a report between two copies.
- Members get what they missed while they were away, and come back by themselves after a lost connection.
- Warnings about reports that must not be blocked: private and reserved addresses, public DNS servers and your own addresses.
- Registrar: replacing a key, encrypted backup and restore, a signed log that every reader checks and copies.
- Node and registrar: JSON logs, health checks, limits for requests, messages and peers.
- Benchmarks, and a study of two defences against colluding members. Neither is good enough, so the formula is the same as before.

### Changed
- The IDs of reports and messages come from their content. A sender can't choose them any more.
- Everything from a revoked sender leaves the ranking, also earlier reports.
- No relay is set at the start. Until now, new sessions between networks used a server whose operator nobody had confirmed.
- STUN is off at the start.
- Node: `GET /messages` is replaced by `/messages/ids` and `/messages/fetch`. The STIX feed leaves out revoked senders and reports with a warning. `reputation_score` is gone.
- Relay: listens only on this machine, unless `BIND_HOST` says otherwise. The container is set to all addresses.

### Fixed
- Independent reports of the same indicator counted as copies of each other if they had no description, so they never raised the score.
- The app never showed the category, severity, context and reference that a member entered. They are now under "Why?".
- Sessions failed in the real app, because Electron did not accept the host's certificate. Only the tests worked.
- The app downloaded a spelling dictionary from Google.
- Any member of a session over a relay could end it for everybody.
- A session over a relay could not hold 31 guests.
- The app and the node gave different scores for some reports.
- 20,000 reports froze the window for more than a minute.
- The node's terminal dashboard hid most patterns, and a report could stop it.
