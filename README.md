# SwarmSec

**Real-Time, Multi-Laptop Pseudonymous CTI Mesh with Local Corroboration Scoring**

SwarmSec is a decentralized, pseudonymous threat-intelligence sharing desktop application built with **Electron, React, TypeScript, D3, WebSockets, WebRTC Data Channels, and SQLite**. Multiple laptops on a shared Wi-Fi/LAN can host or join an authenticated session, observe real peer joins and departures on a live mesh, exchange Ed25519-signed STIX-aligned threat reports, and compute deterministic, explainable local corroboration scores — with **no blockchain, no staking, no blind signatures, and no hidden telemetry**.

> [!IMPORTANT]
> **Advisory Only:** SwarmSec computes local corroboration scores and trust rankings for human analysts. It never automates firewall or EDR block/allow decisions.

---

> [!IMPORTANT]
> **Status: Remediated Desktop Implementation (Local Linux Verification Complete — Pending Physical Two-Laptop LAN Sign-Off & macOS/Windows Installers).**
> - LAN signaling and relay use **TLS 1.3 (`wss://`) with invite-pinned ephemeral X.509v3 certificates** (`ws://` is disabled). Host still terminates TLS when relaying fallback messages; direct WebRTC channels use DTLS.
> - Private key storage **fails closed by default** if OS keychain (`safeStorage`) is unavailable; use `--insecure-test-keystore` only for non-sensitive test sessions.
> - See [docs/DESKTOP_REMEDIATION_PLAN.md](docs/DESKTOP_REMEDIATION_PLAN.md) for the full verification matrix and [docs/TWO_LAPTOP_LAN_TEST.md](docs/TWO_LAPTOP_LAN_TEST.md) for the physical two-laptop runbook.

## Networking & Verification Status (Truthful Scope)

| Capability | Status | Evidence / Caveat |
|---|---|---|
| Host/join over encrypted `wss://` signaling + pinned invite + Ed25519 challenge-response | **Implemented & Locally Verified** | Verified across 3 isolated OS processes on `127.0.0.1` (`multiProcessLan.test.ts`), plus TLS MITM pin-mismatch (`TLS_PIN_MISMATCH`), `EADDRINUSE`, blackhole timeout, and 32-participant `SESSION_FULL` tests (`tlsAndNetworkErrors.test.ts`). **Physical Wi-Fi routing & OS firewalls remain pending human test in [docs/TWO_LAPTOP_LAN_TEST.md](docs/TWO_LAPTOP_LAN_TEST.md).** |
| Direct WebRTC mesh | **Implemented & Mock-Verified** | Verified state transitions (`DIRECT` only on `open`) via a paired `RTCPeerConnection` harness over real `wss://` (`webrtcAndRelay.test.ts`). Cap: **8 total participants including the host** (max 28 pairwise channels). Live two-laptop Chromium WebRTC ICE over Wi-Fi awaits physical laptop test. |
| Encrypted Host `wss://` relay fallback | **Implemented & Verified** | Triggered automatically on UDP/WebRTC failure or **9–32 total participants including the host** (`MAX_SESSION_PEERS = 32`). Renders honestly as **dashed cyan `RELAYED`** through Host. |
| Offline Simulation Mode | **Implemented** | Explicitly labeled `OFFLINE SIMULATION` mode for solo practice; never mixed with real sessions. |
| Internet / cross-NAT | **Implemented, not tested between real networks** | A self-hosted relay ([relay/](relay/)) forwards end-to-end encrypted messages, and STUN/TURN servers can be configured. Covered by automated tests on one machine. |
| npm package `swarmsec-desktop` | **Unclaimed (`E404`); Not Published** | Name availability checked via `npm view swarmsec-desktop` (`E404`). Clean-prefix `npm install -g --allow-scripts=electron` of `swarmsec-desktop-0.3.0.tgz` verified CLI launch; on bleeding-edge Node 26, Electron's `extract-zip` may need manual cache extraction (use Node 20/22 LTS). |
| Platform Desktop Packages | **Linux verified for 0.2.0 / Windows and macOS not verified** | `SwarmSec-0.2.0.AppImage` and `linux-unpacked` built cleanly and passed headless boot checks (verifying fail-closed default & `--insecure-test-keystore` + SQLite WASM). Windows NSIS & macOS DMG are not built/tested on this Linux machine. |
| Private key at rest | **Fail-Closed `safeStorage`** | Refuses to store unencrypted keys unless explicitly launched with `--insecure-test-keystore` (renders a persistent red warning banner). |
| Trust scoring & Constrained STIX 2.1 | **Python and TypeScript agree on shared vectors** | Both scorers must give the same result for 13 scoring cases and 7 entropy cases in [tests/vectors/trust_scoring_vectors.json](tests/vectors/trust_scoring_vectors.json). Three cases cover changed timestamps. |

---

## Installation & Launch

### Prerequisites
- **Node.js 20+** and **npm 10+**

### Option 1 — Local Development & Launch
```bash
git clone https://github.com/Mrutyunjaya98Gouda/SwarmSec.git
cd SwarmSec
npm install
npm run build
npm start
```

### Option 2 — Local Global CLI Installation (`swarmsec` command)
Until `swarmsec-desktop` is published to npm, install the local tarball cleanly (npm 12+ requires `--allow-scripts=electron` so Electron's binary installer runs; Node 20/22 LTS recommended):

```bash
npm run build
npm pack
npm install -g --allow-scripts=electron ./swarmsec-desktop-0.3.0.tgz
swarmsec --version
swarmsec
```

> If your system lacks an unlocked OS keyring (`safeStorage`), SwarmSec fails closed by default. Pass `swarmsec --insecure-test-keystore` only for non-sensitive LAN testing.

### Option 3 — Platform Desktop Installers (`electron-builder`)
```bash
npm run pack:linux   # AppImage + dir (built & headless smoke-tested on Linux)
npm run pack:mac     # DMG (not built/verified on Linux)
npm run pack:win     # NSIS Installer (not built/verified on Linux)
```

---

## Multi-Laptop LAN Walkthrough

### 1. Host Laptop
1. Launch `swarmsec` (or `npm start`).
2. On **Start / Join**, choose a TCP port (default `9443`) and invite expiry (default `30` minutes), then click **Start LAN Host Session**.
3. Copy the displayed **Host LAN Address** (e.g. `192.168.1.42:9443`) and **Pinned Invite Token** (`SWARM-XXXX-XXXX-XXXX-XXXX.<tls-pin>`).
4. Open **Network Console** to view the live mesh.

### 2. Joining Laptop(s)
1. Ensure the laptop is connected to the **same Wi-Fi / LAN** as the host.
2. Launch `swarmsec` and open **Start / Join**.
3. Under **Join a Network**, enter:
   - **Host LAN Address:** `192.168.1.42:9443`
   - **Pinned Invite Token:** `SWARM-XXXX-XXXX-XXXX-XXXX.<tls-pin>`
4. Click **Authenticate & Join LAN Mesh**.
   - First, your laptop connects over **TLS 1.3 (`wss://`)** and verifies the Host's X.509 certificate SHA-256 fingerprint against the `<tls-pin>` **before** sending credentials (`TLS_PIN_MISMATCH` aborts immediately on mismatch).
   - Second, your laptop proves ownership of its local Ed25519 key by signing the host's challenge nonce.
   - Both laptops immediately display the join notification, join pulse, updated peer count, and established Direct/Relayed link on the live mesh.

### 3. Sharing & Corroborating Threat Intelligence (STIX 2.1)
1. Open the **Threat Intel** tab on any connected laptop.
2. Create a typed indicator (`ipv4`, `ipv6`, `domain`, `url`, `sha256`), choose TLP (`CLEAR` or `GREEN` only), and click **Sign & Broadcast Report**.
3. Other laptops can submit one-click signed STIX 2.1 **Sightings** or **Opinions** (`agree` / `disagree`). Connected peers verify the RFC 8785 canonical payload hash + Ed25519 signature in their Main Process, persist to local SQLite, and display the deterministic **Local Corroboration Score** (100% matched to [src/swarmsec/node/scoring.py](src/swarmsec/node/scoring.py)) with a line-by-line **"Why?"** explanation.

---

## Firewall & Port Requirements

- **Host Laptop:** Allow inbound **TCP** on your chosen port (default `9443`) on your private/LAN firewall profile:
  - **Linux (UFW):** `sudo ufw allow 9443/tcp`
  - **macOS:** Allow incoming connections for Electron/SwarmSec when prompted in System Settings → Network → Firewall.
  - **Windows:** Allow TCP port `9443` on Private networks in Windows Defender Firewall.
- **Direct WebRTC (LAN):** Uses ephemeral local UDP ports on the LAN. If local UDP is blocked by a strict firewall, SwarmSec automatically falls back to the **Encrypted Host `wss://` Relay** path and labels the link accordingly.

---

## Python Registrar & Node

The registrar vets organizations and signs credentials. The node is a headless prototype with the same credentials and scoring. It uses its own message format over HTTP, so it can't exchange messages with the desktop app.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/pip install -e .
.venv/bin/swarmsec enrol --identity my-soc      # prints a secret for the org and an entry for the registrar
```

See [registrar/README.md](registrar/README.md) to run the registrar. A node needs these settings:

| Variable | Meaning |
|---|---|
| `REGISTRAR_URL`, `PEERS` | Must be `https`, except on this machine |
| `TLS_CA_PATH` | Private CA. Without it the system CAs are used. Certificates are always checked |
| `SWARMSEC_REGISTRAR_FINGERPRINTS` | SHA-256 of the three registrar keys, as printed in its log. Refuses swapped keys |
| `SWARMSEC_NODE_KEY_FILE`, `SWARMSEC_NODE_CREDENTIAL_FILE` | The node's identity. Keys are never sent in requests |
| `SWARMSEC_NODE_TOKEN` | Operator token. Without it the node creates `swarmsec_node.token` |
| `SWARMSEC_ACCEPT_PEER_ANNOUNCEMENTS=1` | Lets other nodes add themselves as peers. Off by default |
| `SWARMSEC_DEV_MODE=1` | Local testing only: skips certificate checks and lets demo organizations register without a secret |

---

## Scaling & Security Limitations

- **Host-Inclusive Participant Caps:** Pairwise WebRTC full mesh scales as $N(N-1)/2$ channels. SwarmSec caps direct WebRTC full mesh at **8 total participants including the host** (1 host + up to 7 peers; max 28 pairwise channels); sessions of **9–32 total participants including the host** (`MAX_SESSION_PEERS = 32`) use the encrypted Host `wss://` Relay.
- **Security & Privacy:** See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete threat model. Key caveats:
  - Signaling & fallback relay use **TLS 1.3 (`wss://`) with invite-pinned ephemeral X.509v3 certificates** (`ws://` is disabled). Note that in `RELAYED` mode, the Host terminates TLS and sees relayed payloads; direct WebRTC links add DTLS/SCTP.
  - Private key storage **fails closed** when OS keychain encryption (`safeStorage`) is unavailable (`KeyStoreUnavailableError`); pass `--insecure-test-keystore` only for non-sensitive test sessions (displays a persistent red warning banner).
  - Pseudonymous `peer-*` IDs prevent displaying personal names/IPs in the UI, but do **not** provide network-layer anonymity.
  - Invite tokens restrict casual access but do not eliminate credentialed collusion if an invite is shared with malicious actors; SwarmSec uses local correlated-evidence down-weighting to reduce mutual-endorsement inflation.
- **Local Data & Wipe:** Data is stored in Electron's `userData/swarmsec-data/` (`swarmsec.sqlite` + `swarmsec-identity.json`). Open **Privacy & Data** to inspect paths, adjust retention/thresholds, rotate your Ed25519 keypair, or leave and wipe all local data.

---

## Troubleshooting

- **`Keystore Encryption Unavailable (Fail-Closed)`:** Unlock your OS keyring (`GNOME Keyring` / `KWallet` on Linux, `Keychain` on macOS, `DPAPI` on Windows), or launch with `swarmsec --insecure-test-keystore` for test-only demos.
- **`Port 9443 is already in use`:** Pick another port (e.g. `9444`) in the Host form or stop the conflicting process.
- **`Unable to reach host` / Timeout:** Confirm both laptops are on the same Wi-Fi/LAN subnet, verify the host's LAN IP (not `127.0.0.1`), check guest-Wi-Fi client isolation (AP isolation blocks laptop-to-laptop traffic), and verify firewall rules for TCP `9443`.
- **`TLS_PIN_MISMATCH` / `INVALID_INVITE` / `EXPIRED_INVITE` / `REVOKED_INVITE`:** Paste the complete pinned token (`SWARM-...<pin>`) or ask the host to click **Rotate Invite** and share the new token.
- **`RATE_LIMITED`:** Too many failed join attempts (max 5/minute per IP); wait 60 seconds before retrying.
- **Links show `RELAYED` instead of `DIRECT`:** Direct LAN WebRTC ICE did not open within 4.5s (often due to UDP firewall rules or >8 total participants including the host). Messaging continues over the encrypted `wss://` Host Relay.

---

## Development, Testing & Existing Python Prototype

```bash
# Desktop application checks
npm run lint
npm run typecheck
npm test
npm run build

# Existing Python FastAPI / STIX / Evaluation prototype & shared parity vectors
.venv/bin/pytest -v
.venv/bin/python -m swarmsec.evaluation.report
```

### Documentation
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Desktop LAN threat model & trust boundaries
- [docs/TWO_LAPTOP_LAN_TEST.md](docs/TWO_LAPTOP_LAN_TEST.md) — Physical two-laptop Wi-Fi test runbook & sign-off table
- [docs/DESKTOP_REMEDIATION_PLAN.md](docs/DESKTOP_REMEDIATION_PLAN.md) — Remediation tracker & verified/unverified matrix
- [NOTES.md](NOTES.md) — Stated simplifications, fixed-parameter trust formula, and evaluation numbers
- [docs/DESIGN.md](docs/DESIGN.md) — Architectural history & alignment notice
- [AGENTS.md](AGENTS.md) — Hard architectural & terminology constraints

## License

Apache-2.0. See [LICENSE](LICENSE).
