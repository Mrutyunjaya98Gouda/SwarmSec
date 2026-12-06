# SwarmSec

**Real-Time, Multi-Laptop Pseudonymous CTI Mesh with Local Corroboration Scoring**

SwarmSec is a decentralized, pseudonymous threat-intelligence sharing desktop application built with **Electron, React, TypeScript, D3, WebSockets, WebRTC Data Channels, and SQLite**. Multiple laptops on a shared Wi-Fi/LAN can host or join an authenticated session, observe real peer joins and departures on a live mesh, exchange Ed25519-signed STIX-aligned threat reports, and compute deterministic, explainable local corroboration scores — with **no blockchain, no staking, no blind signatures, and no hidden telemetry**.

> [!IMPORTANT]
> **Advisory Only:** SwarmSec computes local corroboration scores and trust rankings for human analysts. It never automates firewall or EDR block/allow decisions.

---

> [!WARNING]
> **Status: implemented desktop PILOT with local multi-process verification — NOT production-ready and NOT yet verified on physical laptops.**
> - The LAN signaling/relay channel is plain `ws://` — **not encrypted**. Ed25519 signatures prove origin/integrity only, not confidentiality. Use **non-sensitive test data only**.
> - See [docs/DESKTOP_REMEDIATION_PLAN.md](docs/DESKTOP_REMEDIATION_PLAN.md) for the open issues and the revised plan.

## Networking Status (Truthful Scope)

| Capability | Status | Evidence / Caveat |
|---|---|---|
| Host/join over WebSocket signaling + invite + Ed25519 challenge-response | Implemented | Verified only with 3 OS processes on `127.0.0.1` (`multiProcessLan.test.ts`). **Not verified across physical laptops, Wi-Fi routing, or firewalls.** |
| Direct WebRTC mesh | Implemented in code | **No automated test establishes a real `RTCPeerConnection`.** Limit: 8 total participants **including the host** (28 channels). |
| Host WebSocket relay fallback | Implemented in code | Unencrypted `ws://`. Limit: 32 total participants including the host. Relay path only exercised at the signaling level. |
| Offline Simulation Mode | Implemented | Separate, labeled mode; never mixed with real sessions. |
| Internet / cross-NAT | Not implemented | Needs public `wss://` signaling + STUN/TURN. |
| npm package `swarmsec-desktop` | Name chosen; registry availability **not checked**; not published | `npm pack` produces a tarball. **`npm install -g` from the tarball in a clean environment has NOT been run.** |
| Installers (AppImage/DMG/NSIS) | **Not built or smoke-tested** | `npm run build` only. Windows/macOS unverified. |
| Private key at rest | Electron `safeStorage` when available; **file-`0600` fallback currently exists and is NOT encryption** — scheduled for removal (see plan). |
| Trust scoring | TypeScript port of the Python model; **parity not yet proven** (no shared test vectors; entropy weights differ). |
| STIX profile | Custom indicator/opinion payloads; **not yet aligned** to the AGENTS.md constrained STIX 2.1 profile. |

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
Until `swarmsec-desktop` is published, a local tarball install is the intended path (**not yet verified in a clean environment**):

```bash
npm run build
npm pack
npm install -g ./swarmsec-desktop-0.2.0.tgz
swarmsec
```

### Option 3 — Platform Desktop Installers (`electron-builder`)
```bash
npm run pack:linux   # AppImage (Linux)
npm run pack:mac     # DMG (macOS)
npm run pack:win     # NSIS Installer (Windows)
```

---

## Multi-Laptop LAN Walkthrough

### 1. Host Laptop
1. Launch `swarmsec` (or `npm start`).
2. On **Start / Join**, choose a TCP port (default `9443`) and invite expiry (default `30` minutes), then click **Start LAN Host Session**.
3. Copy the displayed **Host LAN Address** (e.g. `192.168.1.42:9443`) and **Session Invite Code** (`SWARM-XXXX-XXXX-XXXX-XXXX`).
4. Open **Network Console** to view the live mesh.

### 2. Joining Laptop(s)
1. Ensure the laptop is connected to the **same Wi-Fi / LAN** as the host.
2. Launch `swarmsec` and open **Start / Join**.
3. Under **Join a Network**, enter:
   - **Host LAN Address:** `192.168.1.42:9443`
   - **Session Invite Code:** `SWARM-XXXX-XXXX-XXXX-XXXX`
4. Click **Authenticate & Join LAN Mesh**.
   - Your laptop proves ownership of its local Ed25519 key by signing the host's challenge nonce.
   - Both laptops immediately display the join notification, join pulse, updated peer count, and established Direct/Relayed link on the live mesh.

### 3. Sharing & Corroborating Threat Intelligence
1. Open the **Threat Intel** tab on any connected laptop.
2. Create a typed indicator (`ipv4`, `ipv6`, `domain`, `url`, `sha256`), choose TLP (`CLEAR` or `GREEN` only), and click **Sign & Broadcast Report**.
3. Connected peers verify the RFC 8785 canonical payload hash + Ed25519 signature in their Main Process, persist the record to local SQLite, and display the deterministic **Local Corroboration Score** with a line-by-line **"Why?"** explanation.

---

## Firewall & Port Requirements

- **Host Laptop:** Allow inbound **TCP** on your chosen port (default `9443`) on your private/LAN firewall profile:
  - **Linux (UFW):** `sudo ufw allow 9443/tcp`
  - **macOS:** Allow incoming connections for Electron/SwarmSec when prompted in System Settings → Network → Firewall.
  - **Windows:** Allow TCP port `9443` on Private networks in Windows Defender Firewall.
- **Direct WebRTC (LAN):** Uses ephemeral local UDP ports on the LAN. If local UDP is blocked by a strict firewall, SwarmSec automatically falls back to the **Relayed via Host WS** path and labels the link accordingly.

---

## Scaling & Security Limitations

- **Full-Mesh Peer Cap:** Pairwise WebRTC full mesh scales as $N(N-1)/2$ channels. SwarmSec caps direct full mesh at **8 peers** (28 data channels); sessions between 9 and 32 peers use the honestly labeled Host LAN Relay.
- **Security & Privacy:** See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the complete threat model. Key caveats:
  - Signaling uses `ws://` on the local LAN (not TLS-wrapped by default) — use only on controlled LANs.
  - Pseudonymous `peer-*` IDs prevent displaying personal names/IPs in the UI, but do **not** provide network-layer anonymity.
  - Invite codes restrict casual access but do not eliminate credentialed collusion if an invite is shared with malicious actors; SwarmSec uses local correlated-evidence down-weighting to reduce mutual-endorsement inflation.
- **Local Data & Wipe:** Data is stored in Electron's `userData/swarmsec-data/` (`swarmsec.sqlite` + `swarmsec-identity.json`). Open **Privacy & Data** to inspect paths, adjust retention/thresholds, rotate your Ed25519 keypair, or leave and wipe all local data.

---

## Troubleshooting

- **`Port 9443 is already in use`:** Pick another port (e.g. `9444`) in the Host form or stop the conflicting process.
- **`Unable to reach host` / Timeout:** Confirm both laptops are on the same Wi-Fi/LAN subnet, verify the host's LAN IP (not `127.0.0.1`), check guest-Wi-Fi client isolation (AP isolation blocks laptop-to-laptop traffic!), and verify firewall rules for TCP `9443`.
- **`INVALID_INVITE` / `EXPIRED_INVITE` / `REVOKED_INVITE`:** Ask the host to click **Rotate Invite** and share the fresh code.
- **`RATE_LIMITED`:** Too many failed join attempts (max 5/minute per IP); wait 60 seconds before retrying.
- **Links show `RELAYED` instead of `DIRECT`:** Direct LAN WebRTC ICE did not open within 4.5s (often due to UDP firewall rules or >8 peers). Messaging still works honestly over the Host LAN Relay.

---

## Development, Testing & Legacy Python Prototype

```bash
# Desktop application checks
npm run lint
npm run typecheck
npm test
npm run build

# Existing Python FastAPI / STIX / Evaluation prototype (preserved in src/swarmsec/)
.venv/bin/pytest -v
.venv/bin/python -m swarmsec.evaluation.report
```

### Documentation
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Desktop LAN threat model & trust boundaries
- [NOTES.md](NOTES.md) — Stated simplifications, fixed-parameter trust formula, and evaluation numbers
- [docs/DESIGN.md](docs/DESIGN.md) — Architectural history & alignment notice
- [AGENTS.md](AGENTS.md) — Hard architectural & terminology constraints
