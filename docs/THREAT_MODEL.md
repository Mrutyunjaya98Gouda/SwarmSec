# SwarmSec Desktop LAN Pilot — Threat Model & Security Boundaries

> [!IMPORTANT]
> **Scope Notice:** This desktop application is designed for a **controlled shared-LAN pilot**. It is **not** an anonymous network, is **not** internet-ready without external TLS + STUN/TURN infrastructure, and does **not** eliminate credentialed Sybil/collusion attacks by invite codes alone.

---

## 1. Assets Protected

| Asset | Storage / Location | Protection |
|---|---|---|
| Local Ed25519 Private Key | Electron `userData/swarmsec-data/swarmsec-identity.json` | Encrypted at rest via OS keychain (`safeStorage`) when available, or `0o600` file fallback. Never exposed to renderer or IPC. |
| Session Invite Code | In-memory on Host Main Process only | 128-bit cryptographically random token (`SWARM-XXXX-XXXX-XXXX-XXXX`), time-bounded TTL, one-click rotation & revocation, constant-time comparison, redacted from logs. |
| Threat-Intelligence Reports & Opinions | `userData/swarmsec-data/swarmsec.sqlite` | RFC 8785 canonicalized + Ed25519-signed envelopes separated from STIX-aligned payloads; constrained to TLP `CLEAR` / `GREEN` only. |
| Local Privacy & Pseudonymity | Renderer UI & Main Process logs | Mesh UI renders only `peer-<hash>` pseudonyms; personal names, hostnames, and IP addresses are omitted from peer cards/graph. |

---

## 2. Trust Boundaries

1. **Renderer ↔ Main Process (IPC Boundary)**
   - Renderer runs with `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, `webSecurity: true`, and strict `Content-Security-Policy` (`default-src 'self'`).
   - All external navigation (`will-navigate`) and popup windows (`setWindowOpenHandler`) are blocked; OS device permissions (camera/mic/geolocation) are denied.
   - Only narrow, Zod-validated IPC channels exist via `desktop/main/preload.ts`. Private keys and raw sockets never cross into the renderer.
2. **Host Laptop ↔ LAN Peers (Signaling & Relay Boundary)**
   - Host binds `0.0.0.0:<port>` on the local LAN.
   - Joining peers must present a valid, non-expired, non-revoked invite code AND sign a host-issued 24-byte random challenge nonce with their Ed25519 private key before admission.
   - All signaling frames are capped at **64 KiB** and validated against strict Zod schemas; failed joins are rate-limited to **5 attempts per IP per 60 seconds**.
3. **Peer ↔ Peer Direct WebRTC DataChannel Boundary**
   - Direct data channels (`RTCDataChannel`) use WebRTC's mandatory **DTLS/SCTP transport encryption** over LAN host ICE candidates (no external STUN/TURN).
   - Every received threat report or opinion is verified independently by the receiving node's Main Process (`payloadHash` + `derivePeerId(pubKey)` + Ed25519 signature over RFC 8785 canonical envelope) before being stored or counted toward corroboration.

---

## 3. Attacker Assumptions & Known Limitations

| Threat / Gap | Current Mitigation | Known Remaining Limitation |
|---|---|---|
| **Passive LAN Eavesdropper** | Direct WebRTC channels use DTLS encryption; reports carry only TLP `CLEAR`/`GREEN`. | Host WebSocket signaling currently uses plaintext `ws://` on the LAN (no CA-signed LAN TLS certificate by default). Do **not** run over untrusted public Wi-Fi or port-forward to the internet without wrapping signaling in TLS (`wss://`). |
| **Network-Level De-Anonymization** | Mesh UI hides IPs and hostnames behind `peer-*` IDs. | Pseudonymity is **not** anonymity: LAN observers and the Host laptop see source IP addresses at the TCP/UDP layer. |
| **Invite Leakage / Credentialed Collusion** | Session-specific TTL invites, instant revoke/rotate, rate limiting, and correlated-evidence down-weighting on mutual endorsement clusters. | Anyone possessing a valid invite code can join with fresh keypairs. Invite controls raise the bar for casual disruption but do **not** prevent a determined adversary with the invite from spawning multiple peers. |
| **Full-Mesh Scaling Exhaustion** | Direct WebRTC full-mesh is capped at **8 peers** (28 pairwise channels); sessions above 8 peers (up to 32) automatically fall back to the honestly labeled Host LAN Relay. | Beyond 32 peers, a dedicated federated/SFU or pubsub broker architecture is required. |
| **Compromised Endpoint** | Private key encrypted with OS `safeStorage` when available; local data wipe control. | A compromised OS/host can access keys in memory or unlocked keychain. |
| **Cross-Network / Internet Operation** | Explicitly out of scope for the LAN pilot (`iceServers: []`). | Internet connectivity across NATs requires dedicated public TLS signaling + STUN + TURN servers. |
