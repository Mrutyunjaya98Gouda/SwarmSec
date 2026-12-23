# SwarmSec Desktop LAN Pilot — Threat Model & Security Boundaries

> [!IMPORTANT]
> **Scope Notice:** SwarmSec Desktop is designed for a **controlled shared-LAN environment**. It uses encrypted `wss://` TLS 1.3 (with invite-pinned self-signed certificates) and DTLS WebRTC data channels on the local network, is **not** an anonymous mixnet, is **not** internet-ready without dedicated CA-signed `wss://` + STUN/TURN infrastructure, and is currently **verified locally on Linux (awaiting physical multi-laptop Wi-Fi sign-off in [docs/TWO_LAPTOP_LAN_TEST.md](TWO_LAPTOP_LAN_TEST.md))**.

---

## 1. Assets Protected

| Asset | Storage / Location | Protection |
|---|---|---|
| **Local Ed25519 Private Key** | Electron `userData/swarmsec-data/swarmsec-identity.json` | **Fail-closed default:** requires OS keychain encryption via Electron `safeStorage` (`DPAPI` / `Keychain` / `GNOME Keyring` / `KWallet`). If unavailable, startup fails closed without writing key material. Unencrypted key storage (`storageMode: "insecure-test-plaintext"`, POSIX `0o600` access control — *not* encryption) requires an explicit `--insecure-test-keystore` CLI opt-in and renders a persistent red warning banner in the UI. Private keys never cross IPC. |
| **Session Invite Token** | In-memory on Host Main Process only | Wire format `SWARM-XXXX-XXXX-XXXX-XXXX.<pin>`: 128-bit random secret + 43-char base64url SHA-256 pin of the Host's ephemeral X.509v3 TLS cert. Time-bounded TTL, one-click rotate/revoke, constant-time comparison, and redacted from structured logs (`desktop/shared/redaction.ts`). |
| **Threat-Intelligence Objects** | `userData/swarmsec-data/swarmsec.sqlite` | Constrained STIX 2.1 profile (`Indicator`, `Sighting`, `Opinion`, `Observed-Data-lite`, `Identity`, `Marking-Definition`) restricted to official `TLP:CLEAR` and `TLP:GREEN` marking UUIDs (`TLP:AMBER` and `TLP:RED` rejected). Separated strictly from the SwarmSec transport envelope, RFC 8785 canonicalized, and Ed25519-signed. |
| **Local Pseudonymity** | Renderer UI & Main Process logs | Mesh UI renders only `peer-<32-hex>` pseudonyms derived from SPKI public keys; personal names, hostnames, and IP addresses are omitted from peer cards and the graph. |

---

## 2. Trust Boundaries

1. **Renderer ↔ Main Process (IPC Boundary)**
   - Renderer runs with `contextIsolation: true`, `sandbox: true`, `nodeIntegration: false`, `webSecurity: true`, and strict `Content-Security-Policy` (`default-src 'self'`).
   - External navigation (`will-navigate`) and popup windows (`setWindowOpenHandler`) are blocked; OS device permissions (camera/mic/geolocation) are denied.
   - Only narrow, Zod-validated IPC channels exist via `desktop/main/preload.ts`. Private keys and sockets stay in the Main Process.
2. **Host Laptop ↔ LAN Peers (`wss://` TLS 1.3 + Certificate Pinning Boundary)**
   - Host binds `0.0.0.0:<port>` over HTTPS/TLS using a fresh per-session ephemeral P-256 X.509v3 certificate (`desktop/main/tlsCert.ts`).
   - Plaintext `ws://` URLs are rejected (`normalizeHostWssUrl` in `desktop/main/lanClient.ts`).
   - Joiners verify the peer certificate's SHA-256 fingerprint against the invite-embedded pin in constant time **before** transmitting `auth_response` or the invite secret (`TLS_PIN_MISMATCH` terminates the handshake immediately on mismatch).
   - After TLS pinning succeeds, joiners prove key possession by signing a 24-byte random host nonce with Ed25519.
   - All signaling & relay frames are capped at **64 KiB**, schema-validated with Zod, and rate-limited at **5 failed join attempts per IP per 60 seconds**.
3. **Peer ↔ Peer Direct WebRTC DataChannel Boundary**
   - Direct `RTCDataChannel` connections use WebRTC's mandatory **DTLS/SCTP transport encryption** over LAN host ICE candidates (`iceServers: []`, mDNS local-IP hiding disabled for LAN candidate visibility).
   - Both direct and relayed CTI messages undergo independent Main-Process verification (`payload_hash`, `derivePeerId(sender_public_key_b64) === credential_id`, STIX schema, Ed25519 signature over RFC 8785 canonical envelope) before storage or scoring.

---

## 3. Attacker Assumptions, Caps & Known Limitations

| Threat / Gap | Current Mitigation | Known Remaining Limitation |
|---|---|---|
| **Passive / Active LAN Eavesdropper** | Host signaling & fallback relay run exclusively over **TLS 1.3 (`wss://`)** with invite-pinned X.509 SHA-256 fingerprints (`ws://` disabled); direct WebRTC channels use DTLS. | In `RELAYED` mode, the Host terminates `wss://` TLS and therefore sees relayed TLP `CLEAR`/`GREEN` traffic while forwarding between peers. Direct WebRTC channels remain peer-to-peer encrypted. |
| **Network-Level De-Anonymization** | Mesh UI hides IPs and hostnames behind `peer-*` IDs. | Pseudonymity is **not** anonymity: the Host and local switch/AP observe IP addresses at the TCP/UDP layer. |
| **Invite Leakage / Credentialed Collusion** | TTL-bounded invite tokens, instant revoke/rotate, rate limiting, and correlated-evidence down-weighting (`desktop/shared/trust.ts` aligned to `src/swarmsec/node/scoring.py`). | Anyone with a valid invite token can join with fresh keypairs (**credentialed collusion resistance** raises cost, not an absolute Sybil proof). |
| **Endorsement Theft** | Every receiver derives the IDs of messages and reports from their content and sender, and refuses others. One ID can't stand for two reports, on any peer. Peer keys must have one exact encoding, and peer IDs hold 128 bits of the key's hash, so one key is one peer. | The app and the node do not check that a report is true. |
| **Hostile Host** | A joiner signs the certificate or room that it is connected to, so a host can't use the answer to join another session as its guest. | A host sees and can drop everything in its own session. It can't change signed reports. |
| **Revoked Sender** | The app and the node read the registrar's signed log every minute and drop everything from a revoked sender from the ranking, including earlier reports and those it sends without its credential. They keep a copy, so a registrar that loses or hides a revocation is no longer believed. | A sender can be revoked only by the registrar. In sessions that do not require credentials, it can come back with a new key. |
| **Swapped or Dishonest Registrar** | Readers remember the keys of a registrar and accept new ones only one at a time, signed by two old ones. The user can enter the fingerprints before registering. A log that was shortened or rewritten is refused. While the registrar can't be reached, senders without a known credential are shown as unchecked, and don't count where credentials are required. | Without the fingerprints, the first contact relies on HTTPS alone. Whoever holds two of the three keys can issue any credential, and could show different logs to different readers. `swarmsec log-verify --copy` on two machines reveals that. |
| **Withheld or Flooded History** | Peers compare their message IDs when they connect and send what the other one misses. A peer never gets the same message twice in a session. The app keeps at most 2,000 messages from one sender and 20,000 in all. | A peer can hold back messages that nobody else has. Many keys together can fill the store in a session that does not require credentials. |
| **Relay Room Disruption** | The relay does not let a newcomer replace a member who is still active, so an old invite is not enough to throw someone out. | Anyone who knows the room ID can take a member's place for a moment while that member is reconnecting, but can't read or send anything. |
| **Scaling Limits (Host-Inclusive)** | Direct WebRTC full mesh is capped at **8 total participants including the host** (1 host + up to 7 peers; max 28 pairwise channels); sessions of **9–32 total participants including the host** (or UDP-blocked peers) use encrypted Host `wss://` Relay (`MAX_SESSION_PEERS = 32`). | Sessions larger than 32 total participants require a dedicated federated pubsub/SFU broker. |
| **Compromised Endpoint / Disabled OS Keyring** | Fail-closed by default when Electron `safeStorage` is unavailable; `--insecure-test-keystore` requires explicit opt-in and renders a persistent red banner. | A compromised OS account can access unlocked keychain secrets or in-memory keys; `--insecure-test-keystore` stores the Ed25519 key in plaintext protected only by file permissions (`0o600`). |
| **Physical Wi-Fi & Cross-Platform Installers** | Automated localhost multi-process `wss://`, TLS MITM pin-mismatch, paired WebRTC/relay, checks pass. CI installs the Linux, Windows and macOS packages and exchanges a report between two copies of each. | The packages are not signed. Physical Wi-Fi routing and firewalls remain **unverified** until tested on two laptops. |
