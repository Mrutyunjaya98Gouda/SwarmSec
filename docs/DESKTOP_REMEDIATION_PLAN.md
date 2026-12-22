# SwarmSec Desktop — Remediation Tracker (`desktop-app`)

**Current status:** Remediated desktop implementation with local Linux single-host verification (3-process `wss://` integration, paired WebRTC/relay unit verification, shared Python/TS scoring vectors, clean `npm install -g` CLI test, and Linux AppImage/unpacked binary smoke tests). **Not yet signed off on two physical laptops over live Wi-Fi or Windows/macOS installers.**

---

## Verification Matrix

| Area | Status | Exact Evidence |
|---|---|---|
| TypeScript (`main` + `renderer`) | **Verified** | `npm run typecheck` — 0 errors |
| ESLint (`--max-warnings=0`) | **Verified** | `npm run lint` — 0 errors, 0 warnings |
| Fail-closed `safeStorage` keystore & `--insecure-test-keystore` | **Verified** | [keyStore.test.ts](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/desktop/tests/keyStore.test.ts) + packaged `linux-unpacked` fail-closed/opt-in binary smoke tests |
| Encrypted `wss://` TLS 1.3 + invite-pinned cert + MITM `TLS_PIN_MISMATCH` + `ws://` rejection | **Verified** | [tlsAndNetworkErrors.test.ts](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/desktop/tests/tlsAndNetworkErrors.test.ts) |
| LAN IPv4 discovery mock, `EADDRINUSE` port conflict, TCP blackhole timeout, 32-peer host-inclusive cap (`SESSION_FULL`) | **Verified** | [tlsAndNetworkErrors.test.ts](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/desktop/tests/tlsAndNetworkErrors.test.ts) |
| Paired `RTCPeerConnection` direct mesh & UDP-blocked / >8-participant relay fallback | **Verified (Mocked RTC)** | [webrtcAndRelay.test.ts](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/desktop/tests/webrtcAndRelay.test.ts) (paired `RTCPeerConnection` double over real `wss://` signaling) |
| 3-process encrypted `wss://` session + STIX 2.1 Indicator/Sighting + SQLite persistence | **Verified (Loopback)** | [multiProcessLan.test.ts](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/desktop/tests/multiProcessLan.test.ts) across 3 isolated OS processes on `127.0.0.1` |
| Python ↔ TypeScript deterministic trust-scoring parity | **Verified** | [trust_scoring_vectors.json](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/tests/vectors/trust_scoring_vectors.json) verified by both [test_shared_vectors.py](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/tests/test_shared_vectors.py) (`pytest`: 130/130) & [sharedVectors.test.ts](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/desktop/tests/sharedVectors.test.ts) (Vitest: 34/34) |
| npm registry check (`swarmsec-desktop`) | **Checked** | `npm view swarmsec-desktop version` -> `E404` (name available/unclaimed, not published to npmjs.org) |
| Clean tarball `npm install -g` | **Verified with Node 26 note** | `npm install -g --allow-scripts=electron` in `/tmp/swarmsec-global-test`: `swarmsec --version` & `--help` succeeded; Node v26.14.0 hit an `extract-zip` partial extraction issue inside Electron's `install.js` unless unpacked or run on Node 22 LTS |
| Linux desktop bundle (`linux-unpacked` & `AppImage`) | **Verified (Headless)** | `SwarmSec-0.2.0.AppImage` (122 MB) & `linux-unpacked/swarmsec-desktop` booted headless, initialized SQLite WASM & keystore policy cleanly |
| **Physical two-laptop Wi-Fi routing, firewalls & live Chromium WebRTC ICE** | **Unverified** | Pending human run via [TWO_LAPTOP_LAN_TEST.md](file:///home/cyberghost9813/ClassStuffs/Projects/SwarmSec/docs/TWO_LAPTOP_LAN_TEST.md) |
| **Windows NSIS / macOS DMG installers & UI** | **Unverified** | Not built or tested on this single Linux machine |

---

## Resolution of All 8 Review Items

1. **Physical multi-laptop test caveat:** Documented prominently in `README.md`, `THREAT_MODEL.md`, and `docs/TWO_LAPTOP_LAN_TEST.md` (not claimed as physically verified yet).
2. **Encrypted authenticated `wss://` relay:** Host starts TLS 1.3 `https`/`wss://` using ephemeral Ed25519 X.509v3 certs (`desktop/main/tlsCert.ts`), embeds SHA-256 fingerprint in invite token (`SWARM-...<pin>`), and clients reject `ws://` and pin-verify BEFORE sending `auth_response`.
3. **Fail-closed private-key storage:** Removed silent `file-0600` fallback (`KeyStoreUnavailableError` if Electron `safeStorage` is unavailable); added explicit opt-in `--insecure-test-keystore` with persistent red UI warning banner and key-lock screen.
4. **Constrained STIX 2.1 profile & AGENTS.md trust parity:** Remodeled desktop payloads to STIX 2.1 `Indicator`, `Sighting`, `Opinion` (plus `Observed-Data-lite`, `Identity`, official TLP `CLEAR`/`GREEN` marking UUIDs), separated envelope, RFC 8785 JCS signing, and aligned `desktop/shared/trust.ts` 100% with `src/swarmsec/node/scoring.py` via shared cross-language JSON vectors.
5. **Clean global `npm install -g` + registry check:** Verified `swarmsec-desktop` (`E404` unclaimed), tested `npm install -g --allow-scripts=electron` into a throwaway prefix, documented npm 12 `--allow-scripts=electron` & Node 26 `extract-zip` caveat.
6. **Installer verification:** Built and headless smoke-tested `release/linux-unpacked` and `release/SwarmSec-0.2.0.AppImage`; explicitly listed Windows NSIS and macOS DMG as unverified.
7. **Expanded test suite:** Grew Vitest coverage from 22 tests (8 files) to **34 tests across 12 files** plus **130/130 pytest tests** covering keystore policies, TLS pinning/MITM, LAN IP discovery, `EADDRINUSE`, blackhole timeout, 32-participant cap, paired WebRTC Direct/Relay fallback, STIX 2.1, shared vectors, and fail-closed/banner UI tests.
8. **Clear host-inclusive peer limits:** `MAX_DIRECT_MESH_PEERS = 8` (total participants including host, max 28 pairwise channels) and `MAX_SESSION_PEERS = 32` (total participants including host) documented identically across code constants, UI copy, `README.md`, and `THREAT_MODEL.md`.
