# SwarmSec Desktop — Remediation Plan (post-review)

**Current status:** implemented desktop *pilot* with local multi-process verification.
Not production-ready. Not verified on physical laptops.

## Verification matrix

| Area | Verified | Unverified |
|---|---|---|
| Typecheck / lint / 22 Vitest tests | Yes | — |
| 3-process localhost signaling, auth, join/leave, signed message relay, SQLite reload | Yes (`127.0.0.1`) | Wi-Fi/LAN routing, firewalls, real laptops |
| Python prototype (128 pytest) | Yes | — |
| Headless Electron main-process boot (Linux) | Yes | Renderer UI on Windows/macOS/Linux |
| `npm pack` tarball | Created | `npm install -g` in clean env; `swarmsec` launch from global install |
| Real `RTCPeerConnection` establishment, relay fallback | No | Both |
| LAN IP discovery, port conflict, firewall failure paths | No | All |
| Relay confidentiality | **Not provided** (`ws://`) | — |
| Installers (AppImage/DMG/NSIS) | None built | All |
| npm name availability | Not checked | `npm view swarmsec-desktop` |

## Known issues (from review)

1. **Not a physical multi-laptop test.** Localhost only.
2. **Relay is unencrypted `ws://`.** Signatures give origin/integrity, not confidentiality.
3. **Key fallback:** `file-0600` is an access control, not encryption; it is silently used when `safeStorage` is unavailable.
4. **Divergence risk from AGENTS.md:** custom report model instead of the constrained STIX 2.1 profile (Indicator, Sighting, Observed-Data-lite, Identity, Marking-Definition CLEAR/GREEN); TS trust model is a port of `src/swarmsec/node/scoring.py` with different entropy weights and no shared vectors.
5. **npm evidence incomplete.**
6. **Packaging incomplete.**
7. **Test coverage narrower than feature list.**
8. **Peer limit ambiguity.**

## Plan

### P0 — Safety and honesty (no design decisions needed)
- [ ] Key policy: if `safeStorage` is unavailable, refuse to create/load a key with clear instructions. Add explicit `--insecure-test-keystore` flag, labelled in UI/docs as unprotected, test data only. Tests for both paths.
- [ ] Persistent in-app banner: "LAN pilot — `ws://` relay is unencrypted; test data only."
- [ ] README / THREAT_MODEL: pilot wording, verified/unverified matrix (done in README; extend THREAT_MODEL).
- [ ] Define limits as **total participants including the host**: direct mesh ≤ 8 (28 channels); relay session ≤ 32. Update constants' comments, UI text, docs.

### P1 — Design decisions (needs owner approval)
- [ ] **Relay confidentiality.** (a) per-session self-signed `wss://` with fingerprint pinned in the invite *(recommended)*; (b) application-layer AEAD keyed from the invite secret; (c) remain test-data-only.
- [ ] **STIX alignment.** Remodel payloads as Indicator + Sighting with TLP Marking-Definition CLEAR/GREEN; keep CTI payload and transport envelope separate; RFC 8785 canonicalization before Ed25519 signing.
- [ ] **Trust parity.** Shared JSON test vectors consumed by both pytest and Vitest. Either match Python exactly (entropy weights, time decay 0.5→1.0 over 7 days, burst 0.7/1h) or document each intentional difference. Do not replace the specified model or claim parity without vectors.

### P2 — Verification
- [ ] Real WebRTC establishment test and relay fallback test.
- [ ] LAN IP discovery, port-in-use, firewall-timeout error tests.
- [ ] Clean-environment `npm install -g ./tarball` (throwaway prefix) + launch check; record result.
- [ ] `npm view swarmsec-desktop` availability check; record separately from name choice.
- [ ] Build and smoke-test Linux AppImage/dir. Windows/macOS: list as unverified unless built on those OSes.
- [ ] Two-laptop LAN test script + checklist with a results table (to be run by a human on two laptops).

### P3 — Review access
- [x] Commit on `desktop-app` and push for review. Never merge to `main`.

## Exit criteria for "production-ready"
Encrypted authenticated relay (or documented test-data-only scope), no plaintext key fallback, AGENTS.md-conformant STIX + trust with shared vectors, clean global install proven, installers smoke-tested per OS, and a recorded two-laptop LAN test.
