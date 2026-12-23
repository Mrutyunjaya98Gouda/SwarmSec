# SwarmSec

[![CI](https://github.com/Mrutyunjaya98Gouda/SwarmSec/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Mrutyunjaya98Gouda/SwarmSec/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/Mrutyunjaya98Gouda/SwarmSec?include_prereleases)](https://github.com/Mrutyunjaya98Gouda/SwarmSec/releases)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

SwarmSec lets organizations that trust each other to some degree exchange reports about threats: addresses, domains, web addresses and file hashes. Every report is signed. Each participant ranks the reports on their own computer by how many independent members confirm them, and can see why. There is no central database and no blockchain.

![Three members have reported the same domain, and the app shows what they wrote and how the score came about](docs/images/reports.png)

*Version 0.4.0 with three copies on one computer, in the test mode without a keyring.*

**State: beta.** What was checked and what was not is in [docs/READINESS.md](docs/READINESS.md). The packages are not signed. There has been no independent security review.

> SwarmSec only advises. The score says how many members agree, not that they are right. It never blocks anything by itself.

## Quick start: the desktop app

You need Git, and Node.js 22.12 or newer.

```bash
git clone https://github.com/Mrutyunjaya98Gouda/SwarmSec.git
cd SwarmSec
./setup.sh
npm run start:built
```

On Windows, use `node bin/setup.cjs` instead of `./setup.sh`. On a computer without a keyring, such as a virtual machine, the app does not start, because it could not protect its key. For a test without real data: `npm run start:built -- --insecure-test-keystore`.

**The first session**

1. Laptop A: open **Start / Join**, click **Start LAN Host Session**, and copy the address and the invite token.
2. Laptop B, in the same network: enter both under **Join a Network** and click **Authenticate & Join LAN Mesh**. The invite holds the fingerprint of A's certificate, so B notices if somebody else answers.
3. Open **Threat Intel** on both, enter an indicator and click **Sign & Broadcast Report**. The other side can add a sighting, agree or disagree. **Why?** shows what the members wrote and explains the score.

To look around alone, start the offline simulation on the same page. It is marked as a simulation all the time.

**Between networks**, the apps meet at a relay. None is configured, because its operator sees who connects when. [relay/README.md](relay/README.md) shows how to run one. Then enter its `wss://` address under **Privacy & Data**.

**Packages:** the [releases](https://github.com/Mrutyunjaya98Gouda/SwarmSec/releases) have an AppImage for Linux, an installer for Windows, a disk image for Macs with Apple silicon, and the Python package. `gh attestation verify <file> --repo Mrutyunjaya98Gouda/SwarmSec` shows whether a file was built from this repository. `npm run pack:linux`, `pack:win` or `pack:mac` makes an AppImage, an installer or a disk image in `release/`. The packages are not signed, so Windows and macOS warn about them.

## Quick start: registrar and node

You need Python 3.11 or newer. This starts both on your computer in development mode, which allows plain HTTP and four demo organizations.

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/pip install --no-deps -e .
export SWARMSEC_DEV_MODE=1 PATH="$PWD/.venv/bin:$PATH"
mkdir -p demo && cd demo

uvicorn swarmsec.registrar.app:app --port 8000 &
sleep 3
swarmsec keygen
swarmsec register --registrar http://127.0.0.1:8000 --identity org-a --key pseudonym.pub

export REGISTRAR_URL=http://127.0.0.1:8000
export SWARMSEC_NODE_KEY_FILE=pseudonym.key SWARMSEC_NODE_CREDENTIAL_FILE=credential.json
uvicorn swarmsec.node.app:app --port 8001 &
sleep 3
swarmsec submit --pattern "[domain-name:value = 'c2.evil.net']"
swarmsec submit --pattern "[ipv4-addr:value = '8.8.8.8']"
swarmsec feed
```

The feed shows both reports, and a warning not to block the second one. Stop both programs with `kill %1 %2`. For real use, see [registrar/README.md](registrar/README.md) and [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Architecture

| Part | What it does | Language |
|---|---|---|
| Desktop app (`desktop/`) | Hosts or joins a session, shares and ranks reports. For Linux, Windows and macOS | TypeScript, Electron |
| Relay (`relay/`) | Connects apps in different networks. It can't read what they send | TypeScript |
| Registrar (`src/swarmsec/registrar/`) | Checks organizations and signs their credentials. Optional for the app | Python |
| Node (`src/swarmsec/node/`) | Shares and ranks reports without a window, over HTTP. It has the same credentials and scores as the app, but another message format, so **a node and an app can't exchange reports** | Python |

```mermaid
flowchart LR
  subgraph session [Desktop session, up to 32 members]
    A[App: host] <-->|WebRTC or TLS| B[App]
    A <-->|WebRTC or TLS| C[App]
    B <-->|WebRTC| C
  end
  A <-.->|encrypted for the members| R[Relay, only between networks]
  R <-.-> D[App in another network]
  G[Registrar] -->|signed log of credentials| A
  G -->|signed log of credentials| N1
  subgraph nodes [Python nodes]
    N1[Node] <-->|HTTPS| N2[Node]
  end
```

Each app and node checks every signature itself and keeps its own store. [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) says who is trusted with what.

## The score

The first report of an indicator counts 0. Each further independent member adds the weight of its type, from 0.5 for an address to 1.0 for a file hash and more for exact patterns. Members who share a source or a text, or who mostly endorse each other, add less or nothing. The weight depends on the structure of a pattern, not on the words in it, and is at most 1.4. Members who disagree lower the score by as much as others raise it. From 1.0 the ranking says "medium corroboration", from 2.0 "high". The full formula is in [NOTES.md](NOTES.md). The app and the node calculate the same score, which 55 shared test cases check.

Reports about private or reserved addresses, public DNS servers and the addresses that you enter as your own get a warning, whatever their score.

## Evidence

| Claim | Where it is tested |
|---|---|
| The packages work on Linux, Windows and macOS | CI installs each one, starts two copies and lets them exchange signed reports: [smoke-packaged.cjs](scripts/smoke-packaged.cjs) |
| Ten members who copy one source count as one, and two members never reach "high corroboration" | [test_member_attacks.py](tests/test_member_attacks.py) |
| App and node calculate the same score | 55 shared cases: [vectors](tests/vectors/trust_scoring_vectors.json) |
| A relay can't read reports | [internetRelay.test.ts](desktop/tests/internetRelay.test.ts) |
| Three members who lie together succeed, and two defences against it were not good enough | [Collusion study](docs/collusion-study/README.md), which CI repeats |

The [threat model](docs/THREAT_MODEL.md) names the test for each promise, and [READINESS.md](docs/READINESS.md) what was not tested.

## What it does not do

- **It does not stop members who lie together.** Three colluding members bring a false file hash to "high corroboration", and four to the score at which a node sends alerts. Two can't reach "high" with any pattern, but they reach "medium". Colluders can also push a genuine report down: each member who disagrees cancels about one who confirms. We tested two defences, and neither was good enough: [the study](docs/collusion-study/README.md). Admit only organizations that you know, and check before you act.
- **It does not make anybody anonymous.** Reports carry a pseudonym, but the host sees the IP addresses of the members, a relay too, and the registrar knows which organization has which key.
- **It does not hide reports from the host.** A host sees everything in its session. A relay does not.
- **It does not take confidential reports.** Only TLP:CLEAR and TLP:GREEN are possible.
- **It does not block, and does not replace a threat intelligence platform.** A node has a STIX feed for other programs. There is no TAXII server and no import. [What other tools do better](docs/COMPARISON.md).
- **It does not scale beyond a small group.** A desktop session has at most 32 members.
- **It does not update itself.**

## Troubleshooting

| What you see | What to do |
|---|---|
| "Keystore Encryption Unavailable" | Unlock the keyring of the computer: GNOME Keyring or KWallet on Linux, Keychain on macOS |
| The AppImage ends at once with a message about the sandbox | Ubuntu 24.04 blocks the sandbox of AppImages. `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0` allows it until the next start, for all programs. Or start the app from the source |
| The AppImage says that FUSE is missing | Install `libfuse2` (`libfuse2t64` on Ubuntu 24.04), or start it with `APPIMAGE_EXTRACT_AND_RUN=1` |
| "Port 9443 is already in use" | Choose another port in the form |
| The other laptop can't be reached | Use the address that the host shows, not `127.0.0.1`. Allow TCP port 9443 in the host's firewall, for example with `sudo ufw allow 9443/tcp`. Guest networks often separate their devices |
| `TLS_PIN_MISMATCH`, `INVALID_INVITE`, `EXPIRED_INVITE`, `REVOKED_INVITE` | Copy the whole token again, or ask the host for a new one with **Rotate Invite** |
| `RATE_LIMITED` | Too many failed attempts from your address. Wait one minute |
| A link says `RELAYED` | No direct connection was possible, the session has more than 8 members, or the computer has no default route. Reports still arrive, over the host or the relay |
| "The registrar's log no longer contains what it contained before" | The registrar was reset, or somebody changed its log. Ask its operator before you remove it and register again |
| A node says "Unsupported message version" | Update all nodes together |

## Development

```bash
npm run lint && npm run typecheck && npm run test:coverage
.venv/bin/pip install --require-hashes -r requirements-dev.txt
.venv/bin/pytest
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules, [docs/BENCHMARKS.md](docs/BENCHMARKS.md) the speed.

## Documents

[Threat model](docs/THREAT_MODEL.md) · [Configuration](docs/CONFIGURATION.md) · [Decisions](docs/DECISIONS.md) · [Readiness](docs/READINESS.md) · [Benchmarks](docs/BENCHMARKS.md) · [Comparison](docs/COMPARISON.md) · [Collusion study](docs/collusion-study/README.md) · [Test with two laptops](docs/TWO_LAPTOP_LAN_TEST.md) · [Design notes and formula](NOTES.md) · [Changes](CHANGELOG.md) · [Report a vulnerability](SECURITY.md)

[docs/DESIGN.md](docs/DESIGN.md) and [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md) are from the beginning of the project and kept as history. The program differs from them.

## License

Apache-2.0, see [LICENSE](LICENSE).
