# SwarmSec Desktop — Physical Two-Laptop LAN Test Runbook & Sign-Off Checklist

> [!IMPORTANT]
> **Status: the maintainer tried the app on two laptops on 23 December 2026 and reported that everything worked. The table below has not been filled in.**
> Automated tests in this repository verify encrypted `wss://` signaling, invite-pinned TLS 1.3 certificates, Ed25519 challenge-response, STIX 2.1 validation, SQLite persistence, and hybrid WebRTC/relay state logic across multiple OS processes on `127.0.0.1` (and a headless Linux packaged-binary boot check). Real Wi-Fi router routing, OS firewall prompts, and Chromium-to-Chromium WebRTC ICE negotiation across two separate machines depend on the machines and the network, so fill in the table for each pair that you test.

---

## Prerequisites

- Two physical laptops (**Laptop A** and **Laptop B**) connected to the **same Wi-Fi / LAN subnet** (disable AP/client isolation on mobile hotspots or guest networks if enabled).
- Node.js **22.12+** and npm installed on both laptops (or a packaged installer built for each OS).
- Clean build / local CLI installation on each laptop:
  ```bash
  git clone https://github.com/Mrutyunjaya98Gouda/SwarmSec.git
  cd SwarmSec
  ./setup.sh
  ```
  Or install via local tarball in a clean prefix / global environment:
  ```bash
  npm pack
  npm install -g --allow-scripts=electron ./swarmsec-desktop-0.4.1.tgz
  swarmsec --version
  ```

---

## Firewall Preparation (Laptop A — Host)

Allow inbound **TCP on port `9443`** (or your chosen listening port) for the encrypted `wss://` server, plus high-range UDP for direct WebRTC ICE if testing `DIRECT` links:

- **Linux (UFW):**
  ```bash
  sudo ufw allow 9443/tcp
  ```
- **Windows (Defender Firewall):** Accept the Windows Security prompt allowing Electron/SwarmSec on **Private networks** (or verify inbound rule for TCP `9443`).
- **macOS:** Accept the macOS application firewall prompt when starting the host session.

> **Test-only keystore note:** If launching in an environment without an OS keyring (`safeStorage`), SwarmSec fails closed by default. Pass `swarmsec --insecure-test-keystore` explicitly only with non-sensitive test data.

---

## Test Procedure & Verification Table

| Step | Action | Expected Result | Pass / Fail | Notes |
|---|---|---|---|---|
| **1. Launch & Identity** | Start `swarmsec` on **Laptop A** and **Laptop B**. Check header & Privacy tab. | Each laptop displays its own unique pseudonymous `peer-*` ID and `OS Keychain Encrypted (safeStorage)` badge (no hostnames or personal names). | [ ] Pass / [ ] Fail | |
| **2. Start Host Session** | On **Laptop A**, open `Start / Join`, keep TCP port `9443`, click **Start LAN Host Session**. | Status shows `Hosting LAN`; a reachable LAN IPv4 address (e.g. `192.168.x.x:9443`), `TLS 1.3 Pin (SHA-256)`, and pinned invite token (`SWARM-....<pin>`) appear. | [ ] Pass / [ ] Fail | |
| **3. Wrong Invite / Pin Check** | On **Laptop B**, enter Host IP:port with a 1-character typo in the invite secret or TLS pin and click **Authenticate & Join LAN Mesh**. | Connection fails cleanly with `INVALID_INVITE` or `TLS_PIN_MISMATCH`; Laptop A shows **only 1 peer** (no leak). | [ ] Pass / [ ] Fail | |
| **4. Real Join & Direct Mesh** | Copy exact Host IP:port and pinned invite token from Laptop A to Laptop B; join. Open **Network Console** on both. | Both laptops show `Connected` / `Hosting LAN`, `2` verified peers, a brief join pulse, toast notification, and an established link edge (`DIRECT` solid emerald if UDP succeeds, or `RELAYED` dashed cyan if UDP is blocked by LAN AP/firewall). | [ ] Pass / [ ] Fail | Link mode observed: _____ |
| **5. Share & Corroborate STIX 2.1** | On **Laptop A**, open **Threat Intel**, submit IPv4 `203.0.113.42` (`TLP:GREEN`). Wait 2s. On **Laptop B**, inspect the feed and click **Sighting**. | On Arrival, Laptop B shows `203.0.113.42` as `Score 0.00` (`UNCONFIRMED — single source`). After Laptop B clicks **Sighting**, both laptops update to `Score 0.50`, `Sources: 2`, `Sightings: 1`. Click **Why?** to verify breakdown. | [ ] Pass / [ ] Fail | |
| **6. Invite Revoke Test** | On **Laptop A**, click **Revoke Invite**. Try joining from another instance/tab using the old invite. | Existing session stays healthy; new join fails with `REVOKED_INVITE`. | [ ] Pass / [ ] Fail | |
| **7. Clean Departure** | On **Laptop B**, click **Leave Session**. | Laptop A immediately removes Laptop B from the graph, logs `peer_left (graceful)`, and updates peer count to `1`. | [ ] Pass / [ ] Fail | |
| **8. Reconnect & Host Shutdown** | Re-rotate invite on Laptop A, rejoin from Laptop B, then click **Stop Host** on Laptop A. | Laptop B transitions to `Disconnected` with `host_shutdown` notice and displays a working **Reconnect** control; SQLite history persists locally across restart. | [ ] Pass / [ ] Fail | |

---

## Run Metadata (Fill After Physical Execution)

- **Date / Time (UTC):** ___________________________
- **Laptop A OS / Arch / Node version:** ___________________________
- **Laptop B OS / Arch / Node version:** ___________________________
- **Network Type:** Home Wi-Fi / Office VLAN / Mobile Hotspot (circle one)
- **WebRTC Mode Observed:** Direct (`DIRECT`) / Host WSS Relay (`RELAYED`)
- **Tester Initials:** ___________________________
