# SwarmSec Host-Blind `wss://` Relay Server

A minimal, stateless Node.js WebSocket router that allows SwarmSec desktop installations on **different WiFis / NATs** to connect without a VPN or router port-forwarding.

## Security Model
- **Host-Blind E2EE:** Every invite secret, STIX 2.1 report/sighting/opinion, WebRTC SDP/ICE payload, and group key is encrypted end-to-end (`X25519` + `HKDF-SHA256` + `AES-256-GCM`) inside each participant's Electron Main Process. This relay only observes `roomId`, `peerId`, and opaque ciphertexts.
- **No Plaintext Downgrade:** Clients require `wss://` with standard CA verification.
- **Abuse Controls:** 64 KiB max frame size, per-IP connection rate limits, per-socket message rate limits, max room capacity, un-admitted peer broadcast gating, and automatic idle room expiry.

## Quick Deploy (TLS Managed Automatically)

### Option A: Fly.io
```bash
cd relay
fly launch --copy-config
fly deploy
# Your relay URL will be: wss://<your-app-name>.fly.dev
```

### Option B: Render
1. Push this repository to GitHub.
2. Create a new **Blueprint** or **Web Service (Docker)** pointing to `relay/Dockerfile`.
3. Your relay URL will be `wss://<your-service>.onrender.com`.

### Option C: Self-Hosted Docker with Direct TLS
```bash
docker build -t swarmsec-relay ./relay
# certs/ holds copies of fullchain.pem and privkey.pem that UID 1000 can read.
# Certbot's live/ directory has only links, which don't work inside the container.
docker run -p 8443:8443 \
  -v "$PWD/certs:/certs:ro" \
  -e TLS_CERT_PATH=/certs/fullchain.pem \
  -e TLS_KEY_PATH=/certs/privkey.pem \
  swarmsec-relay
```

Set `TRUST_PROXY=1` only when a proxy in front of the relay sets the client address. Otherwise clients can forge it and avoid the connection limit. `CLIENT_IP_HEADER` names the header: `x-forwarded-for` by default, `fly-client-ip` on Fly.io.

## Using Your Relay URL in SwarmSec Desktop
- Paste `wss://<your-relay-host>` into **Privacy & Settings → Internet Relay Server URL**, OR
- Launch with `SWARMSEC_RELAY_URL=wss://<your-relay-host> npm start`.
