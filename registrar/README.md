# SwarmSec Python FastAPI Registrar Deployment

This directory packages the centralized **SwarmSec Identity Plane** (`src/swarmsec/registrar/app.py`) for local or cloud hosting so SwarmSec Desktop installations can:

1. Register enrolled organizations (`POST /register`, with an enrolment secret) and receive a **2-of-3 Ed25519** signed pseudonymous credential.
2. Fetch the 3 registrar public keys (`GET /pubkeys`) to verify peer credentials locally offline.
3. Verify transparency log Merkle inclusion proofs (`GET /log/proof/{index}`).
4. Check credential revocation status (`GET /credential/{id}`, `GET /revocations`) and revoke compromised credentials (`POST /credential/{id}/revoke`, which is off until `SWARMSEC_ADMIN_TOKEN` is set).

An organization has one active credential. Registering again revokes the earlier one.

## Enrol an organization
```bash
swarmsec enrol --identity my-soc
```
Send the printed secret to the organization over a private channel. Add the printed `my-soc:<sha256>` entry to `SWARMSEC_ORG_SECRETS`, or to the JSON file in `SWARMSEC_ORGS_FILE`.

## Local Run
From the repository root:
```bash
SWARMSEC_DEV_MODE=1 .venv/bin/uvicorn swarmsec.registrar.app:app --host 127.0.0.1 --port 8000
```
Then open SwarmSec Desktop -> **Privacy & Data** -> **Organization Registration**, enter `http://127.0.0.1:8000` and an allowed Organization ID (`org-a`, `org-b`, `org-c`, or `org-d`).

## Render Deployment (HTTPS)
1. In Render, create a **New Web Service** connected to this repository (`main` branch).
2. Leave **Root Directory** empty (repository root) so Docker can copy `src/` and `pyproject.toml`.
3. Set **Runtime** to **Docker** and **Dockerfile Path** to `registrar/Dockerfile`.
4. Add environment variables:
   - `PORT=8000`
   - `SWARMSEC_REGISTRAR_KEY_DIR=/app/registrar-data` (attach a persistent disk at `/app/registrar-data` in production so keys and the transparency log survive restarts)
   - `SWARMSEC_ORG_SECRETS=my-soc:<sha256>,partner:<sha256>`
   - `SWARMSEC_ADMIN_TOKEN=<strong-random-secret>`
5. Once live at `https://<your-registrar>.onrender.com`, paste that `https://` URL into SwarmSec Desktop -> **Organization Registration**.

Do not set `SWARMSEC_DEV_MODE` on a server. Copy the key fingerprints from the startup log to each node's `SWARMSEC_REGISTRAR_FINGERPRINTS`.
