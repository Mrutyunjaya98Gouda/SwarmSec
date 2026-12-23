# SwarmSec Python FastAPI Registrar Deployment

This directory packages the centralized **SwarmSec Identity Plane** (`src/swarmsec/registrar/app.py`) for local or cloud hosting so SwarmSec Desktop installations can:

1. Register enrolled organizations (`POST /register`, with an enrolment secret) and receive a **2-of-3 Ed25519** signed pseudonymous credential.
2. Read the signed log of all credentials, revocations and key changes (`GET /log?start=0&limit=1000`) and check it themselves.

The operator can revoke a credential with `POST /credential/{id}/revoke`, which is off until `SWARMSEC_ADMIN_TOKEN` is set. `GET /pubkeys` and `GET /credential/{id}` are for people.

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

## Back up and restore

The three keys, the log and the list of organizations belong together. Enrolment secrets are configuration (`SWARMSEC_ORG_SECRETS`) and not included. The backup is one encrypted file. It can be made while the registrar runs:
```bash
export SWARMSEC_BACKUP_PASSPHRASE='<a long passphrase, kept somewhere else>'
swarmsec registrar backup /media/usb/registrar-2026-12-23.backup
swarmsec registrar restore /media/usb/registrar-2026-12-23.backup   # only into an empty data directory
```
Use the same `SWARMSEC_*` settings as the registrar, so that the commands find its files. Each backup is opened and checked before the command reports success. A log that is older than what the nodes have already seen is refused by them, so back up after each new credential and each revocation. If the backup is too old, copy the file that `log-verify --copy` keeps (see below) over `transparency_log.jsonl`. It has the same format, and the registrar checks it when it starts.

## Replace a key

Stop the registrar, replace the key and start it again:
```bash
swarmsec registrar rotate-key --number 2
```
The two other keys sign the change, and existing credentials stay valid. Nodes and apps follow within a minute. Send the new fingerprints to organizations that join later. Replacing one key at a time also works if a key was stolen, as long as it is only one.

## Watch the log from a second machine

```bash
swarmsec log-verify --registrar https://registrar.example --copy registrar.jsonl --fingerprints <a>,<b>,<c>
```
Run this regularly, for example from cron, on a machine that the registrar's operator does not control. It keeps a copy and ends with status 2 if the registrar removed or changed an entry. Compare the last hash that it prints with other organizations.
