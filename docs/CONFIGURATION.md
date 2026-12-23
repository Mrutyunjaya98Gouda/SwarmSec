# Configuration

## Desktop app

Settings are in the window under **Privacy & Data** and are kept in the app's store. No outside server is set at the start.

| Setting | Default | Meaning |
|---|---|---|
| Retention | 30 days | Older reports are deleted, and not accepted again |
| Medium and high score | 1.0 and 2.0 | From when the ranking says "medium" or "high" |
| Our own addresses, networks and domains | Empty | Reports about them get a warning. Stays on this computer |
| Internet relay | None | `wss://` address of the relay for sessions between networks |
| STUN | Off | Finds a direct way between networks. The STUN server and the members then learn your public address |
| Registrar | None | `https://` address. With it, reports show whether their sender has a valid credential |
| Require a credential | Off | Members without a valid credential can't join, and don't count |

| Variable or option | Meaning |
|---|---|
| `SWARMSEC_RELAY_URL`, `SWARMSEC_REGISTRAR_URL` | Used as long as nothing is saved in the settings |
| `SWARMSEC_DEBUG=1` | More log messages |
| `--insecure-test-keystore`, or `SWARMSEC_INSECURE_TEST_KEYSTORE=1` | Keeps the key unencrypted if the computer has no keyring. Only for tests. The app shows a red banner |

The app keeps everything in `swarmsec-data` in its data folder: `~/.config/swarmsec-desktop` on Linux, `~/Library/Application Support/swarmsec-desktop` on macOS, `%APPDATA%\swarmsec-desktop` on Windows. **Privacy & Data** shows the exact path. To back up, close the app and copy the folder. The key in it is encrypted for this computer and this user, so a copy restores the reports elsewhere, but not the identity.

**Update and way back:** before a new version changes the store, it saves the old file next to it. To go back, close the app, rename that file, for example `swarmsec.sqlite.v4.bak`, to `swarmsec.sqlite`, and start the old version. From 0.4 on, a version refuses the store of a newer one and leaves it as it is.

## Node

| Variable | Default | Meaning |
|---|---|---|
| `REGISTRAR_URL` | `https://registrar:8000` | Must be `https`, except on this machine |
| `SWARMSEC_REGISTRAR_FINGERPRINTS` | None | The three key fingerprints from the registrar's log, separated by commas. Without them, the node trusts the keys that it sees first |
| `PEERS` | None | Addresses of other nodes, separated by commas |
| `SWARMSEC_NODE_KEY_FILE`, `SWARMSEC_NODE_CREDENTIAL_FILE` | None | The identity, from `swarmsec keygen` and `swarmsec register`. Without it, the node only receives what others send, and can't fetch what it missed |
| `SWARMSEC_NODE_TOKEN` | Random | Token for everything that only the operator may do |
| `SWARMSEC_NODE_TOKEN_FILE` | `swarmsec_node.token` | Where the random token is kept. Only its owner can read it |
| `SWARMSEC_NODE_STATE_DB` | `swarmsec_node_state.db` | Reports, revocations and the copy of the registrar's log. Each node needs its own |
| `SWARMSEC_REPLAY_DB` | `.swarmsec_replay.db` | IDs that it has seen. Each node needs its own |
| `SWARMSEC_OWN_ADDRESSES` | None | Your addresses, networks and domains, separated by commas. Reports about them get a warning and are not in the STIX feed |
| `SWARMSEC_POLL_SECONDS` | `60` | How often it reads the registrar's log and asks its peers for missing reports, from 1 to 3600 |
| `SWARMSEC_ACCEPT_PEER_ANNOUNCEMENTS` | Off | `1` lets other nodes add themselves as peers |
| `ANNOUNCE_URL` | None | Own address, sent to the peers at the start |

`GET /health` answers 200, or 503 with a list of problems. `GET /feed` gives the ranking, `GET /feed?format=stix` a STIX 2.1 bundle for other programs. The bundle has the indicators with a score from 1.0, or from `min_score` (`&min_score=0` for all), without those that have a warning or are not valid STIX. Webhooks (`POST /webhooks`) hear of reports with a score from 3.0, and have to be registered again after each start.

## Registrar

| Variable | Default | Meaning |
|---|---|---|
| `SWARMSEC_REGISTRAR_KEY_DIR` | Current folder | Keys, log and list of organizations |
| `SWARMSEC_REGISTRAR_KEY_FILE_1` to `_3`, `SWARMSEC_LOG_FILE` | In that folder | To keep the keys or the log elsewhere |
| `SWARMSEC_ORG_SECRETS`, `SWARMSEC_ORGS_FILE` | None | Who may register: `organization:sha256`, separated by commas, or a JSON file |
| `SWARMSEC_ADMIN_TOKEN` | None | Allows revocations. Without it they are off |
| `SWARMSEC_BACKUP_PASSPHRASE` | Asked for | Encrypts backups |

See [registrar/README.md](../registrar/README.md) for backup, restore, replacing keys and watching the log.

## Node, registrar and command line

| Variable | Default | Meaning |
|---|---|---|
| `TLS_CA_PATH` | The system's authorities | Your own certificate authority |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | None | Client certificate for requests to others |
| `SWARMSEC_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING` or `ERROR` |
| `SWARMSEC_LOG_FORMAT` | JSON | `text` for lines that people read more easily |
| `SWARMSEC_DEV_MODE` | Off | `1` skips certificate checks and lets the demo organizations `org-a` to `org-d` register without a secret. **Never on a server** |
| `SWARMSEC_ENROLMENT_SECRET` | None | The secret for `swarmsec register` |

Both services listen where `uvicorn` is told to, by default only on this machine. For others, use HTTPS: `uvicorn … --host 0.0.0.0 --ssl-certfile … --ssl-keyfile …`, or a reverse proxy.

## Relay

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8443` | |
| `BIND_HOST` | `127.0.0.1`, in the container `0.0.0.0` | |
| `TLS_CERT_PATH`, `TLS_KEY_PATH` | None | Without them the relay speaks plain WebSocket and needs a proxy with TLS in front. Apps refuse anything but `wss://` |
| `TRUST_PROXY` | Off | `1` takes the client's address from a header. Only behind a proxy that sets it |
| `CLIENT_IP_HEADER` | `x-forwarded-for` | The relay uses the first address in it. Choose a header that the proxy overwrites. If it only adds to it, clients can invent the first address and avoid the limit of connections |
| `MAX_ROOMS`, `MAX_PEERS_PER_ROOM` | `500`, `32` | |

`GET /healthz` answers 200 while the relay runs.
