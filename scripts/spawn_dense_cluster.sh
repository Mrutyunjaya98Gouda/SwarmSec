#!/usr/bin/env bash
# spawn_dense_cluster.sh — Sprint 4 Attack Script 1
#
# Simulates a "credentialed collusion resistance" test (NOT "Sybil resistance"
# or "collusion detection" — see AGENTS.md terminology).
#
# Several pseudonyms rapidly, densely endorse each other. Every colluding
# pseudonym publishes an indicator and endorses every other colluding
# pseudonym's indicator in quick succession.
#
# Usage:
#   ./scripts/spawn_dense_cluster.sh [NODE_URL] [REGISTRAR_URL] [NUM_COLLUDERS]
#
# Example (local HTTPS cluster):
#   ./scripts/spawn_dense_cluster.sh https://localhost:8001 https://localhost:8000 4

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
if [ ! -x "${PYTHON_BIN}" ]; then
    PYTHON_BIN="python3"
fi

NODE_URL="${1:-https://localhost:8001}"
REGISTRAR_URL="${2:-https://localhost:8000}"
NUM_COLLUDERS="${3:-4}"

echo "=== SwarmSec Dense Cluster Attack ==="
echo "Target node:          ${NODE_URL}"
echo "Registrar:            ${REGISTRAR_URL}"
echo "Colluding pseudonyms: ${NUM_COLLUDERS}"
echo ""

PYTHONPATH="${REPO_ROOT}/src" "${PYTHON_BIN}" - "${NODE_URL}" "${REGISTRAR_URL}" "${NUM_COLLUDERS}" <<'PYEOF'
import base64
import json
import sys
import time
from pathlib import Path
import httpx
from swarmsec.crypto.keys import generate_keypair, serialize_private_key, serialize_public_key

node_url, registrar_url, num_colluders = sys.argv[1].rstrip("/"), sys.argv[2].rstrip("/"), int(sys.argv[3])
ca_path = Path("certs/ca.pem")
cert_path, key_path = Path("certs/node1.pem"), Path("certs/node1.key")
verify = str(ca_path) if (node_url.startswith("https://") and ca_path.exists()) else False
cert = (str(cert_path), str(key_path)) if (node_url.startswith("https://") and cert_path.exists() and key_path.exists()) else None

with httpx.Client(verify=verify, cert=cert, timeout=10.0) as client:
    print(f"[1/4] Registering {num_colluders} colluding pseudonyms...")
    creds = []
    for i in range(1, num_colluders + 1):
        priv, pub = generate_keypair()
        pub_b64 = base64.b64encode(serialize_public_key(pub)).decode("ascii")
        priv_b64 = base64.b64encode(serialize_private_key(priv)).decode("ascii")
        resp = client.post(f"{registrar_url}/register", json={"org_id": f"colluder-{i}", "pseudonym_public_key": pub_b64})
        resp.raise_for_status()
        cred_id = resp.json()["credential"]["credential_id"]
        creds.append((cred_id, priv_b64))
        print(f"  Registered colluder-{i}: {cred_id[:8]}...")

    print("\n[2/4] Each colluder publishing an indicator...")
    target_pattern = "[ipv4-addr:value = '198.51.100.88']"
    ind_ids = []
    for idx, (cred_id, priv_b64) in enumerate(creds):
        pat = target_pattern if idx == 0 else f"[ipv4-addr:value = '198.51.100.{100 + idx}']"
        resp = client.post(f"{node_url}/publish", json={"credential_id": cred_id, "private_key_b64": priv_b64, "pattern": pat})
        resp.raise_for_status()
        ind_id = resp.json()["indicator_id"]
        ind_ids.append(ind_id)
        print(f"  colluder-{idx+1} published: {ind_id}")

    print("\n[3/4] Dense cross-endorsement (every colluder endorses every other)...")
    sent = 0
    for i, (cred_id, priv_b64) in enumerate(creds):
        for j, target_ind_id in enumerate(ind_ids):
            if i != j:
                resp = client.post(
                    f"{node_url}/feedback",
                    json={"credential_id": cred_id, "private_key_b64": priv_b64, "indicator_id": target_ind_id, "opinion": "strongly-agree"},
                )
                resp.raise_for_status()
                sent += 1
    print(f"  Total endorsements sent: {sent}")

    print("\n[4/4] Querying target indicator score...")
    time.sleep(1)
    q = client.get(f"{node_url}/query", params={"pattern": target_pattern})
    q.raise_for_status()
    result = q.json()
    print("\n=== RESULT ===")
    print(json.dumps(result, indent=2))
    if "feedback_downweighted" in result.get("flags", []):
        print("\n✓ DETECTED: Dense cluster was down-weighted (feedback_downweighted flag present)")
    else:
        print("\n⚠ NOT DETECTED: Dense cluster was NOT flagged for down-weighting")
PYEOF
