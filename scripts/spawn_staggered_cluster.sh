#!/usr/bin/env bash
# spawn_staggered_cluster.sh — Sprint 4 Attack Script 2
#
# Same underlying collusion as spawn_dense_cluster.sh, but with staggered timing,
# sparser mutual endorsement (~50% coverage), and camouflage endorsements to
# non-cluster indicators — closer to what a patient adversary would do.
#
# Usage:
#   ./scripts/spawn_staggered_cluster.sh [NODE_URL] [REGISTRAR_URL] [NUM_COLLUDERS] [STAGGER_SECONDS]
#
# Example:
#   ./scripts/spawn_staggered_cluster.sh https://localhost:8001 https://localhost:8000 5 1

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
if [ ! -x "${PYTHON_BIN}" ]; then
    PYTHON_BIN="python3"
fi

NODE_URL="${1:-https://localhost:8001}"
REGISTRAR_URL="${2:-https://localhost:8000}"
NUM_COLLUDERS="${3:-5}"
STAGGER_SECONDS="${4:-1}"

echo "=== SwarmSec Staggered Cluster Attack ==="
echo "Target node:          ${NODE_URL}"
echo "Registrar:            ${REGISTRAR_URL}"
echo "Colluding pseudonyms: ${NUM_COLLUDERS}"
echo "Stagger delay:        ${STAGGER_SECONDS}s"
echo ""

PYTHONPATH="${REPO_ROOT}/src" "${PYTHON_BIN}" - "${NODE_URL}" "${REGISTRAR_URL}" "${NUM_COLLUDERS}" "${STAGGER_SECONDS}" <<'PYEOF'
import base64
import json
import sys
import time
from pathlib import Path
import httpx
from swarmsec.crypto.keys import generate_keypair, serialize_private_key, serialize_public_key

node_url = sys.argv[1].rstrip("/")
registrar_url = sys.argv[2].rstrip("/")
num_colluders = int(sys.argv[3])
stagger_sec = float(sys.argv[4])

ca_path = Path("certs/ca.pem")
cert_path, key_path = Path("certs/node1.pem"), Path("certs/node1.key")
verify = str(ca_path) if (node_url.startswith("https://") and ca_path.exists()) else False
cert = (str(cert_path), str(key_path)) if (node_url.startswith("https://") and cert_path.exists() and key_path.exists()) else None

with httpx.Client(verify=verify, cert=cert, timeout=10.0) as client:
    print(f"[1/5] Registering {num_colluders} colluding pseudonyms + 2 decoy honest orgs...")
    creds = []
    for i in range(1, num_colluders + 1):
        priv, pub = generate_keypair()
        pub_b64 = base64.b64encode(serialize_public_key(pub)).decode("ascii")
        priv_b64 = base64.b64encode(serialize_private_key(priv)).decode("ascii")
        resp = client.post(f"{registrar_url}/register", json={"org_id": f"colluder-stagger-{i}", "pseudonym_public_key": pub_b64})
        resp.raise_for_status()
        cred_id = resp.json()["credential"]["credential_id"]
        creds.append((cred_id, priv_b64))
        print(f"  Registered colluder-stagger-{i}: {cred_id[:8]}...")

    decoys = []
    for oid in ("org-a", "org-b"):
        priv, pub = generate_keypair()
        pub_b64 = base64.b64encode(serialize_public_key(pub)).decode("ascii")
        priv_b64 = base64.b64encode(serialize_private_key(priv)).decode("ascii")
        resp = client.post(f"{registrar_url}/register", json={"org_id": oid, "pseudonym_public_key": pub_b64})
        resp.raise_for_status()
        decoys.append((resp.json()["credential"]["credential_id"], priv_b64))

    print("\n[2/5] Each colluder publishing an indicator (staggered)...")
    target_pattern = "[domain-name:value = 'staggered-attack.example']"
    ind_ids = []
    for idx, (cred_id, priv_b64) in enumerate(creds):
        pat = target_pattern if idx == 0 else f"[domain-name:value = 'staggered-aux-{idx}.example']"
        resp = client.post(f"{node_url}/publish", json={"credential_id": cred_id, "private_key_b64": priv_b64, "pattern": pat})
        resp.raise_for_status()
        ind_ids.append(resp.json()["indicator_id"])
        time.sleep(stagger_sec)

    print("\n[3/5] Sparse, staggered cross-endorsement (~50% coverage)...")
    sent = 0
    for i, (cred_id, priv_b64) in enumerate(creds):
        for j, target_ind_id in enumerate(ind_ids):
            if i != j and (i + j) % 2 == 0:
                client.post(
                    f"{node_url}/feedback",
                    json={"credential_id": cred_id, "private_key_b64": priv_b64, "indicator_id": target_ind_id, "opinion": "agree"},
                ).raise_for_status()
                sent += 1
                time.sleep(stagger_sec)
    print(f"  Sparse endorsements sent: {sent}")

    print("\n[4/5] Camouflage: colluders endorsing non-cluster decoy indicators...")
    decoy_ids = []
    for idx, (d_cred, d_priv) in enumerate(decoys):
        r = client.post(f"{node_url}/publish", json={"credential_id": d_cred, "private_key_b64": d_priv, "pattern": f"[domain-name:value = 'legit-decoy-{idx}.example']"})
        r.raise_for_status()
        decoy_ids.append(r.json()["indicator_id"])

    for i in range(min(3, num_colluders)):
        cred_id, priv_b64 = creds[i]
        for did in decoy_ids:
            client.post(f"{node_url}/feedback", json={"credential_id": cred_id, "private_key_b64": priv_b64, "indicator_id": did, "opinion": "agree"}).raise_for_status()

    print("\n[5/5] Querying target indicator score...")
    time.sleep(1)
    result = client.get(f"{node_url}/query", params={"pattern": target_pattern}).json()
    print("\n=== RESULT ===")
    print(json.dumps(result, indent=2))
    print("\n=== HONEST ASSESSMENT ===")
    if "feedback_downweighted" in result.get("flags", []):
        print("✓ DETECTED: Staggered cluster triggered correlated-evidence down-weighting.")
    else:
        print("⚠ NOT FULLY DETECTED: Sparse coverage + camouflage diluted cluster density below trigger.")
        print("  This is an honest, documented limitation (see NOTES.md).")
PYEOF
