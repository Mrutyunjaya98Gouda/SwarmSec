#!/usr/bin/env python3
"""
SwarmSec End-to-End Demo Script

Simulates a realistic threat intelligence sharing scenario:
1. Legitimate STIX 2.1 Indicator Report & Independent Corroboration
2. Dense Cluster Attack (Credentialed Collusion Resistance) that triggers
   correlated-evidence down-weighting live on the dashboard.

Run this while watching the Dashboard!
"""

import asyncio
import base64
import logging
import os
import sys
from pathlib import Path

import httpx

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger(__name__)

# Configuration
REGISTRAR_URL = os.environ.get("REGISTRAR_URL", "https://localhost:8000")
NODE1_URL = os.environ.get("NODE1_URL", "https://localhost:8001")
NODE2_URL = os.environ.get("NODE2_URL", "https://localhost:8002")
NODE3_URL = os.environ.get("NODE3_URL", "https://localhost:8003")

CERT_PATH = Path("certs/node1.pem")
KEY_PATH = Path("certs/node1.key")
CA_PATH = Path("certs/ca.pem")


async def _register_org(client: httpx.AsyncClient, org_id: str) -> dict | None:
    from swarmsec.crypto.keys import (
        generate_keypair,
        serialize_private_key,
        serialize_public_key,
    )

    priv, pub = generate_keypair()
    pub_b64 = base64.b64encode(serialize_public_key(pub)).decode("ascii")
    priv_b64 = base64.b64encode(serialize_private_key(priv)).decode("ascii")

    resp = await client.post(
        f"{REGISTRAR_URL}/register",
        json={"org_id": org_id, "pseudonym_public_key": pub_b64},
    )
    data = resp.json()
    if resp.status_code != 200 or "credential" not in data:
        logger.error(f"Failed to register {org_id}: {data}")
        return None

    cred_id = data["credential"]["credential_id"]
    logger.info(f"  Registered {org_id:12s} -> Credential {cred_id[:8]}...")
    return {
        "org_id": org_id,
        "credential_id": cred_id,
        "private_key_b64": priv_b64,
    }


async def main():
    if not CERT_PATH.exists():
        logger.error("Certificates not found! Please run 'python scripts/generate_certs.py' first.")
        return

    sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

    verify_ca: str | bool = str(CA_PATH) if CA_PATH.exists() else False
    async with httpx.AsyncClient(cert=(str(CERT_PATH), str(KEY_PATH)), verify=verify_ca, timeout=10.0) as client:
        logger.info("=== SwarmSec Live Jury Demo ===")
        logger.info("Registering legitimate organizations and a 4-node colluding cluster...")

        legit_orgs = []
        for oid in ("org-a", "org-b", "org-c"):
            org = await _register_org(client, oid)
            if not org:
                return
            legit_orgs.append(org)

        colluders = []
        for i in range(1, 5):
            org = await _register_org(client, f"colluder-{i}")
            if not org:
                return
            colluders.append(org)

        await asyncio.sleep(2)

        # ------------------------------------------------------------------
        # SCENARIO 1: Legitimate Threat Report & Independent Corroboration
        # ------------------------------------------------------------------
        clean_pattern = "[file:hashes.'SHA-256' = '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a']"
        logger.info("\n[SCENARIO 1: Legitimate Threat Report (Single Source)]")
        logger.info(f"  org-a reports verified malware SHA-256: {clean_pattern}")
        r1 = await client.post(
            f"{NODE1_URL}/publish",
            json={
                "credential_id": legit_orgs[0]["credential_id"],
                "private_key_b64": legit_orgs[0]["private_key_b64"],
                "pattern": clean_pattern,
            },
        )
        report_data = r1.json()
        logger.info(f"  Published! Message ID: {report_data['message_id'][:8]}... (Status: UNCONFIRMED)")

        await asyncio.sleep(3)

        logger.info("\n[SCENARIO 1: Independent Corroboration Arriving]")
        logger.info("  org-b and org-c independently report the same SHA-256 hash across peer nodes...")
        await client.post(
            f"{NODE2_URL}/publish",
            json={
                "credential_id": legit_orgs[1]["credential_id"],
                "private_key_b64": legit_orgs[1]["private_key_b64"],
                "pattern": clean_pattern,
            },
        )
        await asyncio.sleep(1.5)
        await client.post(
            f"{NODE3_URL}/publish",
            json={
                "credential_id": legit_orgs[2]["credential_id"],
                "private_key_b64": legit_orgs[2]["private_key_b64"],
                "pattern": clean_pattern,
            },
        )
        await asyncio.sleep(1)
        await client.post(
            f"{NODE2_URL}/feedback",
            json={
                "credential_id": legit_orgs[1]["credential_id"],
                "private_key_b64": legit_orgs[1]["private_key_b64"],
                "indicator_id": report_data["indicator_id"],
                "opinion": "strongly-agree",
            },
        )
        logger.info("  Independent corroboration submitted — watch the local corroboration score climb cleanly!")

        await asyncio.sleep(5)

        # ------------------------------------------------------------------
        # SCENARIO 2: Dense-Cluster Attack (Credentialed Collusion Resistance)
        # ------------------------------------------------------------------
        attack_pattern = "[ipv4-addr:value = '198.51.100.7']"
        logger.info("\n[SCENARIO 2: Dense-Cluster Attack (4 Mutually-Endorsing Pseudonyms)]")
        logger.info(f"  colluder-1..4 each publish an indicator and densely cross-endorse each other...")

        colluder_indicators = []
        nodes = [NODE1_URL, NODE2_URL, NODE3_URL, NODE1_URL]
        for idx, col in enumerate(colluders):
            pat = attack_pattern if idx == 0 else f"[ipv4-addr:value = '198.51.100.{70 + idx}']"
            resp = await client.post(
                f"{nodes[idx]}/publish",
                json={
                    "credential_id": col["credential_id"],
                    "private_key_b64": col["private_key_b64"],
                    "pattern": pat,
                },
            )
            colluder_indicators.append(resp.json()["indicator_id"])

        await asyncio.sleep(1.5)

        # Full dense cross-endorsement clique: every colluder endorses every other colluder
        for i, giver in enumerate(colluders):
            for j, target_ind_id in enumerate(colluder_indicators):
                if i != j:
                    await client.post(
                        f"{nodes[i]}/feedback",
                        json={
                            "credential_id": giver["credential_id"],
                            "private_key_b64": giver["private_key_b64"],
                            "indicator_id": target_ind_id,
                            "opinion": "strongly-agree",
                        },
                    )
            await asyncio.sleep(0.3)

        await asyncio.sleep(1.5)
        q_resp = await client.get(f"{NODE1_URL}/query", params={"pattern": attack_pattern})
        q_data = q_resp.json()
        logger.info(
            f"\n  Target Attack Pattern: {attack_pattern}\n"
            f"  Local Corroboration Score: {q_data.get('local_corroboration_score')}\n"
            f"  Flags: {q_data.get('flags')}\n"
            f"  Status: {q_data.get('status')}"
        )
        logger.info("\n=== Demo Complete — Inspect the Live Dashboard & P2P Topology Graph ===")


if __name__ == "__main__":
    asyncio.run(main())
