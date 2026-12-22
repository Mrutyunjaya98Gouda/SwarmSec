"""Tests for the FastAPI registrar service."""

import base64

import pytest
from fastapi.testclient import TestClient

from swarmsec.crypto.keys import generate_keypair, serialize_public_key
from swarmsec.registrar.allowlist import hash_secret
from swarmsec.registrar.app import app

client = TestClient(app)

@pytest.fixture
def pseudo_pubkey_b64():
    _, pub = generate_keypair()
    return base64.b64encode(serialize_public_key(pub)).decode("ascii")

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_get_pubkeys():
    with client:
        response = client.get("/pubkeys")
        assert response.status_code == 200
        data = response.json()
        assert "public_keys_b64" in data
        assert len(data["public_keys_b64"]) == 3

def test_register_success(pseudo_pubkey_b64):
    with client:
        response = client.post(
            "/register",
            json={"org_id": "org-a", "pseudonym_public_key": pseudo_pubkey_b64}
        )
        assert response.status_code == 200
        data = response.json()
        assert "credential" in data
        assert "log_entry" in data
        
        cred = data["credential"]
        assert cred["pseudonym_public_key"] == pseudo_pubkey_b64
        assert cred["status"] == "active"

def test_register_rejected_unknown_org(pseudo_pubkey_b64):
    with client:
        response = client.post(
            "/register",
            json={"org_id": "unknown-org", "pseudonym_public_key": pseudo_pubkey_b64}
        )
        assert response.status_code == 403
        assert "unknown organization" in response.json()["detail"].lower()

def test_revoke_credential(pseudo_pubkey_b64):
    from swarmsec.crypto.keys import deserialize_public_key
    from swarmsec.registrar.credential import verify_credential, verify_status_update
    from swarmsec.registrar.models import Credential, CredentialStatusUpdate

    with client:
        reg_resp = client.post(
            "/register",
            json={"org_id": "org-a", "pseudonym_public_key": pseudo_pubkey_b64}
        )
        assert reg_resp.status_code == 200
        cred_id = reg_resp.json()["credential"]["credential_id"]

        response = client.post(f"/credential/{cred_id}/revoke", headers={"Authorization": "Bearer test-admin-token"})
        assert response.status_code == 200
        data = response.json()
        assert data["credential_id"] == cred_id
        assert data["new_status"] == "revoked"
        assert len(data["registrar_signatures"]) == 2

        # Lookup must preserve verifiable issuance signatures AND signed revocation
        pubkeys = [
            deserialize_public_key(base64.b64decode(k))
            for k in client.get("/pubkeys").json()["public_keys_b64"]
        ]
        lookup = client.get(f"/credential/{cred_id}")
        assert lookup.status_code == 200
        lookup_data = lookup.json()
        assert lookup_data["resolved_status"] == "revoked"
        assert verify_credential(Credential(**lookup_data), pubkeys)
        assert lookup_data["latest_status_update"] is not None
        assert verify_status_update(CredentialStatusUpdate(**lookup_data["latest_status_update"]), pubkeys)


def test_revoke_unknown_credential_returns_404():
    with client:
        response = client.post("/credential/non-existent-id/revoke", headers={"Authorization": "Bearer test-admin-token"})
        assert response.status_code == 404


def test_org_mapping_recorded_internally(pseudo_pubkey_b64):
    import swarmsec.registrar.app as reg_app

    with client:
        resp = client.post(
            "/register",
            json={"org_id": "org-c", "pseudonym_public_key": pseudo_pubkey_b64}
        )
        assert resp.status_code == 200
        cred_id = resp.json()["credential"]["credential_id"]
        assert reg_app._ORG_STORE.current("org-c") == cred_id
        # Also verify lifespan did not duplicate registrar keys across multiple TestClient entries
        assert len(client.get("/pubkeys").json()["public_keys_b64"]) == 3

def test_log_verify():
    with client:
        # Do a registration to populate log
        _, pub = generate_keypair()
        b64_pub = base64.b64encode(serialize_public_key(pub)).decode("ascii")
        client.post("/register", json={"org_id": "org-b", "pseudonym_public_key": b64_pub})
        
        response = client.get("/log/verify")
        assert response.status_code == 200
        data = response.json()
        assert data["is_valid"] is True

def test_log_merkle_proofs():
    with client:
        # Get the root
        response = client.get("/log/root")
        assert response.status_code == 200
        root_data = response.json()
        assert "merkle_root" in root_data
        
        # Test proof
        if root_data["tree_size"] > 0:
            proof_resp = client.get("/log/proof/0")
            assert proof_resp.status_code == 200
            proof = proof_resp.json()
            assert proof["index"] == 0
            assert proof["merkle_root"] == root_data["merkle_root"]
            assert "audit_path" in proof
            
            # Invalid proof index
            bad_resp = client.get("/log/proof/9999")
            assert bad_resp.status_code == 404

def test_registrar_key_persists_across_restarts(tmp_path, monkeypatch, pseudo_pubkey_b64):
    import importlib
    import json

    from fastapi.testclient import TestClient

    import swarmsec.registrar.app as app_module

    for i in range(1, 4):
        monkeypatch.setenv(f"SWARMSEC_REGISTRAR_KEY_FILE_{i}", str(tmp_path / f"registrar_{i}.key"))
        
    log_file = tmp_path / "log.jsonl"
    monkeypatch.setenv("SWARMSEC_LOG_FILE", str(log_file))

    # First "start"
    importlib.reload(app_module)
    with TestClient(app_module.app) as first:
        pk1 = first.get("/pubkeys").json()["public_keys_b64"]
        created = first.post(
            "/register",
            json={"org_id": "org-a", "pseudonym_public_key": pseudo_pubkey_b64},
        ).json()
        cred_id = created["credential"]["credential_id"]

    # Second "start"
    importlib.reload(app_module)
    with TestClient(app_module.app) as second:
        pk2 = second.get("/pubkeys").json()["public_keys_b64"]
        assert pk1 == pk2  # Key persisted
        
        entries = second.get("/log").json()
        assert len(entries) == 1
        payload = json.loads(base64.b64decode(entries[0]["payload_canonical"]).decode("utf-8"))
        assert payload["credential_id"] == cred_id
        
    # Restore app module state to avoid breaking other tests
    for i in range(1, 4):
        monkeypatch.delenv(f"SWARMSEC_REGISTRAR_KEY_FILE_{i}", raising=False)
    monkeypatch.delenv("SWARMSEC_LOG_FILE", raising=False)
    importlib.reload(app_module)


def test_custom_allowed_orgs_and_admin_revoke_token(tmp_path, monkeypatch, pseudo_pubkey_b64):
    import importlib

    from fastapi.testclient import TestClient

    import swarmsec.registrar.app as app_module

    monkeypatch.setenv("SWARMSEC_REGISTRAR_KEY_DIR", str(tmp_path / "reg-data"))
    monkeypatch.setenv("SWARMSEC_ORG_SECRETS", f"my-custom-soc:{hash_secret('s3cret')}")
    monkeypatch.setenv("SWARMSEC_ADMIN_TOKEN", "super-secret-admin-token")

    importlib.reload(app_module)
    try:
        with TestClient(app_module.app) as custom_client:
            # Disallowed org still rejected
            denied = custom_client.post(
                "/register",
                json={"org_id": "not-listed", "pseudonym_public_key": pseudo_pubkey_b64},
            )
            assert denied.status_code == 403

            # An enrolled org with its secret is accepted
            allowed = custom_client.post(
                "/register",
                json={"org_id": "my-custom-soc", "pseudonym_public_key": pseudo_pubkey_b64, "enrolment_secret": "s3cret"},
            )
            assert allowed.status_code == 200
            cred_id = allowed.json()["credential"]["credential_id"]

            # Revoke without token or wrong token rejected with 401
            assert custom_client.post(f"/credential/{cred_id}/revoke").status_code == 401
            assert (
                custom_client.post(
                    f"/credential/{cred_id}/revoke",
                    headers={"Authorization": "Bearer wrong-token"},
                ).status_code
                == 401
            )

            # Revoke with valid Bearer token succeeds
            ok = custom_client.post(
                f"/credential/{cred_id}/revoke",
                headers={"Authorization": "Bearer super-secret-admin-token"},
            )
            assert ok.status_code == 200
            assert ok.json()["new_status"] == "revoked"
    finally:
        monkeypatch.delenv("SWARMSEC_REGISTRAR_KEY_DIR", raising=False)
        monkeypatch.delenv("SWARMSEC_ORG_SECRETS", raising=False)
        monkeypatch.delenv("SWARMSEC_ADMIN_TOKEN", raising=False)
        importlib.reload(app_module)
