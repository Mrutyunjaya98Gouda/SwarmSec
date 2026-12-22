"""One organization, one active credential."""

import base64
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from swarmsec.cli.main import cli
from swarmsec.crypto.keys import generate_keypair, serialize_public_key
from swarmsec.registrar.allowlist import load_enrolments, new_enrolment
from swarmsec.registrar.app import app
from swarmsec.registrar.org_store import MAX_ISSUED_PER_DAY
from swarmsec.settings import ConfigurationError

ADMIN = {"Authorization": "Bearer test-admin-token"}


@pytest.fixture
def secret(tmp_path, monkeypatch):
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    secret, digest = new_enrolment("my-soc")
    monkeypatch.setenv("SWARMSEC_ORG_SECRETS", f"my-soc:{digest}")
    monkeypatch.setenv("SWARMSEC_REGISTRAR_KEY_DIR", str(tmp_path / "registrar"))
    return secret


def register(client, org="my-soc", secret=None):
    _, pub = generate_keypair()
    key = base64.b64encode(serialize_public_key(pub)).decode()
    return client.post(
        "/register", json={"org_id": org, "pseudonym_public_key": key, "enrolment_secret": secret}
    )


def status_of(client, response):
    credential_id = response.json()["credential"]["credential_id"]
    return client.get(f"/credential/{credential_id}").json()["resolved_status"]


def test_registration_needs_the_right_secret(secret):
    with TestClient(app) as client:
        assert register(client).status_code == 403
        assert register(client, secret="wrong").status_code == 403
        for org in ("org-a", "colluder-1", "unknown"):
            assert register(client, org, secret).status_code == 403
        assert register(client, secret=secret).status_code == 200


def test_unknown_org_and_wrong_secret_look_the_same(secret):
    with TestClient(app) as client:
        assert register(client, "unknown").json() == register(client, secret="wrong").json()


def test_a_second_registration_replaces_the_first_even_after_a_restart(secret):
    with TestClient(app) as client:
        first = register(client, secret=secret)
        assert status_of(client, first) == "active"
    with TestClient(app) as client:
        second = register(client, secret=secret)
        assert status_of(client, first) == "revoked"
        assert status_of(client, second) == "active"
        revoked = [r["credential_id"] for r in client.get("/revocations").json()]
        assert revoked == [first.json()["credential"]["credential_id"]]
        assert client.get("/log/verify").json()["is_valid"]


def test_an_org_cannot_cycle_through_pseudonyms(secret):
    with TestClient(app) as client:
        codes = [register(client, secret=secret).status_code for _ in range(MAX_ISSUED_PER_DAY + 1)]
        assert codes == [200] * MAX_ISSUED_PER_DAY + [429]


def test_the_public_log_does_not_name_the_org(secret):
    with TestClient(app) as client:
        register(client, secret=secret)
        for entry in client.get("/log").json():
            assert b"my-soc" not in base64.b64decode(entry["payload_canonical"])


def test_revocation_is_off_without_an_admin_token(monkeypatch):
    monkeypatch.delenv("SWARMSEC_ADMIN_TOKEN")
    with TestClient(app) as client:
        credential_id = register(client, "org-a").json()["credential"]["credential_id"]
        assert client.post(f"/credential/{credential_id}/revoke").status_code == 503
        monkeypatch.setenv("SWARMSEC_ADMIN_TOKEN", "test-admin-token")
        assert client.post(f"/credential/{credential_id}/revoke").status_code == 401
        assert client.post(f"/credential/{credential_id}/revoke", headers=ADMIN).status_code == 200


def test_bad_enrolment_settings_stop_the_registrar(tmp_path, monkeypatch):
    monkeypatch.setenv("SWARMSEC_ORG_SECRETS", "my-soc:not-a-hash")
    with pytest.raises(ConfigurationError):
        load_enrolments()
    monkeypatch.delenv("SWARMSEC_ORG_SECRETS")
    path = tmp_path / "orgs.json"
    path.write_text(json.dumps({"my-soc": "0" * 64}))
    monkeypatch.setenv("SWARMSEC_ORGS_FILE", str(path))
    assert load_enrolments() == {"my-soc": "0" * 64}


def test_enrol_command_prints_a_usable_entry(monkeypatch):
    out = CliRunner().invoke(cli, ["enrol", "--identity", "new-org"]).output.splitlines()
    monkeypatch.setenv("SWARMSEC_ORG_SECRETS", out[3].strip())
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    with TestClient(app) as client:
        assert register(client, "new-org", out[1].strip()).status_code == 200
    assert CliRunner().invoke(cli, ["enrol", "--identity", "bad,org"]).exit_code != 0
