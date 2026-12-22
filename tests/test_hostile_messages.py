"""Attacks by an organization with a valid credential: every message here is correctly signed."""

import base64
import sqlite3

import pytest
from fastapi.testclient import TestClient

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import generate_keypair, serialize_public_key, sign
from swarmsec.node import app as node
from swarmsec.registrar.credential import issue_credential

from .conftest import OPERATOR

GREEN = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"


class Org:
    def __init__(self, registrar_keys):
        self.key, public = generate_keypair()
        encoded = base64.b64encode(serialize_public_key(public)).decode()
        self.credential = issue_credential(encoded, registrar_keys[0])
        second = sign(registrar_keys[1], canonicalize(self.credential.signable_fields()))
        self.credential.registrar_signatures.append(base64.b64encode(second).decode())
        self.sent = 0

    def message(self, payload, message_id=None, timestamp="2026-10-01T00:00:00Z"):
        """Sign whatever we are given, as a modified client could."""
        import hashlib

        self.sent += 1
        envelope = {
            "credential_id": self.credential.credential_id,
            "sequence_number": self.sent,
            "timestamp": timestamp,
            "message_id": message_id or f"{self.credential.credential_id}-{self.sent}",
            "payload_hash": hashlib.sha256(canonicalize(payload)).hexdigest(),
        }
        signature = base64.b64encode(sign(self.key, canonicalize(envelope))).decode()
        return {"envelope": envelope, "signature": signature, "payload": payload}


def indicator(object_id, pattern, **changes):
    now = "2026-10-01T00:00:00Z"
    return {
        "type": "indicator", "id": object_id, "created": now, "modified": now, "name": None,
        "pattern": pattern, "pattern_type": "stix", "valid_from": now,
        "object_marking_refs": [GREEN], "external_references": [], **changes,
    }


def opinion(object_id, target, **changes):
    now = "2026-10-01T00:00:00Z"
    return {
        "type": "opinion", "id": object_id, "created": now, "modified": now, "opinion": "agree",
        "object_refs": [target], "object_marking_refs": [GREEN], **changes,
    }


@pytest.fixture
def swarm(monkeypatch):
    """A running node that knows eight organizations. Only the registrar's HTTP reply is replaced."""
    keys = [generate_keypair() for _ in range(3)]
    orgs = [Org([private for private, _ in keys]) for _ in range(8)]
    known = {o.credential.credential_id: o.credential.model_dump(mode="json") for o in orgs}

    async def lookup(_self, credential_id):
        credential = known.get(credential_id)
        return {"public_key": credential and credential["pseudonym_public_key"],
                "credential": credential, "status": "active", "latest_status_update": None}

    monkeypatch.setattr("swarmsec.node.verify.MessageVerifier._fetch_registrar_pubkeys",
                        lambda self: setattr(self, "registrar_pubkeys", [public for _, public in keys]))
    monkeypatch.setattr("swarmsec.node.verify.MessageVerifier._get_credential_from_log", lookup)
    monkeypatch.setenv("REGISTRAR_URL", "http://127.0.0.1:9")
    return orgs


def score(client, pattern):
    return client.get("/query", params={"pattern": pattern}, headers=OPERATOR)


@pytest.mark.parametrize("changes", [{"type": "opinion"}, {"type": "sighting"}])
def test_a_mislabelled_object_cannot_stop_the_node_from_starting(swarm, changes):
    message = swarm[0].message(indicator("indicator--1", "[ipv4-addr:value = '192.0.2.1']", **changes))
    with TestClient(node.app, raise_server_exceptions=False) as client:
        assert client.post("/gossip", json=message).status_code == 422
    with TestClient(node.app) as client:  # restart
        assert client.get("/health").status_code == 200
        assert client.get("/messages").json() == []


def test_a_bad_stored_row_does_not_stop_the_node(swarm):
    with TestClient(node.app) as client:
        client.post("/gossip", json=swarm[0].message(indicator("indicator--1", "[url:value = 'x']")))
    with sqlite3.connect("swarmsec_node_state.db") as conn:
        conn.execute("INSERT INTO messages VALUES ('bad', '2026-10-01T00:00:00Z', '{}')")
    with TestClient(node.app) as client:
        assert len(client.get("/messages").json()) == 1


def test_an_unknown_opinion_does_not_count_as_agreement(swarm):
    with TestClient(node.app) as client:
        client.post("/gossip", json=swarm[0].message(indicator("indicator--1", "[url:value = 'x']")))
        reply = client.post("/gossip", json=swarm[1].message(
            opinion("opinion--1", "indicator--1", opinion="banana")))
        assert reply.status_code == 422


@pytest.mark.parametrize("steal_with", ["object_id", "message_id"])
@pytest.mark.parametrize("thief", [0, 7])  # the author of the endorsed report, and someone else
def test_endorsements_cannot_be_moved_to_another_pattern(swarm, thief, steal_with):
    real, other = "[file:hashes.'SHA-256' = 'aa']", "[file:hashes.'SHA-256' = 'bb']"
    with TestClient(node.app) as client:
        assert client.post("/gossip", json=swarm[0].message(
            indicator("indicator--1", real))).status_code == 200
        for n in range(1, 7):
            assert client.post("/gossip", json=swarm[n].message(
                opinion(f"opinion--{n}", "indicator--1"))).status_code == 200
        assert score(client, real).json()["independent_sources"] == 7

        if steal_with == "object_id":
            stolen = swarm[thief].message(indicator("indicator--1", other))
        else:
            stolen = swarm[thief].message(indicator("indicator--2", other), message_id="indicator--1")
        assert client.post("/gossip", json=stolen).status_code == 400
        assert score(client, other).status_code == 404


def test_a_timestamp_outside_the_calendar_is_refused(swarm):
    message = swarm[0].message(indicator("indicator--1", "[url:value = 'x']"),
                               timestamp="0001-01-01T00:00:00+23:59")
    with TestClient(node.app, raise_server_exceptions=False) as client:
        assert client.post("/gossip", json=message).status_code == 400


def test_a_credential_id_cannot_change_the_registrar_path(swarm):
    message = swarm[0].message(indicator("indicator--1", "[url:value = 'x']"))
    message["envelope"]["credential_id"] = "../revocations"
    with TestClient(node.app) as client:
        assert client.post("/gossip", json=message).status_code == 422


def test_a_node_does_not_publish_what_its_peers_would_refuse(swarm, tmp_path, monkeypatch):
    from swarmsec.crypto.keys import save_keypair

    save_keypair(swarm[1].key, tmp_path, private_name="node.key", public_name="node.pub")
    (tmp_path / "credential.json").write_text(swarm[0].credential.model_dump_json())
    monkeypatch.setenv("SWARMSEC_NODE_KEY_FILE", str(tmp_path / "node.key"))
    monkeypatch.setenv("SWARMSEC_NODE_CREDENTIAL_FILE", str(tmp_path / "credential.json"))
    body = {"pattern": "[url:value = 'x']"}
    with TestClient(node.app) as client:
        # The key belongs to another credential.
        assert client.post("/publish", json=body, headers=OPERATOR).status_code == 503
        save_keypair(swarm[0].key, tmp_path, private_name="node.key", public_name="node.pub")
        assert client.post("/publish", json=body, headers=OPERATOR).status_code == 200
        node._REVOKED_CREDENTIALS.add(swarm[0].credential.credential_id)
        assert client.post("/publish", json=body, headers=OPERATOR).status_code == 409
    with sqlite3.connect("swarmsec_node_state.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 1
