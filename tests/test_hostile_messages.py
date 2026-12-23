"""Attacks by an organization with a valid credential: every message here is correctly signed."""

import base64
import hashlib
import json
import sqlite3
import uuid

import pytest
from fastapi.testclient import TestClient

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import generate_keypair, serialize_public_key, sign
from swarmsec.node import app as node
from swarmsec.registrar.credential import issue_credential

from .conftest import OPERATOR

GREEN = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"


def derived_object_id(sender, payload):
    """Written a second time, so that a change in the node's own function gets noticed."""
    content = {"type": "swarmsec-object-v2", "sender": sender, "object": payload}
    digest = bytearray(hashlib.sha256(canonicalize(content)).digest()[:16])
    digest[6] = 0x80 | (digest[6] & 0x0F)
    digest[8] = 0x80 | (digest[8] & 0x3F)
    return f"{payload['type']}--{uuid.UUID(bytes=bytes(digest))}"


class Org:
    def __init__(self, registrar_keys):
        self.key, public = generate_keypair()
        encoded = base64.b64encode(serialize_public_key(public)).decode()
        self.credential = issue_credential(encoded, registrar_keys[0])
        second = sign(registrar_keys[1], canonicalize(self.credential.signable_fields()))
        self.credential.registrar_signatures.append(base64.b64encode(second).decode())
        self.sent = 0

    def message(self, payload, message_id=None, timestamp="2026-10-01T00:00:00Z", version=2):
        """Sign whatever we are given, as a modified client could.

        Without an ID in the payload or a message_id, the right one is derived from the content.
        """
        self.sent += 1
        payload = {"id": derived_object_id(self.credential.credential_id, payload), **payload}
        envelope = {
            "schema_version": version,
            "credential_id": self.credential.credential_id,
            "sequence_number": self.sent,
            "timestamp": timestamp,
            "payload_hash": hashlib.sha256(canonicalize(payload)).hexdigest(),
        }
        derived = f"msg-{hashlib.sha256(canonicalize(envelope)).hexdigest()}"
        envelope["message_id"] = message_id or derived
        signature = base64.b64encode(sign(self.key, canonicalize(envelope))).decode()
        return {"envelope": envelope, "signature": signature, "payload": payload}


def indicator(pattern, **changes):
    now = "2026-10-01T00:00:00Z"
    return {
        "type": "indicator", "created": now, "modified": now, "name": None,
        "pattern": pattern, "pattern_type": "stix", "valid_from": now,
        "object_marking_refs": [GREEN], "external_references": [], **changes,
    }


def opinion(target, **changes):
    now = "2026-10-01T00:00:00Z"
    return {
        "type": "opinion", "created": now, "modified": now, "opinion": "agree",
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
    message = swarm[0].message(indicator("[ipv4-addr:value = '192.0.2.1']", **changes))
    with TestClient(node.app, raise_server_exceptions=False) as client:
        assert client.post("/gossip", json=message).status_code == 422
    with TestClient(node.app) as client:  # restart
        assert client.get("/health").status_code == 200
        assert client.get("/messages").json() == []


def test_a_bad_stored_row_does_not_stop_the_node(swarm):
    with TestClient(node.app) as client:
        client.post("/gossip", json=swarm[0].message(indicator("[url:value = 'x']")))
    with sqlite3.connect("swarmsec_node_state.db") as conn:
        conn.execute("INSERT INTO messages VALUES ('bad', '2026-10-01T00:00:00Z', '{}')")
    with TestClient(node.app) as client:
        assert len(client.get("/messages").json()) == 1


def test_an_unknown_opinion_does_not_count_as_agreement(swarm):
    with TestClient(node.app) as client:
        client.post("/gossip", json=swarm[0].message(indicator("[url:value = 'x']")))
        reply = client.post("/gossip", json=swarm[1].message(
            opinion("indicator--1", opinion="banana")))
        assert reply.status_code == 422


@pytest.mark.parametrize("steal_with", ["object_id", "message_id"])
@pytest.mark.parametrize("thief", [0, 7])  # the author of the endorsed report, and someone else
@pytest.mark.parametrize("knows_the_original", [True, False])
def test_endorsements_cannot_be_moved_to_another_pattern(swarm, thief, steal_with, knows_the_original):
    real, other = "[file:hashes.'SHA-256' = 'aa']", "[file:hashes.'SHA-256' = 'bb']"
    report = swarm[0].message(indicator(real))
    report_id = report["payload"]["id"]
    if steal_with == "object_id":
        stolen = swarm[thief].message(indicator(other, id=report_id))
    else:
        stolen = swarm[thief].message(indicator(other), message_id=report["envelope"]["message_id"])

    with TestClient(node.app) as client:
        if knows_the_original:
            assert client.post("/gossip", json=report).status_code == 200
        # A node that has not seen the original must refuse the reuse too. Otherwise the
        # endorsements below would count for another report there.
        assert client.post("/gossip", json=stolen).status_code == (
            200 if knows_the_original and steal_with == "message_id" else 400
        )
        for n in range(1, 7):
            assert client.post("/gossip", json=swarm[n].message(opinion(report_id))).status_code == 200
        assert score(client, other).status_code == 404
        client.post("/gossip", json=report)
        assert score(client, real).json()["independent_sources"] == 7


def test_a_copied_report_gets_an_id_of_its_own(swarm):
    pattern = "[url:value = 'x']"
    report = swarm[0].message(indicator(pattern))
    copy = swarm[1].message(indicator(pattern))
    assert copy["payload"]["id"] != report["payload"]["id"]
    with TestClient(node.app) as client:
        same_id = swarm[1].message(indicator(pattern, id=report["payload"]["id"]))
        assert client.post("/gossip", json=same_id).status_code == 400
        for message in (copy, report):
            assert client.post("/gossip", json=message).status_code == 200


def test_messages_with_free_ids_are_refused_but_the_node_keeps_its_old_ones(swarm):
    old = swarm[0].message(indicator("[url:value = 'x']", id="indicator--1"), message_id="m-1", version=1)
    del old["envelope"]["schema_version"]  # version 1 did not have the field
    with TestClient(node.app) as client:
        assert client.post("/gossip", json=old).status_code == 400
        assert client.post("/gossip", json=swarm[0].message(
            indicator("[url:value = 'y']"), version=1)).status_code == 400
    with sqlite3.connect("swarmsec_node_state.db") as conn:
        conn.execute("INSERT INTO messages VALUES ('m-1', '2026-10-01T00:00:00Z', ?)", [json.dumps(old)])
    with TestClient(node.app) as client:
        assert score(client, "[url:value = 'x']").status_code == 200
        assert client.get("/messages").json() == []  # peers would refuse it


def test_a_timestamp_outside_the_calendar_is_refused(swarm):
    message = swarm[0].message(indicator("[url:value = 'x']"),
                               timestamp="0001-01-01T00:00:00+23:59")
    with TestClient(node.app, raise_server_exceptions=False) as client:
        assert client.post("/gossip", json=message).status_code == 400


def test_a_credential_id_cannot_change_the_registrar_path(swarm):
    message = swarm[0].message(indicator("[url:value = 'x']"))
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
