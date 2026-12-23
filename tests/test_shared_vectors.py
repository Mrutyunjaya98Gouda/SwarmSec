"""Shared cross-language trust-scoring vector verification (Python oracle)."""

import json
from pathlib import Path

import pytest

from swarmsec.node.models import (
    SignableEnvelopeFields,
    StixExternalReference,
    StixIndicator,
    StixOpinion,
    SwarmSecMessage,
    TLPMarking,
)
from swarmsec.node.scoring import (
    compute_corroboration_score,
    get_pattern_entropy_weight,
)

VECTORS_PATH = Path(__file__).resolve().parent / "vectors" / "trust_scoring_vectors.json"


def _load_vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def _build_message(raw: dict) -> SwarmSecMessage:
    p = raw["payload"]
    tlp = TLPMarking.CLEAR if p["tlp"] == "CLEAR" else TLPMarking.GREEN
    if raw["kind"] == "indicator":
        refs = [StixExternalReference(**r) for r in p.get("external_references", [])]
        payload = StixIndicator(
            id=p["id"],
            created=raw["timestamp"],
            modified=raw["timestamp"],
            name=p.get("name"),
            pattern=p["pattern"],
            pattern_type="stix",
            valid_from=raw["timestamp"],
            object_marking_refs=[tlp],
            external_references=refs,
        )
    else:
        payload = StixOpinion(
            id=p["id"],
            created=raw["timestamp"],
            modified=raw["timestamp"],
            opinion=p["opinion"],
            object_refs=p["object_refs"],
            object_marking_refs=[tlp],
        )

    envelope = SignableEnvelopeFields(
        credential_id=raw["credential_id"],
        sequence_number=1,
        timestamp=raw["timestamp"],
        message_id=raw["message_id"],
        payload_hash="0" * 64,
    )
    return SwarmSecMessage(envelope=envelope, signature="0" * 64, payload=payload)


def test_shared_entropy_weights():
    data = _load_vectors()
    for case in data["entropy_cases"]:
        assert get_pattern_entropy_weight(case["pattern"]) == case["expected"]


def test_shared_scoring_vectors():
    data = _load_vectors()
    for vec in data["scoring_vectors"]:
        all_msgs_list = [_build_message(m) for m in vec["messages"]]
        all_msgs = {m.envelope.message_id: m for m in all_msgs_list}
        target_inds = [
            m
            for m in all_msgs_list
            if m.payload.type == "indicator" and m.payload.pattern == vec["target_pattern"]
        ]
        target_ids = {m.payload.id for m in target_inds} | {
            m.envelope.message_id for m in target_inds
        }
        feedbacks = [
            m
            for m in all_msgs_list
            if m.payload.type == "opinion"
            and any(ref in target_ids for ref in m.payload.object_refs)
        ]

        result = compute_corroboration_score(
            target_inds,
            feedbacks=feedbacks,
            all_messages=all_msgs,
            first_seen={m["message_id"]: m["first_seen"] for m in vec["messages"] if "first_seen" in m},
        )
        assert result == vec["expected"], f"Vector {vec['name']} mismatched Python oracle"


def test_shared_content_ids():
    examples = json.loads(VECTORS_PATH.with_name("content_ids.json").read_text(encoding="utf-8"))
    envelope = examples["messages"][0]["envelope"]
    for example in examples["objects"]:
        message = SwarmSecMessage(
            envelope=envelope, payload=example["object"]
        )
        message.envelope.credential_id = example["sender"]
        assert message.derive_object_id() == example["object"]["id"]
    message = SwarmSecMessage(envelope=envelope, payload=examples["objects"][-1]["object"])
    assert message.derive_message_id() == envelope["message_id"]
    assert message.compute_payload_hash() == envelope["payload_hash"]


def test_registrar_logs_are_read_like_in_the_desktop_app():
    from swarmsec.registrar.models import TransparencyLogEntry
    from swarmsec.registrar.verified_log import LogError, VerifiedLog, fingerprints, first_keys

    vectors = json.loads((VECTORS_PATH.with_name("registrar_log.json")).read_text())

    def read(raw):
        entries = [TransparencyLogEntry(**entry) for entry in raw]
        return VerifiedLog(first_keys(entries)).extended(entries)

    view = read(vectors["good"])
    assert view.keys == vectors["keys"]
    assert sorted(fingerprints(view.keys)) == vectors["fingerprints"]
    for credential_id, _, status in vectors["statuses"]:
        if credential_id:
            assert (credential_id in view.revocations) == (status == "revoked")
    for name, raw in vectors["refused"].items():
        with pytest.raises(LogError):
            read(raw)
            pytest.fail(f"accepted: {name}")
