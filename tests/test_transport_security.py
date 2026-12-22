"""TLS, registrar key pinning and message timestamps."""

import hashlib
from datetime import UTC, datetime, timedelta

import pytest

from swarmsec.crypto.keys import generate_keypair, serialize_public_key
from swarmsec.crypto.timeutil import format_utc
from swarmsec.node.models import (
    SignableEnvelopeFields,
    StixIndicator,
    StixOpinion,
    SwarmSecMessage,
    TLPMarking,
)
from swarmsec.node.scoring import compute_corroboration_score
from swarmsec.node.verify import MessageVerifier
from swarmsec.settings import ConfigurationError, require_safe_url, tls_verify


def test_tls_is_checked_unless_dev_mode_is_on(monkeypatch, tmp_path):
    assert tls_verify() is False
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    assert tls_verify() is True
    monkeypatch.setenv("TLS_CA_PATH", str(tmp_path / "missing.pem"))
    with pytest.raises(ConfigurationError):
        tls_verify()


def test_plain_http_is_refused_except_on_this_machine(monkeypatch):
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    assert require_safe_url("https://r.example/", "x") == "https://r.example"
    assert require_safe_url("http://127.0.0.1:8000", "x") == "http://127.0.0.1:8000"
    for bad in ("http://r.example", "http://127.0.0.1.r.example", "ftp://r", "r.example", "https://u:p@r"):
        with pytest.raises(ConfigurationError):
            require_safe_url(bad, "x")
    with pytest.raises(ConfigurationError):
        MessageVerifier("http://registrar:8000")


def keys(n=3):
    return [serialize_public_key(generate_keypair()[1]) for _ in range(n)]


def test_swapped_registrar_keys_are_refused(monkeypatch):
    real = keys()
    pins = ",".join(hashlib.sha256(k).hexdigest() for k in real)
    monkeypatch.setenv("SWARMSEC_REGISTRAR_FINGERPRINTS", pins)
    verifier = MessageVerifier("http://127.0.0.1:9")
    verifier._accept_registrar_keys(keys())
    assert verifier.registrar_pubkeys == []
    verifier._accept_registrar_keys(real[:2] + keys(1))
    assert verifier.registrar_pubkeys == []
    verifier._accept_registrar_keys(real)
    assert len(verifier.registrar_pubkeys) == 3


def test_one_key_repeated_three_times_is_refused():
    verifier = MessageVerifier("http://127.0.0.1:9")
    verifier._accept_registrar_keys(keys(1) * 3)
    assert verifier.registrar_pubkeys == []


# ---- Vesting: a sender chooses its timestamps, so the receiver uses its own clock too ----

NOW = datetime(2026, 6, 10, tzinfo=UTC)


def message(payload, credential, mid, when):
    return SwarmSecMessage(
        envelope=SignableEnvelopeFields(
            credential_id=credential, sequence_number=1, message_id=mid,
            timestamp=format_utc(when), payload_hash="",
        ),
        payload=payload,
    )


def score(published, given, seen):
    indicator = message(
        StixIndicator(pattern="[file:hashes.'SHA-256' = 'aa']", object_marking_refs=[TLPMarking.GREEN]),
        "a", "i", published,
    )
    opinion = message(
        StixOpinion(opinion="agree", object_refs=[indicator.payload.id], object_marking_refs=[TLPMarking.GREEN]),
        "b", "o", given,
    )
    return compute_corroboration_score(
        [indicator], [opinion], {"i": indicator, "o": opinion}, first_seen=seen
    )["local_corroboration_score"]


def test_changed_dates_do_not_skip_vesting():
    both_now = {"i": format_utc(NOW), "o": format_utc(NOW + timedelta(minutes=1))}
    prompt = score(NOW, NOW + timedelta(minutes=1), both_now)
    assert score(NOW, NOW + timedelta(days=8), both_now) == prompt
    assert score(NOW - timedelta(days=8), NOW + timedelta(minutes=1), both_now) == prompt


def test_feedback_that_really_waited_still_vests():
    later = NOW + timedelta(days=8)
    seen = {"i": format_utc(NOW), "o": format_utc(later)}
    assert score(NOW, later, seen) > score(NOW, NOW, {"i": format_utc(NOW), "o": format_utc(NOW)})
