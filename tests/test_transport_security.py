"""TLS, registrar key pinning and message timestamps."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from swarmsec.crypto.timeutil import format_utc
from swarmsec.node import app as node
from swarmsec.node.models import (
    SignableEnvelopeFields,
    StixIndicator,
    StixOpinion,
    SwarmSecMessage,
    TLPMarking,
)
from swarmsec.node.scoring import compute_corroboration_score
from swarmsec.node.verify import pinned_fingerprints
from swarmsec.settings import ConfigurationError, require_safe_url, tls_client_kwargs, tls_verify


def test_tls_is_checked_unless_dev_mode_is_on(monkeypatch, tmp_path):
    assert tls_verify() is False
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    assert tls_verify() is True
    monkeypatch.setenv("TLS_CA_PATH", str(tmp_path / "missing.pem"))
    with pytest.raises(ConfigurationError):
        tls_verify()


def test_tls_files_must_be_there(monkeypatch, tmp_path):
    ca, cert, key = (tmp_path / name for name in ("ca.pem", "cert.pem", "key.pem"))
    ca.touch(), cert.touch()
    monkeypatch.setenv("TLS_CA_PATH", str(ca))
    assert tls_client_kwargs() == {"verify": str(ca), "cert": None}
    monkeypatch.setenv("TLS_CERT_PATH", str(cert))
    with pytest.raises(ConfigurationError, match="both"):
        tls_client_kwargs()
    monkeypatch.setenv("TLS_KEY_PATH", str(key))
    with pytest.raises(ConfigurationError, match="does not exist"):
        tls_client_kwargs()
    key.touch()
    assert tls_client_kwargs()["cert"] == (str(cert), str(key))


def test_plain_http_is_refused_except_on_this_machine(monkeypatch):
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    assert require_safe_url("https://r.example/", "x") == "https://r.example"
    assert require_safe_url("http://localhost:8000", "x") == "http://localhost:8000"
    assert require_safe_url("http://127.0.0.1:8000", "x") == "http://127.0.0.1:8000"
    for bad in ("http://r.example", "http://127.0.0.1.r.example", "ftp://r", "r.example", "https://u:p@r"):
        with pytest.raises(ConfigurationError):
            require_safe_url(bad, "x")
    monkeypatch.setenv("REGISTRAR_URL", "http://registrar:8000")
    with pytest.raises(ConfigurationError), TestClient(node.app):
        pass


@pytest.mark.parametrize("pins", ["0" * 64, ",".join(["0" * 64] * 3), "x,y,z"])
def test_pins_that_can_not_be_right_stop_the_node(monkeypatch, pins):
    monkeypatch.setenv("SWARMSEC_REGISTRAR_FINGERPRINTS", pins)
    with pytest.raises(ConfigurationError):
        pinned_fingerprints()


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
