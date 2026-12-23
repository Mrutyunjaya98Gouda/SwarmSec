"""Tests for peer-side gossip verification."""

import base64

import pytest

from swarmsec.crypto.keys import (
    generate_keypair,
    serialize_public_key,
)
from swarmsec.node.models import (
    SignableEnvelopeFields,
    StixIndicator,
    StixOpinion,
    SwarmSecMessage,
    TLPMarking,
)
from swarmsec.node.verify import MessageVerifier
from swarmsec.registrar.verified_log import LogError

from .registrar_helpers import FakeRegistrar


@pytest.fixture
def mock_keys():
    priv, pub = generate_keypair()
    b64_pub = base64.b64encode(serialize_public_key(pub)).decode("ascii")
    return priv, b64_pub


@pytest.fixture
def valid_message(mock_keys):
    priv, _ = mock_keys
    payload = StixIndicator(
        pattern="[ipv4-addr:value = '10.0.0.1']",
        object_marking_refs=[TLPMarking.CLEAR]
    )
    envelope = SignableEnvelopeFields(
        credential_id="test-cred-123",
        sequence_number=1,
        payload_hash=""
    )
    msg = SwarmSecMessage(envelope=envelope, payload=payload)
    msg.seal(priv)

    return msg


@pytest.fixture
def anyio_backend():
    return 'asyncio'


CREDENTIAL = "test-cred-123"


@pytest.fixture
def registrar():
    return FakeRegistrar()


def verifier_for(registrar) -> MessageVerifier:
    """A verifier that has read this registrar's log."""
    follower = registrar.follower()
    follower.sync()
    return MessageVerifier(follower)


@pytest.fixture
def mock_verifier(mock_keys, registrar):
    _, b64_pub = mock_keys
    registrar.issue(b64_pub, credential_id=CREDENTIAL)
    return verifier_for(registrar)


@pytest.mark.anyio
async def test_verify_valid_message(mock_verifier, valid_message):
    is_valid, reason = await mock_verifier.verify(valid_message)
    assert is_valid is True
    assert reason == "OK"


@pytest.mark.anyio
async def test_reject_bad_payload_hash(mock_verifier, valid_message):
    # Tamper with the payload hash
    valid_message.envelope.payload_hash = "0" * 64
    is_valid, reason = await mock_verifier.verify(valid_message)
    assert is_valid is False
    assert reason == "Payload hash mismatch"


@pytest.mark.anyio
async def test_reject_bad_signature(mock_verifier, valid_message):
    # Tamper with the envelope signature directly
    valid_message.signature = base64.b64encode(b"0" * 64).decode("ascii")

    is_valid, reason = await mock_verifier.verify(valid_message)
    assert is_valid is False
    assert reason == "Invalid signature"


@pytest.mark.anyio
async def test_reject_revoked_credential(registrar, mock_verifier, valid_message):
    registrar.revoke(CREDENTIAL)
    mock_verifier.registrar.sync()
    assert await mock_verifier.verify(valid_message) == (False, "Credential revoked")


@pytest.mark.anyio
async def test_reject_forged_revocation(registrar, mock_verifier, valid_message):
    """One stolen registrar key is not enough to silence an organization."""
    registrar.revoke(CREDENTIAL, signers=registrar.private[:1])
    with pytest.raises(LogError):
        mock_verifier.registrar.sync()
    assert await mock_verifier.verify(valid_message) == (True, "OK")


@pytest.mark.anyio
async def test_reject_invalid_registrar_signature(registrar, mock_keys, valid_message):
    """A credential that only one registrar key signed must be rejected."""
    registrar.issue(mock_keys[1], credential_id=CREDENTIAL, signers=registrar.private[:1])
    verifier = MessageVerifier(registrar.follower())
    is_valid, reason = await verifier.verify(valid_message)
    assert is_valid is False
    assert "registrar" in reason.lower()


@pytest.mark.anyio
async def test_a_new_credential_is_looked_up(registrar, mock_keys, valid_message):
    verifier = verifier_for(registrar)
    registrar.issue(mock_keys[1], credential_id=CREDENTIAL)
    assert await verifier.verify(valid_message) == (True, "OK")


@pytest.mark.anyio
async def test_reject_exhausted_ticket(mock_verifier, mock_keys):
    """After MAX_MESSAGES_PER_EPOCH (5) distinct messages from the same credential,
    the next one must be rejected. Each message has a distinct message_id to avoid
    tripping the replay check."""
    priv, _ = mock_keys

    def _make_fresh_msg(seq: int) -> SwarmSecMessage:
        payload = StixIndicator(
            pattern=f"[ipv4-addr:value = '10.0.0.{seq}']",
            object_marking_refs=[TLPMarking.GREEN],
        )
        envelope = SignableEnvelopeFields(
            credential_id="test-cred-123",
            sequence_number=seq,
            payload_hash="",
        )
        msg = SwarmSecMessage(envelope=envelope, payload=payload)
        msg.seal(priv)
        return msg

    # Send 5 distinct messages — each should be accepted
    for seq in range(1, 6):
        msg = _make_fresh_msg(seq)
        is_valid, reason = await mock_verifier.verify(msg)
        assert is_valid is True, f"Message {seq} should be accepted, got: {reason}"

    # The 6th message should be rejected (epoch rate limit exhausted)
    msg6 = _make_fresh_msg(6)
    is_valid, reason = await mock_verifier.verify(msg6)
    assert is_valid is False
    assert reason == "Rate limit exceeded"


@pytest.mark.anyio
async def test_reject_replayed_message_id(mock_verifier, mock_keys):
    """The same message_id sent twice must be rejected on the second attempt,
    even if it arrives within the same rate-limit epoch."""
    priv, b64_pub = mock_keys

    def _make_msg(pattern: str):
        payload = StixIndicator(
            pattern=pattern,
            object_marking_refs=[TLPMarking.GREEN],
        )
        envelope = SignableEnvelopeFields(
            credential_id="test-cred-123",
            sequence_number=1,
            payload_hash="",
        )
        msg = SwarmSecMessage(envelope=envelope, payload=payload)
        msg.seal(priv)
        return msg

    msg1 = _make_msg("[ipv4-addr:value = '1.2.3.4']")

    # First delivery: accepted
    is_valid, reason = await mock_verifier.verify(msg1)
    assert is_valid is True, f"First delivery should be accepted, got: {reason}"

    # Second delivery (same message_id): must be rejected as replay
    is_valid, reason = await mock_verifier.verify(msg1)
    assert is_valid is False, "Replayed message_id should be rejected"
    assert reason == "Rate limit exceeded"  # replay is caught by check_and_consume


@pytest.mark.anyio
async def test_feedback_before_target_indicator_handled_gracefully(mock_verifier, mock_keys):
    """An Opinion message whose object_refs point to an unknown indicator must
    be accepted at the gossip layer (the scoring layer ignores unknown refs).
    This test confirms the verifier does not crash or wrongly reject it."""
    priv, _ = mock_keys

    feedback_payload = StixOpinion(
        opinion="agree",
        object_refs=["indicator--00000000-0000-0000-0000-000000000000"],
        object_marking_refs=[TLPMarking.GREEN],
    )
    envelope = SignableEnvelopeFields(
        credential_id="test-cred-123",
        sequence_number=1,
        payload_hash="",
    )
    msg = SwarmSecMessage(envelope=envelope, payload=feedback_payload)
    msg.seal(priv)

    is_valid, reason = await mock_verifier.verify(msg)
    assert is_valid is True, (
        f"Feedback before target indicator should not be rejected at gossip layer, got: {reason}"
    )


@pytest.mark.anyio
async def test_reject_expired_credential(registrar, mock_keys, valid_message):
    registrar.issue(mock_keys[1], credential_id=CREDENTIAL, validity_days=-1)
    verifier = verifier_for(registrar)
    assert await verifier.verify(valid_message) == (False, "Credential expired")
