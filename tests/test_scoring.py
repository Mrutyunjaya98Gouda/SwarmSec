"""Tests for trust scoring and corroboration."""

from datetime import UTC, datetime, timedelta

from swarmsec.crypto.timeutil import format_utc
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


def create_message(
    credential_id: str,
    pattern: str,
    minutes_offset: int = 0,
    feed_url: str = None,
) -> SwarmSecMessage:
    ts = format_utc(datetime.now(UTC) + timedelta(minutes=minutes_offset))

    ext_refs = []
    if feed_url:
        ext_refs.append(StixExternalReference(source_name="feed", url=feed_url))

    payload = StixIndicator(
        pattern=pattern,
        object_marking_refs=[TLPMarking.CLEAR],
        external_references=ext_refs,
    )

    envelope = SignableEnvelopeFields(
        credential_id=credential_id,
        sequence_number=1,
        timestamp=ts,
        payload_hash="dummy",
    )

    return SwarmSecMessage(envelope=envelope, payload=payload, signature="dummy")


def _create_opinion(
    credential_id: str, indicator_id: str, minutes_offset: int = 0
) -> SwarmSecMessage:
    ts = format_utc(datetime.now(UTC) + timedelta(minutes=minutes_offset))
    payload = StixOpinion(
        opinion="agree",
        object_refs=[indicator_id],
        object_marking_refs=[TLPMarking.CLEAR],
    )
    envelope = SignableEnvelopeFields(
        credential_id=credential_id,
        sequence_number=1,
        timestamp=ts,
        payload_hash="dummy",
    )
    return SwarmSecMessage(envelope=envelope, payload=payload, signature="dummy")


def test_entropy_weights():
    assert get_pattern_entropy_weight("[file:hashes.'SHA-256' = 'abc']") == 1.0
    assert get_pattern_entropy_weight("[url:value = 'http://example.com']") == 0.8
    assert get_pattern_entropy_weight("[ipv4-addr:value = '10.0.0.1']") == 0.5


def test_single_source_unconfirmed():
    msg = create_message("cred1", "[ipv4-addr:value = '10.0.0.1']")
    result = compute_corroboration_score([msg])

    assert result["status"] == "UNCONFIRMED — single source, awaiting corroboration"
    assert result["local_corroboration_score"] == 0.0
    assert result["independent_sources"] == 1
    assert result["flags"] == []


def test_independent_corroboration():
    # Two different credentials report the same IPv4
    msg1 = create_message("cred1", "[ipv4-addr:value = '10.0.0.1']", minutes_offset=0)
    msg2 = create_message("cred2", "[ipv4-addr:value = '10.0.0.1']", minutes_offset=1)

    result = compute_corroboration_score([msg1, msg2])

    assert result["status"] == "UNCONFIRMED — insufficient corroboration score"
    # Base score 0 + 1 * 0.5 (IPv4 weight)
    assert result["local_corroboration_score"] == 0.5
    assert result["independent_sources"] == 2
    assert result["flags"] == ["missing_external_references"]


def test_high_entropy_corroboration():
    # Three different credentials report the same hash
    msg1 = create_message("cred1", "[file:hashes.'SHA-256' = 'abc']", minutes_offset=0)
    msg2 = create_message("cred2", "[file:hashes.'SHA-256' = 'abc']", minutes_offset=1)
    msg3 = create_message("cred3", "[file:hashes.'SHA-256' = 'abc']", minutes_offset=2)

    result = compute_corroboration_score([msg1, msg2, msg3])

    assert result["status"] == "CONFIRMED — high corroboration"
    # Base score 0 + 2 * 1.0 (Hash weight)
    assert result["local_corroboration_score"] == 2.0
    assert result["independent_sources"] == 3


def test_feed_overlap_flagged():
    # Two credentials report the exact same feed URL
    msg1 = create_message(
        "cred1",
        "[ipv4-addr:value = '10.0.0.1']",
        minutes_offset=0,
        feed_url="https://alienvault.com/pulse/1",
    )
    msg2 = create_message(
        "cred2",
        "[ipv4-addr:value = '10.0.0.1']",
        minutes_offset=1,
        feed_url="https://alienvault.com/pulse/1",
    )

    result = compute_corroboration_score([msg1, msg2])

    assert result["status"] == "UNCONFIRMED — single source, awaiting corroboration"
    assert result["local_corroboration_score"] == 0.0
    assert result["independent_sources"] == 1
    assert "feed_overlap" in result["flags"]


def test_same_credential_deduplicated():
    # Same credential reporting twice doesn't add corroboration
    msg1 = create_message("cred1", "[ipv4-addr:value = '10.0.0.1']", minutes_offset=0)
    msg2 = create_message("cred1", "[ipv4-addr:value = '10.0.0.1']", minutes_offset=1)

    result = compute_corroboration_score([msg1, msg2])

    assert result["status"] == "UNCONFIRMED — single source, awaiting corroboration"
    assert result["local_corroboration_score"] == 0.0
    assert result["independent_sources"] == 1


def test_vesting_time_decay_works_with_valid_timestamps():
    """Feedback arriving >7 days after publication vests to full weight (1.0),
    whereas prompt feedback (<5 min) starts at 0.5."""
    ind = create_message("cred1", "[file:hashes.'SHA-256' = 'vestinghash']", minutes_offset=0)
    prompt_fb = _create_opinion("cred2", ind.payload.id, minutes_offset=1)
    vested_fb = _create_opinion("cred3", ind.payload.id, minutes_offset=8 * 24 * 60)

    prompt_res = compute_corroboration_score(
        [ind],
        feedbacks=[prompt_fb],
        all_messages={ind.envelope.message_id: ind, prompt_fb.envelope.message_id: prompt_fb},
    )
    vested_res = compute_corroboration_score(
        [ind],
        feedbacks=[vested_fb],
        all_messages={ind.envelope.message_id: ind, vested_fb.envelope.message_id: vested_fb},
    )
    assert prompt_res["local_corroboration_score"] == 0.5
    assert vested_res["local_corroboration_score"] == 1.0


def test_velocity_burst_penalty_triggers_within_one_hour():
    """Two feedbacks arriving within 1 hour trigger velocity_burst_penalty;
    feedbacks spaced >1 hour apart do not."""
    ind = create_message("cred1", "[file:hashes.'SHA-256' = 'bursthash']", minutes_offset=0)
    fb1 = _create_opinion("cred2", ind.payload.id, minutes_offset=1)
    fb2_burst = _create_opinion("cred3", ind.payload.id, minutes_offset=10)
    fb2_spaced = _create_opinion("cred3", ind.payload.id, minutes_offset=120)

    burst_res = compute_corroboration_score(
        [ind],
        feedbacks=[fb1, fb2_burst],
        all_messages={
            ind.envelope.message_id: ind,
            fb1.envelope.message_id: fb1,
            fb2_burst.envelope.message_id: fb2_burst,
        },
    )
    spaced_res = compute_corroboration_score(
        [ind],
        feedbacks=[fb1, fb2_spaced],
        all_messages={
            ind.envelope.message_id: ind,
            fb1.envelope.message_id: fb1,
            fb2_spaced.envelope.message_id: fb2_spaced,
        },
    )
    assert "velocity_burst_penalty" in burst_res["flags"]
    assert "velocity_burst_penalty" not in spaced_res["flags"]
    assert burst_res["local_corroboration_score"] < spaced_res["local_corroboration_score"]
