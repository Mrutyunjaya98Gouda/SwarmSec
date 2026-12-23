"""Random input for everything that reads data from another computer or from a file."""

import json
import math

import pytest
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.timeutil import parse_iso8601
from swarmsec.node import app as node
from swarmsec.node.scoring import get_pattern_entropy_weight, host_and_path
from swarmsec.registrar.backup import restore_backup
from swarmsec.registrar.models import TransparencyLogEntry
from swarmsec.registrar.state import RegistrarFiles
from swarmsec.registrar.verified_log import LogError, VerifiedLog, first_keys
from swarmsec.settings import ConfigurationError

from .conftest import OPERATOR
from .registrar_helpers import FakeRegistrar
from .test_hostile_messages import indicator, opinion, swarm  # noqa: F401

# ruff: noqa: F811

same_node = settings(
    max_examples=150, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text() | st.floats(allow_nan=False, allow_infinity=False),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(), inner, max_size=4),
    max_leaves=12,
)
times = st.sampled_from([
    "2026-10-01T00:00:00Z", "2026-10-01", "", "x", "0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00",
    "2026-10-01T24:00:00Z", "2026-W40", "2026-10-01T00:00:00.123456789Z",
]) | st.text(max_size=30)


@given(json_values)
def test_canonical_json_is_stable_and_keeps_the_value(value):
    try:
        once = canonicalize(value)
        # Above 2**53, a float is written like an integer that canonical JSON can't hold.
        assert canonicalize(json.loads(once, parse_int=lambda digits: int(float(digits)))) == once
    except (UnicodeEncodeError, ValueError):  # half of a surrogate pair, or a number that is too large
        return


@given(times)
def test_a_time_is_read_or_refused(text):
    try:
        moment = parse_iso8601(text)
    except (ValueError, OverflowError):
        return
    assert moment.utcoffset().total_seconds() == 0


@given(st.text())
def test_any_pattern_has_a_weight(text):
    host_and_path(text)
    for pattern in (text, f"[url:value = '{text}']"):
        assert 0.5 <= get_pattern_entropy_weight(pattern) <= 5


@same_node
@given(body=json_values)
def test_junk_is_refused_by_every_open_endpoint(swarm, body):
    with TestClient(node.app) as client:
        for path in ("/gossip", "/gossip/revocation", "/messages/fetch", "/peers/register"):
            assert client.post(path, json=body).status_code in (400, 401, 403, 422)


@pytest.mark.parametrize("change", [
    ('"sequence_number": 1', '"sequence_number": 1' + "0" * 30),
    ('"sequence_number": 1', '"sequence_number": 0'),
    ('"sequence_number": 1', '"sequence_number": NaN'),
    ('"name": null', '"name": "\\ud800"'),
    ('"name": null', '"name": ' + "[" * 60_000),
    ('"name": null', '"name": 1' + "0" * 5_000),
])
def test_json_that_python_reads_but_can_not_sign_is_refused(swarm, change):
    raw = json.dumps(swarm[0].message(indicator("[url:value = 'x']")))
    assert change[0] in raw
    with TestClient(node.app) as client:
        reply = client.post(
            "/gossip", content=raw.replace(*change), headers={"Content-Type": "application/json"}
        )
        assert reply.status_code in (400, 422)


references = st.lists(
    st.fixed_dictionaries({"source_name": st.text(), "url": st.none() | st.text(), "external_id": st.none()}),
    max_size=3,
)


@same_node
@given(data=st.data())
def test_a_signed_message_with_any_content_never_breaks_the_feed(swarm, data):
    sender, friend = swarm[:2]
    node._VERIFIER = None
    first = friend.message(indicator("[url:value = 'x']"))
    payload = data.draw(
        st.builds(
            lambda pattern, name, refs, time: indicator(
                pattern, name=name, external_references=refs, created=time, valid_from=time),
            st.just("[url:value = 'x']") | st.text(), st.none() | st.text(), references, times,
        )
        | st.builds(
            lambda refs, what: opinion("", object_refs=refs, opinion=what),
            st.lists(st.just(first["payload"]["id"]) | st.text(), max_size=3),
            st.sampled_from(["agree", "disagree", "neutral", "x"]),
        )
    )
    try:
        message = sender.message(payload, timestamp=data.draw(times))
        json.dumps(message).encode()
        message["signature"].encode()
    except UnicodeEncodeError:
        return
    with TestClient(node.app) as client:
        node._VERIFIER.rate_limiter.epochs.clear()
        assert client.post("/gossip", json=first).status_code == 200
        assert client.post("/gossip", json=message).status_code in (200, 400, 422)
        for path in ("/feed", "/feed?format=stix", "/analytics/topology"):
            assert client.get(path, headers=OPERATOR).status_code == 200


registrar = FakeRegistrar()
for _ in range(3):
    registrar.revoke(registrar.issue().credential_id)
registrar.change_key(2)
GOOD = [entry.model_dump(mode="json") for entry in registrar.log.load()]


def read_log(raw):
    entries = [TransparencyLogEntry(**entry) for entry in raw]
    return VerifiedLog(first_keys(entries)).extended(entries)


@settings(deadline=None)
@given(st.data())
def test_a_changed_registrar_log_is_never_accepted(data):
    raw = json.loads(json.dumps(GOOD))
    number = data.draw(st.integers(0, len(raw) - 1))
    field = data.draw(st.sampled_from(sorted(raw[number])))
    value = raw[number][field]
    if isinstance(value, str) and data.draw(st.booleans()):
        i = data.draw(st.integers(0, len(value) - 1))
        raw[number][field] = value[:i] + data.draw(st.characters(codec="utf-8")) + value[i + 1 :]
    else:
        raw[number][field] = data.draw(json_values)
    try:
        view = read_log(raw)
    except (LogError, ValidationError):
        return
    # The same value in another notation, such as "1" for 1.
    assert raw[number] == GOOD[number] or view.credentials == read_log(GOOD).credentials


@settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(st.binary(max_size=60) | st.binary(max_size=60).map(lambda junk: b"SWARMSEC-REGISTRAR-BACKUP-1\n" + junk))
def test_a_junk_backup_is_refused(tmp_path, raw):
    (tmp_path / "junk").write_bytes(raw)
    with pytest.raises(ConfigurationError):
        restore_backup(tmp_path / "junk", RegistrarFiles.in_directory(tmp_path / "new"), "a long passphrase")
    assert not (tmp_path / "new").exists()


def test_rounding_is_the_same_as_in_the_desktop_app():
    from swarmsec.node.scoring import _round

    assert [_round(v) for v in (0.175, 0.125, -0.003, -0.125, 1.005)] == [0.18, 0.13, 0.0, -0.12, 1.0]
    assert math.copysign(1, _round(-0.003)) == 1
