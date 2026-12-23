"""What readers of the registrar's log accept, and what a hostile registrar or thief can't do."""

import base64

import httpx
import pytest

from swarmsec.crypto.keys import generate_keypair
from swarmsec.registrar.models import TransparencyLogEntry
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.registrar.verified_log import (
    LogError,
    RegistrarKeys,
    VerifiedLog,
    entry_hash,
    fingerprints,
    first_keys,
)

from .registrar_helpers import FakeRegistrar, encode, new_public_key


@pytest.fixture
def registrar():
    return FakeRegistrar()


def read(registrar):
    return VerifiedLog(registrar.keys).extended(registrar.log.load())


def test_a_correct_log_gives_its_credentials_and_revocations(registrar):
    kept, revoked = registrar.issue(), registrar.issue()
    registrar.revoke(revoked.credential_id)
    registrar.revoke(revoked.credential_id)  # logs from before 0.4 can have it twice
    view = read(registrar)
    assert set(view.credentials) == {kept.credential_id, revoked.credential_id}
    assert set(view.revocations) == {revoked.credential_id}
    assert (view.size, view.head) == (5, registrar.log.load()[-1].entry_hash)


@pytest.mark.parametrize("change", [
    {"payload_canonical": base64.b64encode(b'{"credential_id":"x"}').decode()},
    {"payload_canonical": "not base64"},
    {"prev_hash": "1" * 64},
    {"entry_hash": "1" * 64},
    {"index": 99},
])
def test_a_changed_entry_is_noticed(registrar, change):
    for _ in range(3):
        registrar.issue()
    entries = registrar.log.load()
    entries[2] = entries[2].model_copy(update=change)
    with pytest.raises(LogError):
        VerifiedLog(registrar.keys).extended(entries)


def test_an_entry_can_not_be_left_out(registrar):
    for _ in range(3):
        registrar.issue()
    entries = registrar.log.load()
    with pytest.raises(LogError):
        VerifiedLog(registrar.keys).extended(entries[:1] + entries[2:])


def test_one_key_can_not_write_to_the_log(registrar):
    credential = registrar.issue()
    good = read(registrar)
    thief = registrar.private[0]
    attempts = [
        lambda: registrar.issue(signers=[thief]),
        lambda: registrar.issue(signers=[thief, thief]),
        lambda: registrar.issue(signers=[thief, generate_keypair()[0]]),
        lambda: registrar.revoke(credential.credential_id, signers=[thief]),
        lambda: registrar.change_key(2, signers=[thief]),
        lambda: registrar.append(credential.model_copy(), []),
    ]
    for attempt in attempts:
        registrar.log = TransparencyLog()
        for entry in good_entries(registrar, credential):
            registrar.log.add([entry])
        attempt()
        with pytest.raises(LogError):
            good.extended(registrar.log.load()[good.size:])


def good_entries(registrar, credential):
    fresh = TransparencyLog()
    fresh.append(RegistrarKeys(keys=registrar.keys, changed_at="x").model_dump(mode="json"))
    fresh.append(credential.model_dump(mode="json"))
    return fresh.load()


def test_wrong_statements_are_refused_even_with_good_signatures(registrar):
    credential = registrar.issue()
    keys = registrar.keys
    for wrong in (
        lambda r: r.append(credential.model_copy()),  # the same credential again
        lambda r: r.revoke("unknown"),
        lambda r: r.append(RegistrarKeys(keys=keys, changed_at="x")),  # names keys a second time
        lambda r: r.append(RegistrarKeys(keys=keys, previous_keys=keys, changed_at="x")),
        lambda r: r.append(  # two new keys at once
            RegistrarKeys(keys=[keys[0], new_public_key(), new_public_key()],
                          previous_keys=keys, changed_at="x")),
        lambda r: r.log.append({"credential_id": "x"}),
        lambda r: r.log.append({"type": "swarmsec-registrar-keys", "keys": [keys[0]] * 3,
                                "previous_keys": keys, "changed_at": "x",
                                "registrar_signatures": []}),
    ):
        other = FakeRegistrar()
        other.private = list(registrar.private)
        other.log = TransparencyLog()
        other.log.add(registrar.log.load())
        read(other)
        wrong(other)
        with pytest.raises(LogError):
            read(other)


def test_a_second_spelling_of_an_entry_is_refused(registrar):
    payload = b'{"credential_id":"a","credential_id":"b"}'
    last = registrar.log.load()[-1]
    entry = TransparencyLogEntry(
        index=1, payload_canonical=base64.b64encode(payload).decode(), prev_hash=last.entry_hash,
        entry_hash=entry_hash(last.entry_hash, payload),
    )
    with pytest.raises(LogError, match="canonical"):
        read(registrar).extended([entry])


def test_replaced_keys_stop_working_and_the_new_ones_work(registrar):
    before = registrar.issue()
    first_keys, old = registrar.keys, list(registrar.private)
    registrar.change_key(1)
    after = registrar.issue()
    registrar.change_key(2)
    registrar.revoke(before.credential_id)
    view = VerifiedLog(first_keys).extended(registrar.log.load())
    assert view.keys == registrar.keys
    assert set(view.credentials) == {before.credential_id, after.credential_id}
    assert set(view.revocations) == {before.credential_id}

    # Whoever has both old keys could have signed everything once, but not any more.
    registrar.issue(signers=old[:2])
    with pytest.raises(LogError):
        view.extended(registrar.log.load()[view.size:])


# ---- Following a registrar over time ----


def test_a_follower_reads_only_what_is_new(registrar):
    registrar.issue()
    asked = []
    answer = registrar.answer
    registrar.answer = lambda request: asked.append(request.url.params["start"]) or answer(request)
    follower = registrar.follower()
    assert follower.view is None
    assert follower.sync() is True
    assert follower.sync() is False
    new = registrar.issue()
    assert follower.sync() is True
    assert new.credential_id in follower.view.credentials
    assert asked == ["0", "1", "1"]


def test_a_long_log_is_read_in_pages(registrar, monkeypatch):
    monkeypatch.setattr("swarmsec.registrar.log_follower.PAGE_SIZE", 4)
    for _ in range(10):
        registrar.issue()
    follower = registrar.follower()
    follower.sync()
    assert len(follower.view.credentials) == 10


@pytest.mark.parametrize("damage", ["shorter", "rewritten", "replaced"])
def test_a_registrar_can_not_change_what_a_follower_has_read(registrar, damage):
    credentials = [registrar.issue() for _ in range(3)]
    registrar.revoke(credentials[0].credential_id)
    copy = TransparencyLog()
    registrar.follower(copy).sync()

    entries = registrar.log.load()
    registrar.log = TransparencyLog()
    if damage != "replaced":
        registrar.log.add(entries[:-1])  # the revocation is gone
    if damage == "rewritten":
        registrar.issue()
        registrar.issue()

    follower = registrar.follower(copy)  # also after a restart of the follower
    with pytest.raises(LogError, match="no longer contains"):
        follower.sync()
    assert credentials[0].credential_id in follower.view.revocations


def test_a_follower_survives_while_the_registrar_is_down(registrar):
    credential = registrar.issue()
    copy = TransparencyLog()
    registrar.follower(copy).sync()

    def down(_request):
        raise httpx.ConnectError("down")

    registrar.answer = down
    follower = registrar.follower(copy)
    with pytest.raises(httpx.HTTPError):
        follower.sync()
    follower.sync_for_unknown()  # logs the error
    assert credential.credential_id in follower.view.credentials


def test_many_unknown_ids_do_not_flood_the_registrar(registrar):
    asked = []
    answer = registrar.answer
    registrar.answer = lambda request: asked.append(1) or answer(request)
    follower = registrar.follower()
    for _ in range(50):
        follower.sync_for_unknown()
    assert len(asked) == 10


def test_pinned_keys(registrar):
    registrar.issue()
    first = fingerprints(registrar.keys)
    registrar.change_key(3)
    now = fingerprints(registrar.keys)
    for pins in (first, now):  # a pin from before the change still works
        follower = registrar.follower(pins=pins)
        follower.sync()
        assert follower.view.keys == registrar.keys

    stranger = fingerprints([new_public_key() for _ in range(3)])
    follower = registrar.follower(pins=stranger)
    with pytest.raises(LogError, match="pinned"):
        follower.sync()
    assert follower.view is None


def test_an_impostor_can_not_continue_from_pinned_keys(registrar):
    """It has one stolen key and claims that the pinned keys were replaced by its own."""
    pins = fingerprints(registrar.keys)
    impostor = FakeRegistrar()
    impostor.private = list(registrar.private)
    impostor.log = TransparencyLog()
    impostor.append(RegistrarKeys(keys=registrar.keys, changed_at="x"), registrar.private[:1])
    with pytest.raises(LogError):
        impostor.follower(pins=pins).sync()
    # Or it names its own keys first and the pinned ones later.
    own = FakeRegistrar()
    own.append(
        RegistrarKeys(keys=registrar.keys, previous_keys=own.keys, changed_at="x"), own.private[:2]
    )
    with pytest.raises(LogError):
        own.follower(pins=pins).sync()


@pytest.mark.parametrize("reply", ["{}", "[1]", "<html>", '[{"index": 0}]'])
def test_a_reply_that_is_no_log_is_refused(registrar, reply):
    registrar.answer = lambda _request: httpx.Response(200, text=reply)
    with pytest.raises(LogError):
        registrar.follower().sync()


def test_a_log_without_keys_is_refused(registrar):
    registrar.log = TransparencyLog()
    registrar.issue()
    with pytest.raises(LogError, match="Update the registrar"):
        registrar.follower().sync()


def test_the_helper_and_the_registrar_encode_keys_the_same_way(registrar):
    assert registrar.keys[0] == encode(registrar.private[0].public_key())


@pytest.mark.parametrize("payload", [b"[]", b'"x"', b"{", b'{"a":1' + b"0" * 30 + b"}", b'{"a":"\\ud800"}', b"[" * 9999])
def test_an_entry_that_is_not_an_object_is_refused(payload):
    registrar = FakeRegistrar()
    good = registrar.log.load()
    entry = TransparencyLogEntry(
        index=1, prev_hash=good[0].entry_hash, payload_canonical=base64.b64encode(payload).decode(),
        entry_hash=entry_hash(good[0].entry_hash, payload), 
    )
    view = VerifiedLog(first_keys(good)).extended(good)
    with pytest.raises(LogError):
        view.extended([entry])
