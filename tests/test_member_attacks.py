"""Attacks found in the review before the first release: by members, by configured peers, and by
outsiders who can reach a node. Every message is correctly signed."""

import asyncio
import json
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from swarmsec.crypto.keys import save_keypair
from swarmsec.evaluation.baselines import QuorumScorer
from swarmsec.node import app as node
from swarmsec.node.access import sign_request
from swarmsec.node.history import HistorySync
from swarmsec.node.scoring import HIGH_CORROBORATION_THRESHOLD, compute_corroboration_score

from .conftest import OPERATOR
from .registrar_helpers import FakeRegistrar, update_status
from .test_hostile_messages import Org, indicator, opinion, score, swarm  # noqa: F401


def refs(*hosts):
    return [{"source_name": "x", "url": f"https://{h}/r", "external_id": None} for h in hosts]


def send(client, *messages):
    for message in messages:
        assert client.post("/gossip", json=message).status_code == 200


def become(org, monkeypatch):
    """The node under test gets the identity of this organization."""
    save_keypair(org.key, ".", private_name="node.key", public_name="node.pub")
    Path("credential.json").write_text(org.credential.model_dump_json())
    monkeypatch.setenv("SWARMSEC_NODE_KEY_FILE", "node.key")
    monkeypatch.setenv("SWARMSEC_NODE_CREDENTIAL_FILE", "credential.json")


def revoke(client, swarm, org):  # noqa: F811
    update = update_status(org.credential.credential_id, "revoked", *swarm.registrar.private[:2])
    assert client.post("/gossip/revocation", json=update.model_dump(mode="json")).status_code == 200


# ---- The ranking ----


@pytest.mark.parametrize("pattern", [
    # Words in a value, a comment or a needless condition made any address as heavy as wanted.
    "[ipv4-addr:value = '198.41.0.4' AND x-note:text = 'windows-registry-key network-traffic:dst_port jarm']",
    "[windows-registry-key:key = 'a' AND network-traffic:dst_port = 1 AND x509-certificate:hashes.MD5 = 'a']",
    "[ipv4-addr:value = '198.41.0.4' OR windows-registry-key:key = 'network-traffic:dst_port jarm' AND a:b = 'c']",
    "[url:value = 'https://jarm.net/x509-certificate:hashes/network-traffic:dst_port and mutex:name']",
])
def test_two_members_never_reach_high_corroboration(swarm, pattern):  # noqa: F811
    with TestClient(node.app) as client:
        send(client, *(org.message(indicator(pattern)) for org in swarm[:2]))
        assert score(client, pattern).json()["local_corroboration_score"] < HIGH_CORROBORATION_THRESHOLD


@pytest.mark.parametrize("order", ["before", "after with an earlier date"])
def test_one_member_can_not_make_independent_reports_count_as_copies(swarm, order):  # noqa: F811
    pattern = "[file:hashes.'SHA-256' = 'aa']"
    hosts = [f"blog{i}.net" for i in range(4)]
    honest = [org.message(indicator(pattern, external_references=refs(host)))
              for org, host in zip(swarm, hosts, strict=False)]
    hostile = swarm[7].message(indicator(pattern, external_references=refs(*hosts)), timestamp="2026-09-01T00:00:00Z")
    with TestClient(node.app) as client:
        send(client, *([hostile, *honest] if order == "before" else [*honest, hostile]))
        assert score(client, pattern).json()["local_corroboration_score"] == 3.0


def test_ten_members_who_copy_one_source_count_once(swarm):  # noqa: F811
    """docs/COMPARISON.md names this as the difference to a rule that only counts who reports."""
    pattern = "[url:value = 'http://attacker.net/a']"
    copy = indicator(pattern, external_references=refs("feed.net"))
    reports = [node.SwarmSecMessage(**Org(swarm.registrar).message(copy)) for _ in range(10)]
    assert QuorumScorer(quorum=3).score(reports)["accepted"]
    result = compute_corroboration_score(reports)
    assert (result["independent_sources"], result["local_corroboration_score"]) == (1, 0)


@pytest.mark.parametrize("verdict", ["agree", "neutral", "disagree"])
def test_one_member_can_not_take_away_what_others_confirm(swarm, verdict):  # noqa: F811
    """Until 0.4 whoever endorsed the hostile member and the target counted nothing, after one opinion
    of the hostile member about any report of the target."""
    pattern = "[file:hashes.'SHA-256' = 'aa']"
    target, hostile, *givers = swarm[:5]  # a sender may send five messages per minute
    with TestClient(node.app) as client:
        report = target.message(indicator(pattern))
        another = target.message(indicator("[domain-name:value = 'b.net']"))
        bait = hostile.message(indicator("[domain-name:value = 'c.net']"))
        send(client, report, another, bait)
        for giver in givers:
            send(client, giver.message(opinion(bait["payload"]["id"])), giver.message(opinion(report["payload"]["id"])))
        before = score(client, pattern).json()
        assert before["independent_sources"] == 4
        send(client, hostile.message(opinion(another["payload"]["id"], opinion=verdict)))
        # Also with links to all of them.
        for giver in givers:
            own = giver.message(indicator(f"[url:value = '{giver.sent}']"))
            send(client, own, hostile.message(opinion(own["payload"]["id"])))
        assert score(client, pattern).json() == before


def test_the_endorsements_of_a_revoked_member_have_no_effect_at_all(swarm):  # noqa: F811
    pattern = "[file:hashes.'SHA-256' = 'aa']"
    target, giver, revoked = swarm[:3]
    with TestClient(node.app) as client:
        report, other = target.message(indicator(pattern)), revoked.message(indicator("[mutex:name = 'x']"))
        send(client, report, other)
        send(client, giver.message(opinion(report["payload"]["id"])))
        before = score(client, pattern).json()
        # The giver has now endorsed two reports of the revoked member, and that member agrees too.
        send(client, giver.message(opinion(other["payload"]["id"])), revoked.message(opinion(report["payload"]["id"])))
        assert score(client, pattern).json() != before
        revoke(client, swarm, revoked)
        assert score(client, pattern).json() == before


def test_only_reports_of_revoked_members_leave_nothing_in_the_ranking(swarm):  # noqa: F811
    with TestClient(node.app, headers=OPERATOR) as client:
        report = swarm[0].message(indicator("[mutex:name = 'x']"))
        send(client, report, swarm[1].message(opinion(report["payload"]["id"])))
        revoke(client, swarm, swarm[0])
        assert client.get("/feed").json()["ranked_indicators"] == []


def test_many_reports_of_one_pattern_do_not_stop_the_node(swarm):  # noqa: F811
    messages = [swarm[0].message(indicator("[mutex:name = 'x']")) for _ in range(3000)]
    with TestClient(node.app, headers=OPERATOR) as client:
        for raw in messages:
            node._index(node.SwarmSecMessage(**raw), "2026-10-01T00:00:00Z")
        start = time.perf_counter()
        assert client.get("/feed").json()["ranked_indicators"][0]["reports_count"] == 3000
        assert time.perf_counter() - start < 2


# ---- The store ----


def test_one_organization_can_not_fill_the_node_by_registering_again_and_again(swarm, monkeypatch):  # noqa: F811
    monkeypatch.setattr(node, "MAX_MESSAGES", 6)
    monkeypatch.setattr(node, "MAX_MESSAGES_PER_SENDER", 3)
    with TestClient(node.app) as client:
        for org in swarm[:2]:
            send(client, *(org.message(indicator(f"[url:value = '{org.sent}']")) for _ in range(3)))
            revoke(client, swarm, org)  # what registering again does to the old one
        honest = swarm[2].message(indicator("[url:value = 'honest']"))
        send(client, honest)
    with TestClient(node.app, headers=OPERATOR) as client:  # the store on disk has it too
        assert client.get("/feed").json()["total_messages"] <= 6
        assert score(client, "[url:value = 'honest']").status_code == 200


def test_a_few_loud_members_can_not_keep_the_others_out(swarm, monkeypatch):  # noqa: F811
    monkeypatch.setattr(node, "MAX_MESSAGES", 6)
    monkeypatch.setattr(node, "MAX_MESSAGES_PER_SENDER", 3)
    with TestClient(node.app) as client:
        for org in swarm[:2]:
            send(client, *(org.message(indicator(f"[url:value = '{org.sent}']")) for _ in range(3)))
        send(client, *(org.message(indicator("[url:value = 'honest']")) for org in swarm[2:5]))
        assert score(client, "[url:value = 'honest']").json()["independent_sources"] == 3
        # And the loud ones don't get their room back.
        assert client.post("/gossip", json=swarm[0].message(indicator("[url:value = 'z']"))).status_code == 507


# ---- A hostile peer ----


def exchange(*peers, seconds=5):
    """One round with each peer in turn. A peer is a function that answers requests."""
    got = []

    async def offer(message):
        got.append(message.envelope.message_id)
        return True

    async def run():
        history = HistorySync(got, offer)
        for number, peer in enumerate(peers):
            async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as client:
                try:
                    await history.fetch_from(client, f"http://peer{number}")
                except Exception:  # noqa: S110, BLE001 - a hostile peer may fail as it likes
                    pass

    asyncio.run(asyncio.wait_for(run(), seconds))
    return got


def test_a_peer_that_lists_and_does_not_send_can_not_hide_reports_that_others_have(swarm):  # noqa: F811
    message = swarm[0].message(indicator("[url:value = 'x']"))
    wanted = message["envelope"]["message_id"]

    def peer(answer):
        return lambda r: httpx.Response(200, json=[wanted] if r.url.path == "/messages/ids" else answer)

    assert exchange(peer([]), peer([message])) == [wanted]


def test_a_slow_peer_is_left_behind(monkeypatch):
    monkeypatch.setattr("swarmsec.node.history.MAX_SECONDS", 0.2)

    async def drip():
        while True:
            yield b" "
            await asyncio.sleep(0.01)

    assert exchange(lambda _: httpx.Response(200, content=drip()), seconds=3) == []


@pytest.mark.parametrize("answer", [b"[" * 500_000, b"{}", b"7", b"null", b'{"a": []}'])
def test_no_answer_of_a_peer_keeps_the_node_from_starting(swarm, monkeypatch, answer):  # noqa: F811
    asked = []

    def peer(request):
        asked.append(request.url.path)
        return httpx.Response(200, content=answer)

    client_class = httpx.AsyncClient
    become(swarm[0], monkeypatch)
    monkeypatch.setenv("PEERS", "http://127.0.0.1:1")
    monkeypatch.setattr(node.httpx, "AsyncClient", lambda **_: client_class(transport=httpx.MockTransport(peer)))
    with TestClient(node.app) as client:
        assert client.get("/health").status_code == 200
    assert "/messages/ids" in asked


def test_a_slow_peer_does_not_keep_the_node_from_starting(swarm, monkeypatch):  # noqa: F811
    async def forever(_):
        await asyncio.sleep(3600)

    monkeypatch.setattr(node, "_sync_history", forever)
    monkeypatch.setattr(node, "FIRST_SYNC_SECONDS", 0.1)
    with TestClient(node.app) as client:
        assert client.get("/health").status_code == 200


def test_a_slow_peer_does_not_delay_revocations(swarm, monkeypatch):  # noqa: F811
    """The registrar's log and the peers are asked independently."""
    asked = []

    async def forever(_):
        await asyncio.sleep(3600)

    async def registrar():
        asked.append(1)

    async def run():
        poll = asyncio.create_task(node._poll(None, 0.01))
        await asyncio.sleep(0.3)
        poll.cancel()

    monkeypatch.setattr(node, "_sync_history", forever)
    monkeypatch.setattr(node, "_sync_registrar", registrar)
    asyncio.run(run())
    assert len(asked) > 3


# ---- The feed for other programs ----


def stix(client, **params):
    return client.get("/feed", params={"format": "stix", **params}).json().get("objects", [])


def test_the_stix_feed_has_only_what_others_confirm(swarm):  # noqa: F811
    good, single = (f"[file:hashes.'SHA-256' = '{digit * 64}']" for digit in "ab")
    with TestClient(node.app, headers=OPERATOR) as client:
        send(client, swarm[0].message(indicator(good)), swarm[1].message(indicator(good)),
             swarm[2].message(indicator(single)))
        assert {o["pattern"] for o in stix(client)} == {good}
        assert {o["pattern"] for o in stix(client, min_score=0)} == {good, single}
        for item in stix(client):
            assert item["spec_version"] == "2.1" and None not in item.values()


@pytest.mark.parametrize("changes", [
    {"pattern": "not a pattern"}, {"pattern": "[file:name = 'a'"}, {"pattern": "[file:name = 'a']]"},
    {"created": "yesterday"}, {"modified": ""}, {"valid_from": "2026-13-01T00:00:00Z"}, {"pattern_type": "magic"},
    {"modified": "2025-01-01T00:00:00Z"},
    {"pattern": "[file:hashes.'SHA-256' = 'aa']"}, {"pattern": f"[file:hashes.'SHA-256' > '{'a' * 64}']"},
    {"pattern": "[file:hashes.TLSH = 'aa']"}, {"pattern": "[file:size > true]"},
    {"created": "2026-01-01T00:00:00.123456789Z"},
])
def test_one_member_can_not_break_the_stix_feed(swarm, changes):  # noqa: F811
    good = "[url:value = 'http://attacker.net/a']"
    with TestClient(node.app, headers=OPERATOR) as client:
        send(client, swarm[0].message(indicator(good)),
             swarm[1].message(indicator(**{"pattern": good, **changes})))
        assert len(stix(client, min_score=0)) == 1


def test_changes_during_the_ranking_are_in_the_next_one(swarm, monkeypatch):  # noqa: F811
    """One run is for all who asked before it, and nobody gets a ranking older than their question."""
    runs, go_on = [], threading.Event()

    def slow(snapshot):
        runs.append(len(snapshot.messages))
        assert go_on.wait(10)
        return [{"messages": len(snapshot.messages)}]

    def add(org):
        raw = org.message(indicator("[url:value = 'http://attacker.net/a']"))
        node._index(node.SwarmSecMessage(**raw), "2026-10-01T00:00:00Z")

    async def ask():
        monkeypatch.setattr(node.Snapshot, "rank", slow)
        monkeypatch.setattr(node, "_RANKING", asyncio.Lock())
        add(swarm[0])
        first = [asyncio.create_task(node._ranked_feed()) for _ in range(3)]
        while not runs:
            await asyncio.sleep(0.01)  # the ranking runs beside this
        add(swarm[1])
        later = [asyncio.create_task(node._ranked_feed()) for _ in range(3)]
        await asyncio.sleep(0)
        go_on.set()
        return [feed[0]["messages"] for feed in await asyncio.gather(*first, *later)]

    with TestClient(node.app):  # leaves an empty node behind
        pass
    assert asyncio.run(ask()) == [1, 1, 1, 2, 2, 2]
    assert runs == [1, 2]


# ---- Outsiders ----


def test_only_members_can_read_the_reports_of_a_node(swarm, monkeypatch):  # noqa: F811
    report = swarm[0].message(indicator("[url:value = 'x']"))
    ids = [report["envelope"]["message_id"]]
    with TestClient(node.app) as client:
        send(client, report)

        def read(headers):
            return (client.get("/messages/ids", headers=headers(b"")).status_code,
                    client.post("/messages/fetch", content=json.dumps({"ids": ids}),
                                headers=headers(json.dumps({"ids": ids}).encode())).status_code)

        def signed(org, signer=None, path=None, body=None, moment=None):
            def headers(sent):
                where = "/messages/fetch" if sent else "/messages/ids"
                made = sign_request((signer or org).key, org.credential.credential_id, path or where,
                                    sent if body is None else body)
                return {**made, "Content-Type": "application/json", **({"X-SwarmSec-Time": moment} if moment else {})}
            return read(headers)

        assert signed(swarm[1]) == (200, 200)
        refused = [
            read(lambda _: {}),
            read(lambda _: {"X-SwarmSec-Credential": swarm[1].credential.credential_id}),
            signed(swarm[1], signer=swarm[2]),
            signed(swarm[1], path="/gossip"),
            signed(swarm[1], body=b"x"),
            signed(Org(FakeRegistrar())),
            signed(swarm[1], moment=(datetime.now(UTC) - timedelta(seconds=1)).isoformat()),
        ]
        assert refused == [(401, 401)] * len(refused)
        with monkeypatch.context() as changed:
            changed.setattr("swarmsec.node.access.utc_now_iso", lambda: "2026-10-01T00:00:00Z")
            assert signed(swarm[1]) == (401, 401)
        revoke(client, swarm, swarm[1])
        assert signed(swarm[1]) == (401, 401)
