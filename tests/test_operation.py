"""Running the services: health, logs, limits, a full disk and a killed process."""

import json
import logging
import os
import subprocess
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from swarmsec.crypto.keys import generate_keypair
from swarmsec.node import access
from swarmsec.node import app as node
from swarmsec.node.history import HistorySync, PeerError
from swarmsec.node.rate_limit import RateLimiter
from swarmsec.registrar.app import app as registrar_app
from swarmsec.service import JsonFormatter, LimitRequestSize, configure_logging
from swarmsec.settings import ConfigurationError

from .conftest import OPERATOR
from .processes import Network, free_port
from .registrar_helpers import update_status
from .test_hostile_messages import indicator, listed_by, swarm  # noqa: F401
from .test_registrar_failures import register

# ruff: noqa: F811


# ---- Health ----


def test_a_node_without_the_registrar_is_healthy_if_it_has_a_copy_of_the_log(swarm):
    with TestClient(node.app) as client:
        reply = client.get("/health")
        assert reply.status_code == 200
        assert reply.json() == {"status": "ok", "problems": ["registrar-not-reachable"]}


def test_a_node_that_can_not_check_anybody_is_not_healthy(monkeypatch):
    monkeypatch.setenv("REGISTRAR_URL", "http://127.0.0.1:9")
    with TestClient(node.app) as client:
        reply = client.get("/health")
        assert reply.status_code == 503
        assert "registrar-log-never-read" in reply.json()["problems"]


def test_the_registrar_is_healthy():
    with TestClient(registrar_app) as client:
        assert client.get("/health").json() == {"status": "ok", "problems": []}


# ---- Logs ----


def test_a_log_line_can_not_be_forged_and_keeps_its_fields():
    record = logging.LogRecord("node", logging.WARNING, "", 0, "Refused %s", ('x"\n{"level": "info"}',), None)
    record.peer = "https://b.example"
    line = JsonFormatter().format(record)
    assert "\n" not in line
    entry = json.loads(line)
    assert (entry["level"], entry["logger"], entry["peer"]) == ("warning", "node", "https://b.example")
    assert entry["message"] == 'Refused x"\n{"level": "info"}'


def test_logs_can_be_plain_text_and_keep_errors(monkeypatch, capsys):
    root = logging.getLogger()
    before = root.handlers, root.level
    try:
        monkeypatch.setenv("SWARMSEC_LOG_LEVEL", "error")
        configure_logging()
        root.warning("not shown")
        try:
            raise RuntimeError("why")
        except RuntimeError:
            root.exception("failed")
        monkeypatch.setenv("SWARMSEC_LOG_FORMAT", "text")
        configure_logging()
        root.error("one\ntwo")
    finally:
        root.handlers, root.level = before
    first, second = capsys.readouterr().err.splitlines()
    assert "RuntimeError: why" in json.loads(first)["error"]
    assert second == r"ERROR root: 'one\ntwo'"


# ---- Limits ----


@pytest.mark.parametrize("app, path, limit", [
    (node.app, "/gossip", node.MAX_REQUEST_BYTES), (registrar_app, "/register", 16 * 1024),
])
def test_large_requests_are_refused(app, path, limit, monkeypatch):
    monkeypatch.setenv("REGISTRAR_URL", "http://127.0.0.1:9")
    with TestClient(app) as client:
        assert client.post(path, content=b"x" * limit).status_code == 422
        assert client.post(path, content=b"x" * (limit + 1)).status_code == 413
        # The same without a Content-Length.
        assert client.post(path, content=iter([b"x" * limit, b"x"])).status_code == 413


def test_a_large_request_is_not_read_to_its_end():
    import asyncio

    received = 0
    sent = []

    async def receive():
        nonlocal received
        received += 1
        return {"type": "http.request", "body": b"x" * 1000, "more_body": True}

    async def send(message):
        sent.append(message)

    async def never(*_):
        raise AssertionError("the application must not see this request")

    asyncio.run(LimitRequestSize(never, 5000)({"type": "http"}, receive, send))
    assert received == 6
    assert sent[0]["status"] == 413


def test_a_caller_that_hangs_up_reaches_nothing():
    import asyncio

    async def receive():
        return {"type": "http.disconnect"}

    async def never(*_):
        raise AssertionError("there is no request to answer")

    asyncio.run(LimitRequestSize(never, 5000)({"type": "http"}, receive, never))


def test_the_rate_limit_forgets_old_minutes_and_old_ids(monkeypatch):
    now = 1_800_000_000
    monkeypatch.setattr("swarmsec.node.rate_limit.time.time", lambda: now)
    limiter = RateLimiter()
    assert [limiter.check_and_consume("a", f"m{i}") for i in range(6)] == [True] * 5 + [False]
    assert limiter.check_and_consume("b", "other")
    now += 60
    assert not limiter.check_and_consume("a", "m0")  # a replay
    assert limiter.check_and_consume("a", "m5")
    now += 8 * 86400
    assert limiter.check_and_consume("a", "m6")
    assert not limiter.is_replay("m0")
    assert len(limiter.epochs) == 1


def test_one_sender_can_not_fill_the_node(swarm, monkeypatch):
    monkeypatch.setattr(node, "MAX_MESSAGES_PER_SENDER", 3)
    loud, other = swarm[:2]
    with TestClient(node.app) as client:
        codes = [
            client.post("/gossip", json=loud.message(indicator(f"[url:value = '{i}']"))).status_code
            for i in range(4)
        ]
        assert codes == [200, 200, 200, 507]
        assert client.post("/gossip", json=other.message(indicator("[url:value = 'x']"))).status_code == 200
        monkeypatch.setattr(node, "MAX_MESSAGES", 4)
        assert client.post("/gossip", json=other.message(indicator("[url:value = 'y']"))).status_code == 200
        # The loud one had to give up its oldest report, and can't take the room back.
        assert client.post("/gossip", json=loud.message(indicator("[url:value = 'z']"))).status_code == 507
        assert len(listed_by(swarm[7], client)) == 4


@pytest.mark.parametrize("value", ["0", "x", "1e9", "nan"])
def test_a_wrong_poll_interval_stops_the_node(value, monkeypatch):
    monkeypatch.setenv("SWARMSEC_POLL_SECONDS", value)
    with pytest.raises(ConfigurationError), TestClient(node.app):
        pass


def test_a_refused_request_does_not_repeat_the_secret(swarm):
    with TestClient(registrar_app) as client:
        reply = client.post("/register", json={"org_id": 1, "enrolment_secret": "s3cret"})
        assert reply.status_code == 422
        assert "s3cret" not in reply.text


# ---- What an operator connects to the node ----


def test_webhooks_and_the_stream_hear_of_new_reports(swarm, monkeypatch):
    calls = []

    class Client(httpx.AsyncClient):
        def __init__(self, **_):
            super().__init__(transport=httpx.MockTransport(self.answer))

        @staticmethod
        def answer(request):
            if request.url.host == "down.example":
                raise httpx.ConnectError("down")
            calls.append(json.loads(request.content))
            return httpx.Response(200)

    monkeypatch.setattr(node, "_WEBHOOKS", set())
    pattern = "[url:value = 'https://evil.example/stage2']"  # each further source adds 1.2
    with TestClient(node.app, headers=OPERATOR) as client:
        monkeypatch.setattr(node.httpx, "AsyncClient", Client)
        for url in ("https://down.example/", "https://soar.example/hook"):
            assert client.post("/webhooks", json={"url": url}).status_code == 200
        with client.websocket_connect("/feed/stream") as stream:
            assert stream.receive_json()["total_messages"] == 0
            for i, org in enumerate(swarm[:4], start=1):
                assert client.post("/gossip", json=org.message(indicator(pattern))).status_code == 200
                assert stream.receive_json()["total_messages"] == i
        assert [c["data"]["local_corroboration_score"] for c in calls] == [3.6]
        assert "ADVISORY ONLY" in calls[0]["advisory_disclaimer"]
        peers = client.get("/analytics/peers").json().values()
        assert [p["high_trust_contributions"] for p in peers] == [1, 1, 1, 1]
        monkeypatch.setattr(node, "MAX_WEBHOOKS", 2)
        assert client.post("/webhooks", json={"url": "https://third.example"}).status_code == 409


def test_a_revocation_from_a_peer_counts_only_with_the_registrars_signatures(swarm, monkeypatch):
    registrar = swarm.registrar
    credentials = [org.credential.credential_id for org in swarm]
    with TestClient(node.app, headers=OPERATOR) as client:
        for org in swarm[:2]:
            client.post("/gossip", json=org.message(indicator("[url:value = 'x']")))

        def score():
            return client.get("/feed").json()["ranked_indicators"][0]["independent_sources"]

        assert score() == 2

        def send(update):
            return client.post("/gossip/revocation", json=update.model_dump(mode="json"))

        forged = [
            update_status(credentials[0], "revoked", registrar.private[0]),
            update_status(credentials[0], "revoked", generate_keypair()[0], generate_keypair()[0]),
            update_status(credentials[0], "active", *registrar.private[:2]),
        ]
        assert [send(update).status_code for update in forged] == [400, 400, 400]
        real = update_status(credentials[0], "revoked", *registrar.private[:2])
        assert send(real).json() == {"status": "revoked_locally"}
        assert send(real).json() == {"status": "already_revoked"}
        assert score() == 1  # the feed kept in memory is renewed
        again = client.post("/gossip", json=swarm[0].message(indicator("[url:value = 'y']")))
        assert "revoked" in again.json()["detail"]
        node._VERIFIER.registrar.view = None
        assert send(update_status(credentials[1], "revoked", *registrar.private[:2])).status_code == 503


def test_peers_can_not_grow_without_a_limit(monkeypatch):
    monkeypatch.setenv("SWARMSEC_ACCEPT_PEER_ANNOUNCEMENTS", "1")
    monkeypatch.setattr(node, "_PEERS", [])
    monkeypatch.setattr(node, "MAX_PEERS", 1)
    client = TestClient(node.app)
    codes = [
        client.post("/peers/register", json={"peer_url": f"https://{name}.example"}).status_code
        for name in "aab"
    ]
    assert codes == [200, 200, 409]


def test_an_empty_token_file_never_opens_the_node(tmp_path, monkeypatch):
    monkeypatch.delenv("SWARMSEC_NODE_TOKEN")
    monkeypatch.setattr(access, "_token", None)
    client = TestClient(node.app)  # without its start
    assert client.get("/feed", headers={"Authorization": "Bearer None"}).status_code == 401
    (tmp_path / "swarmsec_node.token").write_text(" \n")
    with pytest.raises(RuntimeError, match="empty"), TestClient(node.app):
        pass


# ---- History from a peer ----


def sync(peer, known=(), offer=None, rounds=1):
    """Run HistorySync against a peer that is only a function."""
    import asyncio

    async def accept(_):
        return True

    async def run():
        history = HistorySync(known, offer or accept)
        async with httpx.AsyncClient(transport=httpx.MockTransport(peer)) as client:
            return [await history.fetch_from(client, "http://peer") for _ in range(rounds)]

    return asyncio.run(run())


def test_a_refused_message_is_not_asked_for_again(swarm):
    message = swarm[0].message(indicator("[url:value = 'x']"))
    asked = []

    def peer(request):
        if request.url.path == "/messages/ids":
            return httpx.Response(200, json=[message["envelope"]["message_id"], "never-sent"])
        asked.append(json.loads(request.content)["ids"])
        return httpx.Response(200, json=[message, {"nonsense": 1}, 7])

    async def refuse(_):
        return False

    assert sync(peer, offer=refuse, rounds=3) == [0, 0, 0]
    assert asked == [[message["envelope"]["message_id"], "never-sent"]]


def test_a_peer_can_not_make_us_ask_for_junk(swarm):
    message = swarm[0].message(indicator("[url:value = 'x']"))
    wanted = message["envelope"]["message_id"]
    asked = []

    def peer(request):
        if request.url.path == "/messages/ids":
            return httpx.Response(200, json=[wanted, "known", 7, None, ["x"], "y" * 101])
        asked.append(json.loads(request.content)["ids"])
        known = {**message, "envelope": {**message["envelope"], "message_id": "known"}}
        return httpx.Response(200, json=[known, message])

    assert sync(peer, known={"known"}) == [1]
    assert asked == [[wanted]]


def test_an_endless_answer_is_cut_off(monkeypatch):
    monkeypatch.setattr("swarmsec.node.history.MAX_ANSWER_BYTES", 10_000)

    async def endless():
        while True:
            yield b'"x",' * 1000

    with pytest.raises(PeerError, match="too long"):
        sync(lambda _: httpx.Response(200, content=endless()))


# ---- A full disk ----


@pytest.fixture
def small_disk(tmp_path):
    """A disk of its own with 1 MB. Needs root, or sudo without a password as in CI."""
    path = tmp_path / "disk"
    path.mkdir()
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    options = f"size=1m,mode=0700,uid={os.getuid()},gid={os.getgid()}"
    command = [*prefix, "mount", "-t", "tmpfs", "-o", options, "tmpfs", str(path)]
    try:
        subprocess.run(command, check=True, capture_output=True)
    except (OSError, subprocess.CalledProcessError):
        if os.environ.get("CI"):
            raise
        pytest.skip("can't mount a small disk")
    yield path
    subprocess.run([*prefix, "umount", "-l", str(path)], check=True)


def fill(disk):
    with open(disk / "other-data", "ab", buffering=0) as f:
        try:
            while f.write(bytes(4096)) == 4096:
                pass
        except OSError:
            pass


def test_a_full_disk_costs_the_registrar_nothing_that_it_confirmed(small_disk, monkeypatch):
    monkeypatch.setenv("SWARMSEC_REGISTRAR_KEY_DIR", str(small_disk))
    with TestClient(registrar_app, raise_server_exceptions=False) as client:
        assert register(client).status_code == 200
        log = client.get("/log").json()
        fill(small_disk)
        assert register(client, "org-b").status_code == 500
        assert client.get("/log").json() == log
        monkeypatch.setattr("swarmsec.service.time.monotonic", lambda: 1e9)  # past the short memory
        assert client.get("/health").status_code == 503
    (small_disk / "other-data").unlink()
    with TestClient(registrar_app) as client:
        assert client.get("/log").json() == log
        assert register(client, "org-b").status_code == 200


def test_a_full_disk_costs_the_node_nothing_that_it_confirmed(small_disk, swarm, monkeypatch):
    import shutil

    shutil.copy("swarmsec_node_state.db", small_disk / "state.db")
    monkeypatch.setenv("SWARMSEC_NODE_STATE_DB", str(small_disk / "state.db"))

    def gossip(client, i):
        message = swarm[i % 8].message(indicator(f"[url:value = '{i}-{'x' * 3000}']"))
        return client.post("/gossip", json=message).status_code

    with TestClient(node.app, raise_server_exceptions=False) as client:
        assert gossip(client, 0) == 200
        fill(small_disk)
        codes = [gossip(client, i) for i in range(1, 9)]
        assert 500 in codes and set(codes) <= {200, 500}
        confirmed = 1 + codes.count(200)
        assert len(listed_by(swarm[7], client)) == confirmed
    (small_disk / "other-data").unlink()
    with TestClient(node.app) as client:
        assert len(listed_by(swarm[7], client)) == confirmed
        assert gossip(client, 10) == 200


# ---- A killed process ----


def test_killed_services_keep_everything_that_they_confirmed(tmp_path):
    network = Network(tmp_path)
    try:
        port = free_port()
        for round_ in range(3):
            url = network.node("a", "org-a", port)
            for i in range(5):
                httpx.post(f"{url}/publish", headers=network.operator("a"),
                           json={"pattern": f"[url:value = '{round_}-{i}']"}).raise_for_status()
            network.processes["a"].kill()  # directly after the last answer
            network.processes["a"].wait()
        url = network.node("a", "org-a", port)
        assert len(network.read(url, "a")) == 15

        log = httpx.get(f"{network.registrar}/log").json()
        network.processes["registrar"].kill()
        network.processes["registrar"].wait()
        again = network.start("registrar", "swarmsec.registrar.app:app", free_port(),
                              {"SWARMSEC_REGISTRAR_KEY_DIR": str(tmp_path / "registrar")})
        assert httpx.get(f"{again}/log").json() == log
    finally:
        for name in network.processes:
            network.stop(name)


def test_a_node_keeps_the_reports_and_revocations_of_the_first_version_with_a_store(tmp_path, monkeypatch):
    path = tmp_path / "node.db"
    path.write_bytes((Path(__file__).parent / "fixtures/upgrade/node-0.3.0-early.db").read_bytes())
    monkeypatch.setenv("SWARMSEC_NODE_STATE_DB", str(path))
    monkeypatch.setenv("REGISTRAR_URL", "http://127.0.0.1:9")
    for _ in range(2):  # the second start reads what the first one left
        with TestClient(node.app, headers=OPERATOR) as client:
            items = {i["pattern"]: i for i in client.get("/feed").json()["ranked_indicators"]}
            assert items["[domain-name:value = 'c2.evil.net']"]["reports_count"] == 2
            assert "[domain-name:value = 'c3.evil.net']" not in items  # only revoked members reported it
            assert len(node._MESSAGES) > 2
            assert node.get_message_ids() == []  # others do not accept version 1
