"""Running the services: health, logs, limits, a full disk and a killed process."""

import json
import logging
import os
import subprocess

import httpx
import pytest
from fastapi.testclient import TestClient

from swarmsec.node import app as node
from swarmsec.node.history import HistorySync
from swarmsec.registrar.app import app as registrar_app
from swarmsec.service import JsonFormatter, LimitRequestSize
from swarmsec.settings import ConfigurationError

from .processes import Network, free_port
from .test_hostile_messages import indicator, swarm  # noqa: F401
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
        assert client.post("/gossip", json=other.message(indicator("[url:value = 'y']"))).status_code == 507
        assert len(client.get("/messages/ids").json()) == 4


@pytest.mark.parametrize("value", ["0", "x", "1e9", "nan"])
def test_a_wrong_poll_interval_stops_the_node(value, monkeypatch):
    monkeypatch.setenv("SWARMSEC_POLL_SECONDS", value)
    with pytest.raises(ConfigurationError), TestClient(node.app):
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


def test_an_endless_answer_is_cut_off(monkeypatch):
    monkeypatch.setattr("swarmsec.node.history.MAX_ANSWER_BYTES", 10_000)

    async def endless():
        while True:
            yield b'"x",' * 1000

    with pytest.raises(ValueError, match="too long"):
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
        assert len(client.get("/messages/ids").json()) == confirmed
    (small_disk / "other-data").unlink()
    with TestClient(node.app) as client:
        assert len(client.get("/messages/ids").json()) == confirmed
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
        assert len(httpx.get(f"{url}/messages/ids").json()) == 15

        log = httpx.get(f"{network.registrar}/log").json()
        network.processes["registrar"].kill()
        network.processes["registrar"].wait()
        again = network.start("registrar", "swarmsec.registrar.app:app", free_port(),
                              {"SWARMSEC_REGISTRAR_KEY_DIR": str(tmp_path / "registrar")})
        assert httpx.get(f"{again}/log").json() == log
    finally:
        for name in network.processes:
            network.stop(name)
