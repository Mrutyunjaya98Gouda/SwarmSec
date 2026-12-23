"""A registrar and two nodes in separate processes, over real HTTP."""

import json
import os
import re
import subprocess
import sys

import httpx
import pytest

from .processes import SRC, Network, free_port, wait_until

PATTERN = "[file:hashes.'SHA-256' = 'abcd']"


@pytest.fixture
def network(tmp_path):
    net = Network(tmp_path)
    yield net
    for name in net.processes:
        net.stop(name)


def feed(net, url, name):
    items = httpx.get(f"{url}/feed", headers=net.operator(name)).json()["ranked_indicators"]
    return {i["pattern"]: i for i in items}


def test_a_node_pins_the_fingerprints_that_the_registrar_prints(network):
    log = (network.root / "registrar" / "output.log").read_text()
    printed = re.search(r"Registrar key fingerprints: ([\da-f,]+)", log).group(1)
    for pins, expected in ((printed, 200), (",".join(c * 64 for c in "012"), 400)):
        name = f"node-{expected}"
        url = network.node(name, "org-a", free_port(), pins=pins)
        author = network.node(f"author-{expected}", "org-b", free_port(), peers=())
        httpx.post(f"{author}/publish", json={"pattern": PATTERN},
                   headers=network.operator(f"author-{expected}")).raise_for_status()
        ids = httpx.get(f"{author}/messages/ids").json()
        message = httpx.post(f"{author}/messages/fetch", json={"ids": ids}).json()[0]
        assert httpx.post(f"{url}/gossip", json=message).status_code == expected


def test_nodes_share_corroborate_restart_and_revoke(network):
    port_a, port_b = free_port(), free_port()
    url_a, url_b = f"http://127.0.0.1:{port_a}", f"http://127.0.0.1:{port_b}"
    network.node("a", "org-a", port_a, [url_b])
    network.node("b", "org-b", port_b, [url_a])

    # A key in the request is ignored, and a token is required.
    assert httpx.post(f"{url_a}/publish", json={"pattern": PATTERN}).status_code == 401
    token_file = network.root / "a" / "swarmsec_node.token"
    assert token_file.stat().st_mode & 0o077 == 0

    for name, url in (("a", url_a), ("b", url_b)):
        reply = httpx.post(f"{url}/publish", json={"pattern": PATTERN}, headers=network.operator(name))
        assert reply.status_code == 200, reply.text
    for name, url in (("a", url_a), ("b", url_b)):
        wait_until(lambda n=name, u=url: feed(network, u, n)[PATTERN]["independent_sources"] == 2)

    # More messages than the live rate limit allows still reach a node that was offline.
    network.stop("b")
    for i in range(8):
        httpx.post(f"{url_a}/publish", json={"pattern": f"[url:value = 'https://x.example/{i}']"},
                   headers=network.operator("a"))
    network.node("b", "org-b", port_b, [url_a])
    assert len(feed(network, url_b, "b")) == 9

    # So do messages over the limit that arrive while it is running.
    network.stop("b")
    network.node("b", "org-b", port_b, [url_a], SWARMSEC_POLL_SECONDS="1")
    for i in range(8, 16):
        httpx.post(f"{url_a}/publish", json={"pattern": f"[url:value = 'https://x.example/{i}']"},
                   headers=network.operator("a"))
    wait_until(lambda: len(feed(network, url_b, "b")) == 17)
    assert "Rate limit exceeded" in (network.root / "b" / "output.log").read_text()

    # A revocation that B only learns about from the registrar removes A's reports.
    credential = json.loads((network.root / "a" / "credential.json").read_text())["credential_id"]
    network.stop("b")
    reply = httpx.post(f"{network.registrar}/credential/{credential}/revoke",
                       headers={"Authorization": "Bearer admin"})
    assert reply.status_code == 200
    network.node("b", "org-b", port_b)
    assert feed(network, url_b, "b")[PATTERN]["independent_sources"] == 1


def test_anyone_can_check_the_log_and_notices_a_rewritten_one(network, tmp_path):
    def check(*extra):
        env = {**os.environ, "PYTHONPATH": str(SRC)}
        return subprocess.run(
            [sys.executable, "-m", "swarmsec.cli.main", "log-verify", "--registrar",
             network.registrar, "--copy", str(tmp_path / "copy.jsonl"), *extra],
            env=env, capture_output=True, text=True, timeout=30, check=False,
        )

    network.node("a", "org-a", free_port())
    assert check("--fingerprints", ",".join(c * 64 for c in "012")).returncode == 2
    first = check()
    assert first.returncode == 0 and "Credentials: 1" in first.stdout

    # The registrar's operator removes the credential from the log and restarts.
    network.stop("registrar")
    log = network.root / "registrar" / "transparency_log.jsonl"
    log.write_text(log.read_text().splitlines(keepends=True)[0])
    port = int(network.registrar.rsplit(":", 1)[1])
    network.start("registrar", "swarmsec.registrar.app:app", port, {
        "SWARMSEC_REGISTRAR_KEY_DIR": str(network.root / "registrar")})
    second = check()
    assert second.returncode == 2 and "DO NOT TRUST" in second.stdout
