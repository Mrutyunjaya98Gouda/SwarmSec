"""Tests for Sprint 5 — Advisory CLI outputs, /feed endpoint, and live dashboard."""

from io import StringIO
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient
from rich.console import Console

from swarmsec.cli.dashboard import generate_dashboard_renderable, render_dashboard_once
from swarmsec.cli.main import ADVISORY_DISCLAIMER, cli
from swarmsec.node.access import load_or_create_token
from swarmsec.node.app import _FEEDBACKS, _INDICATORS, _MESSAGES, _index
from swarmsec.node.app import app as node_app
from swarmsec.node.models import (
    SignableEnvelopeFields,
    StixIndicator,
    SwarmSecMessage,
    TLPMarking,
)
from tests.conftest import OPERATOR


@pytest.fixture
def client():
    for state in (_MESSAGES, _INDICATORS, _FEEDBACKS):
        state.clear()
    load_or_create_token()
    return TestClient(node_app, headers=OPERATOR)


@pytest.fixture
def runner():
    return CliRunner()


def make_test_indicator(pattern: str, cred_id: str, message_id: str, timestamp: str = "2026-10-02T12:00:00Z"):
    payload = StixIndicator(
        pattern=pattern,
        object_marking_refs=[TLPMarking.GREEN],
    )
    envelope = SignableEnvelopeFields(
        message_id=message_id,
        credential_id=cred_id,
        sequence_number=1,
        timestamp=timestamp,
        payload_hash="",
    )
    return SwarmSecMessage(envelope=envelope, payload=payload, signature="dummy-sig")


def test_feed_empty(client):
    resp = client.get("/feed")
    assert resp.status_code == 200
    data = resp.json()
    assert "ranked_indicators" in data
    assert "advisory_disclaimer" in data
    assert "ADVISORY ONLY" in data["advisory_disclaimer"]


def test_feed_and_query_with_indicators(client):
    # Org A reports SHA-256 hash (high entropy = 1.0)
    msg1 = make_test_indicator(
        pattern="[file:hashes.'SHA-256' = 'aaaabbbbccccdddd']",
        cred_id="cred-org-a",
        message_id="msg-1",
        timestamp="2026-10-02T12:00:00Z",
    )
    # Org B reports same hash (corroboration!)
    msg2 = make_test_indicator(
        pattern="[file:hashes.'SHA-256' = 'aaaabbbbccccdddd']",
        cred_id="cred-org-b",
        message_id="msg-2",
        timestamp="2026-10-02T12:01:00Z",
    )

    # Org C reports low entropy IP alone (score 0.0)
    msg3 = make_test_indicator(
        pattern="[ipv4-addr:value = '198.51.100.1']",
        cred_id="cred-org-c",
        message_id="msg-3",
        timestamp="2026-10-02T12:02:00Z",
    )

    for msg in (msg1, msg2, msg3):
        _index(msg, msg.envelope.timestamp)

    # Query feed
    resp = client.get("/feed")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_indicators"] == 2
    assert len(data["ranked_indicators"]) == 2

    # High rank should be the corroborated hash (score 1.0)
    top_item = data["ranked_indicators"][0]
    assert top_item["pattern"] == "[file:hashes.'SHA-256' = 'aaaabbbbccccdddd']"
    assert top_item["local_corroboration_score"] == 1.0
    assert top_item["status"] == "CONFIRMED — medium corroboration"
    assert top_item["independent_sources"] == 2
    assert len(top_item["indicator_ids"]) == 2

    # Second item should be single-source IP (score 0.0)
    second_item = data["ranked_indicators"][1]
    assert second_item["pattern"] == "[ipv4-addr:value = '198.51.100.1']"
    assert second_item["local_corroboration_score"] == 0.0

    # Query endpoint
    query_resp = client.get("/query", params={"pattern": "[file:hashes.'SHA-256' = 'aaaabbbbccccdddd']"})
    assert query_resp.status_code == 200
    qdata = query_resp.json()
    assert qdata["local_corroboration_score"] == 1.0
    assert "ADVISORY ONLY" in qdata["advisory_disclaimer"]


def test_cli_query_and_feed_advisory_text(runner):
    # Test query command with mock
    mock_query_response = {
        "pattern": "[ipv4-addr:value = '198.51.100.22']",
        "local_corroboration_score": 0.5,
        "status": "CONFIRMED",
        "independent_sources": 2,
        "flags": [],
        "sources": ["msg-1", "msg-2"],
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
    }

    mock_feed_response = {
        "ranked_indicators": [
            {
                "pattern": "[ipv4-addr:value = '198.51.100.22']",
                "local_corroboration_score": 0.5,
                "status": "CONFIRMED",
                "independent_sources": 2,
                "flags": [],
                "downweighted": False,
            }
        ],
        "total_indicators": 1,
        "total_messages": 2,
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
    }

    with patch("httpx.get") as mock_get:
        # 1. Test query command
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_query_response
        mock_get.return_value = mock_resp

        result = runner.invoke(cli, ["query", "--node", "http://localhost:8001", "--pattern", "[ipv4-addr:value = '198.51.100.22']"])
        assert result.exit_code == 0
        assert "SwarmSec Local Corroboration & Trust Ranking Report" in result.output
        assert "0.50" in result.output
        assert "CLEAN (independent observations)" in result.output
        assert "ADVISORY ONLY:" in result.output
        assert "NOT an automated block/allow decision" in result.output

        # 2. Test feed command
        mock_resp.json.return_value = mock_feed_response
        feed_result = runner.invoke(cli, ["feed", "--node", "http://localhost:8001"])
        assert feed_result.exit_code == 0
        assert "Rank" in feed_result.output
        assert "Score" in feed_result.output
        assert "0.50" in feed_result.output
        assert "ADVISORY ONLY:" in feed_result.output
        assert "NOT an automated block/allow decision" in feed_result.output


def test_cli_query_correlated_evidence_downweighted_flag(runner):
    # When correlated-evidence down-weighting triggers
    mock_collusion_response = {
        "pattern": "[ipv4-addr:value = '203.0.113.99']",
        "local_corroboration_score": 0.12,
        "status": "CONFIRMED",
        "independent_sources": 3,
        "flags": ["feedback_downweighted"],
        "sources": ["msg-attack-1"],
        "advisory_disclaimer": ADVISORY_DISCLAIMER,
    }

    with patch("httpx.get") as mock_get:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = mock_collusion_response
        mock_get.return_value = mock_resp

        result = runner.invoke(cli, ["query", "--node", "http://localhost:8001", "--pattern", "[ipv4-addr:value = '203.0.113.99']"])
        assert result.exit_code == 0
        assert "TRIGGERED (correlated-evidence down-weighting)" in result.output
        assert "Dense cluster or mutual endorsement detected by formula" in result.output
        assert "ADVISORY ONLY:" in result.output


def test_dashboard_renderable():
    # Test generation of rich renderable for dashboard
    feed_data = {
        "ranked_indicators": [
            {
                "pattern": "[file:hashes.'SHA-256' = '1111222233334444']",
                "local_corroboration_score": 1.0,
                "status": "CONFIRMED",
                "independent_sources": 2,
                "flags": [],
                "downweighted": False,
            },
            {
                "pattern": "[ipv4-addr:value = '198.51.100.99']",
                "local_corroboration_score": 0.15,
                "status": "CONFIRMED",
                "independent_sources": 4,
                "flags": ["feedback_downweighted"],
                "downweighted": True,
                "reports_count": 1,
                "feedback_count": 3,
            },
        ],
        "total_indicators": 2,
        "total_messages": 5,
    }

    renderable = generate_dashboard_renderable("http://localhost:8001", feed_data)
    assert renderable is not None

    with patch("swarmsec.cli.dashboard.fetch_node_feed", return_value=feed_data):
        # Test render_dashboard_once runs cleanly
        render_dashboard_once("http://localhost:8001")



def test_dashboard_names_the_rule_that_lowered_a_weight():
    """0.4.1 removed the "cluster density", but the dashboard still named it."""
    item = {"pattern": "[ipv4-addr:value = '198.51.100.7']", "local_corroboration_score": 0.4,
            "downweighted": True}
    feed = {"ranked_indicators": [item], "total_indicators": 1, "total_messages": 2}
    console = Console(width=200, record=True, file=StringIO())
    console.print(generate_dashboard_renderable("http://localhost", feed))
    shown = console.export_text()
    assert "repeated, mutual or same-group endorsements" in shown
    assert "density" not in shown

def test_topology_analytics_endpoint(client):
    from swarmsec.node.models import StixOpinion

    msg1 = make_test_indicator("[ipv4-addr:value = '198.51.100.7']", "cred-a", "m-1")
    op1 = SwarmSecMessage(
        envelope=SignableEnvelopeFields(
            message_id="fb-1",
            credential_id="cred-b",
            sequence_number=1,
            timestamp="2026-10-02T12:05:00Z",
            payload_hash="",
        ),
        payload=StixOpinion(
            opinion="agree",
            object_refs=[msg1.payload.id],
            object_marking_refs=[TLPMarking.GREEN],
        ),
        signature="dummy-sig",
    )
    for msg in (msg1, op1):
        _index(msg, msg.envelope.timestamp)

    resp = client.get("/analytics/topology")
    assert resp.status_code == 200
    topo = resp.json()
    assert "cred-a" in topo["peers"]
    assert "cred-b" in topo["peers"]
    assert len(topo["sighting_edges"]) == 1
    assert len(topo["endorsement_edges"]) == 1
    assert topo["endorsement_edges"][0]["source"] == "cred-b"
    assert topo["endorsement_edges"][0]["target"] == "cred-a"


def test_cli_verify_credential_cmd_2_of_3(runner, tmp_path):
    import base64
    import json

    from swarmsec.crypto.canonicalize import canonicalize
    from swarmsec.crypto.keys import (
        generate_keypair,
        save_keypair,
        serialize_public_key,
        sign,
    )

    from .registrar_helpers import issue_credential

    reg_keys = [generate_keypair() for _ in range(3)]
    pub_paths = []
    for idx, (priv, _) in enumerate(reg_keys, 1):
        _, pub_path = save_keypair(priv, tmp_path, private_name=f"r{idx}.key", public_name=f"r{idx}.pub")
        pub_paths.append(str(pub_path))

    _, pseudo_pub = generate_keypair()
    pseudo_b64 = base64.b64encode(serialize_public_key(pseudo_pub)).decode("ascii")
    cred = issue_credential(pseudo_b64, reg_keys[0][0])
    sig2 = sign(reg_keys[1][0], canonicalize(cred.signable_fields()))
    cred.registrar_signatures.append(base64.b64encode(sig2).decode("ascii"))

    cred_file = tmp_path / "cred.json"
    cred_file.write_text(json.dumps(cred.model_dump(mode="json")))

    res = runner.invoke(
        cli,
        [
            "verify-credential",
            "--credential", str(cred_file),
            "--registrar-pubkey", pub_paths[0],
            "--registrar-pubkey", pub_paths[1],
            "--registrar-pubkey", pub_paths[2],
        ],
    )
    assert res.exit_code == 0, res.output
    assert "VALID" in res.output


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/feed"), ("GET", "/query?pattern=x"), ("GET", "/analytics/peers"),
        ("GET", "/analytics/topology"), ("POST", "/publish"), ("POST", "/feedback"), ("POST", "/webhooks"),
    ],
)
def test_operator_endpoints_refuse_missing_and_wrong_tokens(client, method, path):
    for headers in ({"Authorization": ""}, {"Authorization": "Bearer wrong"}):
        assert client.request(method, path, json={}, headers=headers).status_code == 401


def test_feed_stream_needs_the_token(client):
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/feed/stream", headers={"Authorization": "Bearer wrong"}):
            pass
    with client.websocket_connect("/feed/stream") as ws:
        assert "ranked_indicators" in ws.receive_json()


def test_other_websites_get_no_permission(client):
    resp = client.get("/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in resp.headers


def test_peer_announcements_are_off_by_default_and_checked(client, monkeypatch):
    body = {"peer_url": "https://peer.example"}
    assert client.post("/peers/register", json=body).status_code == 403
    monkeypatch.setenv("SWARMSEC_ACCEPT_PEER_ANNOUNCEMENTS", "1")
    assert client.post("/peers/register", json={"peer_url": "file:///etc/passwd"}).status_code == 400
    assert client.post("/peers/register", json=body).status_code == 200


def test_webhooks_must_be_web_addresses(client, monkeypatch):
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    assert client.post("/webhooks", json={"url": "http://10.0.0.1/x"}).status_code == 400
    assert client.post("/webhooks", json={"url": "https://soar.example/hook"}).status_code == 200


def test_what_must_not_be_blocked_has_a_warning_and_is_not_in_the_stix_feed(client, runner, monkeypatch):
    monkeypatch.setenv("SWARMSEC_OWN_ADDRESSES", "shop.acme.net, 45.83.0.0/16")
    values = {
        "msg-dns": "[ipv4-addr:value = '8.8.8.8']",
        "msg-own": "[url:value = 'https://www.shop.acme.net/login']",
        "msg-bad": "[domain-name:value = 'c2.evil.net']",
        "msg-revoked": "[domain-name:value = 'c3.evil.net']",
    }
    for message_id, pattern in values.items():
        message = make_test_indicator(pattern, cred_id=f"cred-{message_id}", message_id=message_id)
        _index(message, message.envelope.timestamp)
    monkeypatch.setattr("swarmsec.node.app._REVOKED_CREDENTIALS", {"cred-msg-revoked"})

    warnings = {i["pattern"]: i["warning"] for i in client.get("/feed").json()["ranked_indicators"]}
    assert values["msg-revoked"] not in warnings
    assert "Google Public DNS" in warnings[values["msg-dns"]]
    assert "your own" in warnings[values["msg-own"]]
    assert warnings[values["msg-bad"]] is None
    exported = [o["pattern"] for o in client.get("/feed", params={"format": "stix", "min_score": 0}).json()["objects"]]
    assert exported == [values["msg-bad"]]

    answer = client.get("/query", params={"pattern": values["msg-dns"]}).json()
    with patch("httpx.get", return_value=MagicMock(status_code=200, json=lambda: answer)):
        shown = runner.invoke(cli, ["query", "--pattern", values["msg-dns"]])
    assert "Do not block this" in shown.output


def test_a_pattern_can_not_change_what_the_terminal_shows():
    """Before, the dashboard read "[...]" as its own markup: most patterns were invisible, and
    one with "[/x]" stopped it."""
    patterns = ["[ipv4-addr:value = '45.83.0.1']", "[/red]", "\x1b[2Jclear \u202etxt.exe"]
    items = [{"pattern": p, "local_corroboration_score": 1.0, "downweighted": True} for p in patterns]
    feed = {"ranked_indicators": items, "total_indicators": 3, "total_messages": 3}
    console = Console(width=200, record=True, file=StringIO(), force_terminal=True)
    console.print(generate_dashboard_renderable("http://localhost", feed))
    shown = console.export_text()
    assert shown.count(patterns[0]) == 2 and shown.count("[/red]") == 2
    with patch("httpx.get", return_value=MagicMock(status_code=200, json=lambda: feed)):
        listed = CliRunner().invoke(cli, ["feed"], color=True)
    for output in (shown, listed.output):
        assert "\x1b[2J" not in output and "\u202e" not in output and "clear" in output
