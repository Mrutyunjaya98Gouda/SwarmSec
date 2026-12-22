"""SwarmSec Node Daemon (FastAPI).

Peers use the gossip endpoints, where every message carries its own proof. The
other endpoints belong to the node's operator and need the operator token.
"""

import asyncio
import base64
import logging
import os
from contextlib import asynccontextmanager
from uuid import uuid4

import httpx
from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import load_private_key, serialize_public_key, sign
from swarmsec.node.access import (
    load_or_create_token,
    require_operator,
    require_operator_ws,
    token_path,
)
from swarmsec.node.feedback_graph import build_endorsement_graph, get_feedback_weight
from swarmsec.node.models import (
    SignableEnvelopeFields,
    StixIndicator,
    StixOpinion,
    SwarmSecMessage,
    TLPMarking,
)
from swarmsec.node.scoring import HIGH_PRIORITY_THRESHOLD, compute_corroboration_score
from swarmsec.node.store import NodeStore
from swarmsec.node.verify import MessageVerifier
from swarmsec.registrar.credential import is_credential_expired, verify_status_update
from swarmsec.registrar.models import Credential, CredentialStatusUpdate
from swarmsec.settings import ConfigurationError, require_safe_url, tls_client_kwargs

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MAX_PEERS = 64
MAX_WEBHOOKS = 16
REVOCATION_POLL_SECONDS = 60

# State. The store holds the durable copy.
_PEERS: list[str] = []
_MESSAGES: dict[str, SwarmSecMessage] = {}
_OBJECT_IDS: set[str] = set()  # every message ID and STIX object ID in use
_FIRST_SEEN: dict[str, str] = {}  # message_id -> when this node received it
_INDICATORS: dict[str, list[str]] = {}  # indicator pattern -> message_ids
_FEEDBACKS: dict[str, list[str]] = {}  # indicator_id -> message_ids
_REVOKED_CREDENTIALS: set[str] = set()
_SEQ_NUMS: dict[str, int] = {}  # credential_id -> highest sequence number seen
_WS_CONNECTIONS: set[WebSocket] = set()
_WEBHOOKS: set[str] = set()
_VERIFIER: MessageVerifier | None = None
_STORE: NodeStore | None = None
_TASKS: set[asyncio.Task] = set()


def _in_background(coroutine) -> None:
    # asyncio keeps only weak references to tasks, so hold on to them here.
    task = asyncio.create_task(coroutine)
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)


def _index(message: SwarmSecMessage, first_seen: str) -> set[str]:
    """Add a message to the in-memory state. Returns the patterns whose score may change."""
    mid = message.envelope.message_id
    cred = message.envelope.credential_id
    _MESSAGES[mid] = message
    _OBJECT_IDS.update((mid, message.payload.id))
    _FIRST_SEEN[mid] = first_seen
    _SEQ_NUMS[cred] = max(_SEQ_NUMS.get(cred, 0), message.envelope.sequence_number)

    if message.payload.type == "indicator":
        _INDICATORS.setdefault(message.payload.pattern, []).append(mid)
        return {message.payload.pattern}

    targets = set(message.payload.object_refs)
    for target in targets:
        _FEEDBACKS.setdefault(target, []).append(mid)
    return {
        pattern
        for pattern, mids in _INDICATORS.items()
        if any(m in targets or _MESSAGES[m].payload.id in targets for m in mids if m in _MESSAGES)
    }


def _reuses_an_id(message: SwarmSecMessage) -> bool:
    """Opinions name a report by its ID. A second report with that ID would inherit them."""
    return bool(_OBJECT_IDS & {message.envelope.message_id, message.payload.id})


def _accept(message: SwarmSecMessage) -> set[str]:
    # Saved before it is used, so a crash cannot lose a message that was scored.
    return _index(message, _STORE.add_message(message))


def _announce(message: SwarmSecMessage, patterns: set[str]) -> None:
    for pattern in patterns:
        _in_background(_check_and_fire_webhooks(pattern))
    _in_background(_gossip_to_peers(message))
    _in_background(_broadcast_feed_update())


def _apply_revocation(update: CredentialStatusUpdate) -> bool:
    """Record a signed revocation. Returns False if it is not valid."""
    if update.new_status != "revoked" or not verify_status_update(
        update, _VERIFIER.registrar_pubkeys
    ):
        return False
    _STORE.add_revocation(update)
    _REVOKED_CREDENTIALS.add(update.credential_id)
    _VERIFIER.credential_cache.pop(update.credential_id, None)
    return True


async def _sync_revocations() -> None:
    """Ask the registrar for revocations, in case a gossip message was missed."""
    try:
        async with httpx.AsyncClient(**tls_client_kwargs(), timeout=10.0) as client:
            resp = await client.get(f"{_VERIFIER.registrar_url}/revocations")
        resp.raise_for_status()
        for raw in resp.json():
            if raw["credential_id"] not in _REVOKED_CREDENTIALS:
                _apply_revocation(CredentialStatusUpdate(**raw))
    except Exception as e:
        logger.warning(f"Could not read revocations from the registrar: {e}")


async def _poll_revocations() -> None:
    while True:
        await asyncio.sleep(REVOCATION_POLL_SECONDS)
        await _sync_revocations()


async def _sync_history(client: httpx.AsyncClient, peer: str) -> None:
    resp = await client.get(f"{peer}/messages")
    resp.raise_for_status()
    refused = 0
    for raw in resp.json():
        try:
            message = SwarmSecMessage(**raw)
        except ValueError:
            refused += 1
            continue
        if message.envelope.message_id in _MESSAGES:
            continue
        # Old messages arrive together, so the live rate limit does not apply.
        valid, _ = await _VERIFIER.verify(message, live=False)
        if valid and not _reuses_an_id(message):
            _accept(message)
        else:
            refused += 1
    if refused:
        logger.warning(f"Refused {refused} messages from the history of {peer}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _VERIFIER, _STORE

    configured = [p.strip() for p in os.environ.get("PEERS", "").split(",") if p.strip()]
    _PEERS[:] = [require_safe_url(p, "PEERS") for p in configured]
    _VERIFIER = MessageVerifier(os.environ.get("REGISTRAR_URL", "https://registrar:8000"))
    _STORE = NodeStore()
    load_or_create_token()
    if not os.environ.get("SWARMSEC_NODE_TOKEN"):
        logger.info(f"Operator token: {os.path.abspath(token_path())}")

    for state in (_MESSAGES, _OBJECT_IDS, _FIRST_SEEN, _INDICATORS, _FEEDBACKS, _SEQ_NUMS):
        state.clear()
    for message, first_seen in _STORE.load_messages():
        _index(message, first_seen)
    _REVOKED_CREDENTIALS.clear()
    _REVOKED_CREDENTIALS.update(_STORE.load_revocations())
    logger.info(f"Node started with {len(_MESSAGES)} messages. Peers: {_PEERS}")

    await _sync_revocations()
    announce_url = os.environ.get("ANNOUNCE_URL", "").strip()
    async with httpx.AsyncClient(**tls_client_kwargs(), timeout=5.0) as client:
        for peer in list(_PEERS):
            try:
                if announce_url:
                    await client.post(f"{peer}/peers/register", json={"peer_url": announce_url})
                await _sync_history(client, peer)
            except Exception as e:
                logger.warning(f"Could not sync with {peer}: {e}")

    poll = asyncio.create_task(_poll_revocations())
    yield
    poll.cancel()


# No CORS headers: browsers must not reach a node from another site.
app = FastAPI(title="SwarmSec Node", lifespan=lifespan)
operator = [Depends(require_operator)]


class PeerRegisterRequest(BaseModel):
    peer_url: str = Field(max_length=2048)


@app.post("/peers/register")
def register_peer(req: PeerRegisterRequest):
    """Let another node add itself. Off by default, because we send data to every peer."""
    if os.environ.get("SWARMSEC_ACCEPT_PEER_ANNOUNCEMENTS", "").lower() not in ("1", "true", "yes"):
        raise HTTPException(status_code=403, detail="This node does not accept announcements.")
    try:
        peer = require_safe_url(req.peer_url, "peer_url")
    except ConfigurationError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    if peer not in _PEERS:
        if len(_PEERS) >= MAX_PEERS:
            raise HTTPException(status_code=409, detail="This node has reached its peer limit.")
        _PEERS.append(peer)
        logger.info(f"Registered new peer: {peer}. Total: {len(_PEERS)}")
    return {"status": "ok"}


@app.get("/messages")
def get_all_messages():
    """Return all gossiped messages held by this node for full history sync."""
    return [m.model_dump(mode="json") for m in list(_MESSAGES.values())]


async def _send_to_peers(path: str, body: dict) -> None:
    async with httpx.AsyncClient(**tls_client_kwargs(), timeout=2.0) as client:

        async def send(peer: str) -> None:
            try:
                await client.post(f"{peer}{path}", json=body)
            except Exception as e:
                logger.warning(f"Failed to send to {peer}: {e}")

        await asyncio.gather(*(send(peer) for peer in list(_PEERS)))


async def _gossip_to_peers(message: SwarmSecMessage) -> None:
    await _send_to_peers("/gossip", message.model_dump(mode="json"))


@app.post("/gossip")
async def receive_gossip(message: SwarmSecMessage):
    """Receive a message from the P2P network."""
    if message.envelope.message_id in _MESSAGES:
        return {"status": "already_seen"}
    if message.envelope.sequence_number <= 0:
        raise HTTPException(status_code=400, detail="Rejected: invalid sequence number")
    if message.envelope.credential_id in _REVOKED_CREDENTIALS:
        raise HTTPException(status_code=400, detail="Rejected: Credential revoked")

    is_valid, reason = await _VERIFIER.verify(message)
    if not is_valid:
        logger.warning(f"Message rejected: {reason}")
        raise HTTPException(status_code=400, detail=f"Rejected: {reason}")
    if message.envelope.message_id in _MESSAGES:  # another copy arrived meanwhile
        return {"status": "already_seen"}
    if _reuses_an_id(message):
        logger.warning(f"Message rejected: {message.payload.id} is already in use")
        raise HTTPException(status_code=400, detail="Rejected: ID already in use")

    _announce(message, _accept(message))
    return {"status": "accepted"}


@app.post("/gossip/revocation")
async def receive_revocation(update: CredentialStatusUpdate):
    """Receive a credential revocation status update and gossip it."""
    if update.credential_id in _REVOKED_CREDENTIALS:
        return {"status": "already_revoked"}
    if not _VERIFIER.registrar_pubkeys:
        await asyncio.to_thread(_VERIFIER._fetch_registrar_pubkeys)
        if not _VERIFIER.registrar_pubkeys:
            raise HTTPException(status_code=503, detail="Registrar public keys unavailable")
    if not _apply_revocation(update):
        logger.warning(f"Rejected invalid revocation update for {update.credential_id}")
        raise HTTPException(status_code=400, detail="Invalid revocation")
    _in_background(_send_to_peers("/gossip/revocation", update.model_dump(mode="json")))
    return {"status": "revoked_locally"}


class PublishRequest(BaseModel):
    """Local request to publish a new indicator."""

    pattern: str = Field(min_length=1, max_length=4096)


class PublishFeedbackRequest(BaseModel):
    """Local request to publish feedback (Opinion) on an existing indicator."""

    indicator_id: str
    opinion: str = Field(
        default="agree", pattern="^(strongly-agree|agree|neutral|disagree|strongly-disagree)$"
    )


def _sign_as_this_node(payload: StixIndicator | StixOpinion) -> SwarmSecMessage:
    """Sign with the node's own key. The key never travels in a request."""
    key_file = os.environ.get("SWARMSEC_NODE_KEY_FILE", "")
    credential_file = os.environ.get("SWARMSEC_NODE_CREDENTIAL_FILE", "")
    if not key_file or not credential_file:
        raise HTTPException(
            status_code=503,
            detail="Set SWARMSEC_NODE_KEY_FILE and SWARMSEC_NODE_CREDENTIAL_FILE to publish.",
        )
    try:
        key = load_private_key(key_file)
        with open(credential_file, encoding="utf-8") as f:
            credential = Credential.model_validate_json(f.read())
    except (OSError, ValueError) as e:
        logger.error(f"Cannot load the node identity: {e}")
        raise HTTPException(status_code=503, detail="The node identity cannot be loaded.") from e

    # Peers would refuse these messages, so do not report them as published.
    public_key = base64.b64encode(serialize_public_key(key.public_key())).decode("ascii")
    if public_key != credential.pseudonym_public_key:
        raise HTTPException(status_code=503, detail="The node's key does not match its credential.")
    if credential.credential_id in _REVOKED_CREDENTIALS or is_credential_expired(credential):
        raise HTTPException(
            status_code=409, detail="The node's credential is revoked or expired. Register again."
        )

    message = SwarmSecMessage(
        envelope=SignableEnvelopeFields(
            credential_id=credential.credential_id,
            sequence_number=_SEQ_NUMS.get(credential.credential_id, 0) + 1,
            payload_hash="",
        ),
        payload=payload,
    )
    message.envelope.payload_hash = message.compute_payload_hash()
    signature = sign(key, canonicalize(message.envelope.model_dump_for_signature()))
    message.signature = base64.b64encode(signature).decode("ascii")
    return message


@app.post("/publish", dependencies=operator)
async def publish_local(req: PublishRequest):
    """Originate a new message from this node."""
    message = _sign_as_this_node(
        StixIndicator(pattern=req.pattern, object_marking_refs=[TLPMarking.GREEN])
    )
    _announce(message, _accept(message))
    return {
        "status": "published",
        "message_id": message.envelope.message_id,
        "indicator_id": message.payload.id,
    }


@app.post("/feedback", dependencies=operator)
async def publish_feedback(req: PublishFeedbackRequest):
    """Originate a new feedback (Opinion) message from this node."""
    message = _sign_as_this_node(
        StixOpinion(
            opinion=req.opinion,
            object_refs=[req.indicator_id],
            object_marking_refs=[TLPMarking.GREEN],
        )
    )
    _announce(message, _accept(message))
    return {"status": "feedback_published", "message_id": message.envelope.message_id}


@app.get("/health")
def health():
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/query", dependencies=operator)
def query_indicator(pattern: str):
    """Query the local node for an indicator."""
    
    if pattern not in _INDICATORS:
        raise HTTPException(status_code=404, detail="Indicator not found")
        
    message_ids = _INDICATORS[pattern]
    messages = [_MESSAGES[mid] for mid in message_ids if mid in _MESSAGES]
    
    # Collect feedback (Opinion messages) targeting any indicator in these messages
    feedback_messages = []
    for msg in messages:
        for tid in (msg.payload.id, msg.envelope.message_id):
            if tid in _FEEDBACKS:
                for fb_mid in _FEEDBACKS[tid]:
                    if fb_mid in _MESSAGES and _MESSAGES[fb_mid] not in feedback_messages:
                        feedback_messages.append(_MESSAGES[fb_mid])
    
    result = compute_corroboration_score(
        messages,
        feedbacks=feedback_messages if feedback_messages else None,
        all_messages=_MESSAGES if feedback_messages else None,
        revoked_credentials=_REVOKED_CREDENTIALS,
        first_seen=_FIRST_SEEN,
    )
    
    # Add sources for reference
    result["sources"] = message_ids
    result["pattern"] = pattern
    result["advisory_disclaimer"] = (
        "ADVISORY ONLY: SwarmSec computes local corroboration scores and trust rankings. "
        "This is NOT an automated block/allow decision; a human analyst must make that call."
    )
    return result


@app.get("/feed", dependencies=operator)
def get_feed(format: str = "json"):
    """Retrieve all indicators ranked by local corroboration score."""
    if format.lower() == "stix":
        return {
            "type": "bundle",
            "id": f"bundle--{uuid4()}",
            "objects": [msg.payload.model_dump() for msg in _MESSAGES.values()]
        }
        

    items = []
    for pattern, message_ids in _INDICATORS.items():
        messages = [_MESSAGES[mid] for mid in message_ids if mid in _MESSAGES]
        if not messages:
            continue

        feedback_messages = []
        for msg in messages:
            for tid in (msg.payload.id, msg.envelope.message_id):
                if tid in _FEEDBACKS:
                    for fb_mid in _FEEDBACKS[tid]:
                        if fb_mid in _MESSAGES and _MESSAGES[fb_mid] not in feedback_messages:
                            feedback_messages.append(_MESSAGES[fb_mid])

        score_data = compute_corroboration_score(
            messages,
            feedbacks=feedback_messages if feedback_messages else None,
            all_messages=_MESSAGES if feedback_messages else None,
            revoked_credentials=_REVOKED_CREDENTIALS,
            first_seen=_FIRST_SEEN,
        )

        first_msg = min(messages, key=lambda m: m.envelope.timestamp)
        latest_msg = max(messages, key=lambda m: m.envelope.timestamp)

        # Build accurate incremental score progression timeline
        all_events = []
        for m in messages:
            all_events.append({"time": m.envelope.timestamp, "type": "report", "peer": m.envelope.credential_id, "msg": m})
        for fb in feedback_messages:
            all_events.append({"time": fb.envelope.timestamp, "type": "feedback", "peer": fb.envelope.credential_id, "msg": fb})

        all_events.sort(key=lambda x: x["time"])

        timeline = []
        seen_reports = []
        seen_feedbacks = []
        for ev in all_events:
            if ev["type"] == "report":
                seen_reports.append(ev["msg"])
            else:
                seen_feedbacks.append(ev["msg"])
            step_score = (
                compute_corroboration_score(
                    seen_reports,
                    feedbacks=seen_feedbacks if seen_feedbacks else None,
                    all_messages=_MESSAGES if seen_feedbacks else None,
                    revoked_credentials=_REVOKED_CREDENTIALS,
                    first_seen=_FIRST_SEEN,
                )["local_corroboration_score"]
                if seen_reports
                else 0.0
            )
            timeline.append({
                "time": ev["time"],
                "type": ev["type"],
                "peer": ev["peer"],
                "score": step_score,
            })

        item = {
            "pattern": pattern,
            "local_corroboration_score": score_data["local_corroboration_score"],
            "status": score_data["status"],
            "independent_sources": score_data["independent_sources"],
            "flags": score_data["flags"],
            "downweighted": "feedback_downweighted" in score_data["flags"],
            "reports_count": len(messages),
            "feedback_count": len(feedback_messages),
            "first_seen": first_msg.envelope.timestamp,
            "last_seen": latest_msg.envelope.timestamp,
            "sources": message_ids,
            "indicator_ids": [m.payload.id for m in messages],
            "identities": list(set([m.envelope.credential_id for m in messages])),
            "timeline": timeline,
        }
        items.append(item)

    # Sort descending by score, then latest_seen
    items.sort(key=lambda x: (x["local_corroboration_score"], x["last_seen"]), reverse=True)

    return {
        "ranked_indicators": items,
        "total_indicators": len(items),
        "total_messages": len(_MESSAGES),
        "advisory_disclaimer": (
            "ADVISORY ONLY: SwarmSec computes local corroboration scores and trust rankings. "
            "This is NOT an automated block/allow decision; a human analyst must make that call."
        ),
    }

async def _broadcast_feed_update():
    if not _WS_CONNECTIONS:
        return
    try:
        feed_data = get_feed("json")
    except Exception as e:
        logger.error(f"Error generating feed for broadcast: {e}")
        return
        
    dead_connections = set()
    for ws in list(_WS_CONNECTIONS):
        try:
            await ws.send_json(feed_data)
        except Exception:
            dead_connections.add(ws)
    _WS_CONNECTIONS.difference_update(dead_connections)

@app.websocket("/feed/stream", dependencies=[Depends(require_operator_ws)])
async def websocket_feed_stream(websocket: WebSocket):
    await websocket.accept()
    _WS_CONNECTIONS.add(websocket)
    try:
        await websocket.send_json(get_feed("json"))
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        _WS_CONNECTIONS.discard(websocket)

async def _check_and_fire_webhooks(pattern: str):
    """Evaluate the current score of an indicator and fire webhooks if threshold met."""
    if not _WEBHOOKS:
        return

    data = get_feed(format="json").get("ranked_indicators", [])
    for ind in data:
        if ind["pattern"] == pattern:
            if ind["local_corroboration_score"] >= HIGH_PRIORITY_THRESHOLD:
                async with httpx.AsyncClient(verify=tls_client_kwargs()["verify"]) as client:
                    for url in list(_WEBHOOKS):
                        try:
                            await client.post(
                                url, 
                                json={
                                    "alert": "HIGH_TRUST_INDICATOR", 
                                    "data": ind,
                                    "advisory_disclaimer": (
                                        "ADVISORY ONLY: SwarmSec computes local corroboration scores and trust rankings. "
                                        "This output is NOT an automated block/allow decision; a human analyst must review context and make the operational mitigation call."
                                    ),
                                }, 
                                timeout=5.0
                            )
                        except Exception as e:
                            logger.error(f"Failed to post webhook to {url}: {e}")
            break

class WebhookRequest(BaseModel):
    url: str = Field(max_length=2048)


@app.post("/webhooks", dependencies=operator)
def register_webhook(req: WebhookRequest):
    """Register a webhook URL for SOAR integration."""
    try:
        url = require_safe_url(req.url, "url")
    except ConfigurationError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    if url not in _WEBHOOKS and len(_WEBHOOKS) >= MAX_WEBHOOKS:
        raise HTTPException(status_code=409, detail="This node has reached its webhook limit.")
    _WEBHOOKS.add(url)
    return {"status": "registered", "url": url}

@app.get("/analytics/peers", dependencies=operator)
def get_peer_analytics():
    """Generate a reputation scorecard for all known peers based on the local graph."""
    peers = {}

    data = get_feed(format="json").get("ranked_indicators", [])
    for ind in data:
        is_high_trust = ind["local_corroboration_score"] >= HIGH_PRIORITY_THRESHOLD
        is_flagged = ind["downweighted"]

        for peer in ind.get("identities", []):
            if peer not in peers:
                peers[peer] = {"reports": 0, "high_trust_contributions": 0, "flagged_contributions": 0}

            peers[peer]["reports"] += 1
            if is_high_trust:
                peers[peer]["high_trust_contributions"] += 1
            if is_flagged:
                peers[peer]["flagged_contributions"] += 1

    # Also include peers who only contributed feedback opinions
    for msg in _MESSAGES.values():
        if msg.payload.type == "opinion":
            cred = msg.envelope.credential_id
            if cred not in peers:
                peers[cred] = {"reports": 0, "high_trust_contributions": 0, "flagged_contributions": 0}

    # Calculate an informal local reputation score (not used for consensus, just UI)
    for stats in peers.values():
        score = 100
        if stats["reports"] > 0:
            score += (stats["high_trust_contributions"] * 10)
            score -= (stats["flagged_contributions"] * 50)
        stats["reputation_score"] = max(0, min(100, score)) if stats["reports"] == 0 else max(0, min(100, score))

    return peers


@app.get("/analytics/topology", dependencies=operator)
def get_topology_graph():
    """Return the P2P sighting & endorsement graph for interactive D3 visualization."""
    graph, totals = build_endorsement_graph(_MESSAGES)
    feed = get_feed(format="json").get("ranked_indicators", [])
    peer_stats = get_peer_analytics()

    endorsement_edges = []
    for giver, targets in graph.items():
        for target, count in targets.items():
            weight = get_feedback_weight(giver, target, graph, totals)
            endorsement_edges.append({
                "source": giver,
                "target": target,
                "count": count,
                "weight": weight,
                "downweighted": weight < 1.0,
            })

    sighting_edges = []
    for ind in feed:
        pat = ind["pattern"]
        report_counts: dict[str, int] = {}
        for mid in ind.get("sources", []):
            msg = _MESSAGES.get(mid)
            if msg:
                cred = msg.envelope.credential_id
                report_counts[cred] = report_counts.get(cred, 0) + 1
        for cred, cnt in report_counts.items():
            sighting_edges.append({
                "source": cred,
                "target": f"ind::{pat}",
                "pattern": pat,
                "count": cnt,
                "downweighted": ind["downweighted"],
            })

    return {
        "peers": peer_stats,
        "indicators": feed,
        "sighting_edges": sighting_edges,
        "endorsement_edges": endorsement_edges,
        "configured_peers": list(_PEERS),
    }

