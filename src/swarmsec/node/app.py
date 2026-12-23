"""SwarmSec Node Daemon (FastAPI).

Peers use the gossip endpoints, where every message carries its own proof. The
other endpoints belong to the node's operator and need the operator token.
"""

import asyncio
import base64
import logging
import os
from collections.abc import Awaitable, Callable, Iterable
from contextlib import asynccontextmanager

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field

from swarmsec.crypto.keys import load_private_key, serialize_public_key
from swarmsec.node.access import (
    is_signed_by,
    load_or_create_token,
    require_operator,
    require_operator_ws,
    sign_request,
    token_path,
)
from swarmsec.node.history import MAX_FETCH, HistorySync, PeerError
from swarmsec.node.models import (
    MESSAGE_VERSION,
    SignableEnvelopeFields,
    StixIndicator,
    StixOpinion,
    SwarmSecMessage,
    TLPMarking,
)
from swarmsec.node.ranking import Snapshot
from swarmsec.node.scoring import (
    HIGH_PRIORITY_THRESHOLD,
    MEDIUM_CORROBORATION_THRESHOLD,
)
from swarmsec.node.stix_feed import bundle
from swarmsec.node.store import NodeStore, StoredRegistrarLog
from swarmsec.node.verify import MessageVerifier, pinned_fingerprints
from swarmsec.registrar.credential import is_credential_expired, verify_status_update
from swarmsec.registrar.log_follower import LogFollower
from swarmsec.registrar.models import Credential, CredentialStatusUpdate
from swarmsec.registrar.verified_log import LogError
from swarmsec.service import DiskCheck, LimitRequestSize, configure_logging, refuse_invalid_request
from swarmsec.settings import ConfigurationError, require_safe_url, tls_client_kwargs

logger = logging.getLogger(__name__)

MAX_PEERS = 64
MAX_WEBHOOKS = 16
DEFAULT_POLL_SECONDS = 60
FIRST_SYNC_SECONDS = 10
MAX_REQUEST_BYTES = 64 * 1024
# So that no member can fill the disk or the memory. Messages of this node are always stored.
MAX_MESSAGES = 100_000
MAX_MESSAGES_PER_SENDER = 10_000

# State. The store holds the durable copy.
_PEERS: list[str] = []
_MESSAGES: dict[str, SwarmSecMessage] = {}
_FIRST_SEEN: dict[str, str] = {}  # message_id -> when this node received it
_INDICATORS: dict[str, list[str]] = {}  # indicator pattern -> message_ids
_FEEDBACKS: dict[str, list[str]] = {}  # indicator_id -> message_ids
_REVOKED_CREDENTIALS: set[str] = set()
_SEQ_NUMS: dict[str, int] = {}  # credential_id -> highest sequence number seen
_SENDER_COUNTS: dict[str, int] = {}
_OWN_CREDENTIALS: set[str] = set()
_CHANGES = 0  # goes up when the ranking may change
_FEED: tuple[int, list[dict]] = (-1, [])  # the last ranking, and _CHANGES when it was made
_RANKING = asyncio.Lock()
_BROADCAST_WAITS = False
_WS_CONNECTIONS: set[WebSocket] = set()
_WEBHOOKS: set[str] = set()
_VERIFIER: MessageVerifier | None = None
_STORE: NodeStore | None = None
_DISK: DiskCheck | None = None
_TASKS: set[asyncio.Task] = set()
_REGISTRAR_PROBLEM: str | None = None


def _in_background(coroutine) -> None:
    # asyncio keeps only weak references to tasks, so hold on to them here.
    task = asyncio.create_task(coroutine)
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)


def _changed() -> None:
    global _CHANGES
    _CHANGES += 1


def _index(message: SwarmSecMessage, first_seen: str) -> set[str]:
    """Add a message to the in-memory state. Returns the patterns whose score may change."""
    mid = message.envelope.message_id
    cred = message.envelope.credential_id
    _changed()
    _SENDER_COUNTS[cred] = _SENDER_COUNTS.get(cred, 0) + 1
    _MESSAGES[mid] = message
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


def _unindex(mid: str) -> None:
    _changed()
    message = _MESSAGES.pop(mid)
    _FIRST_SEEN.pop(mid, None)
    cred = message.envelope.credential_id
    _SENDER_COUNTS[cred] -= 1
    if not _SENDER_COUNTS[cred]:
        del _SENDER_COUNTS[cred]
    if message.payload.type == "indicator":
        index, keys = _INDICATORS, {message.payload.pattern}
    else:
        index, keys = _FEEDBACKS, set(message.payload.object_refs)
    for key in keys:
        index[key].remove(mid)
        if not index[key]:
            del index[key]


def _whose_message_to_drop(credential_id: str) -> str | None:
    """When the node is full: a revoked sender, or the one with the most messages, if that has more
    than this sender would have. So a few loud members can't keep the others out."""
    others = _SENDER_COUNTS.keys() - _OWN_CREDENTIALS
    if not others:
        return None
    loudest = max(others, key=lambda c: (c in _REVOKED_CREDENTIALS, _SENDER_COUNTS[c]))
    if loudest in _REVOKED_CREDENTIALS or _SENDER_COUNTS[loudest] > _SENDER_COUNTS.get(credential_id, 0) + 1:
        return loudest
    return None


def _has_room_for(message: SwarmSecMessage) -> bool:
    cred = message.envelope.credential_id
    if _SENDER_COUNTS.get(cred, 0) >= MAX_MESSAGES_PER_SENDER:
        return False
    return len(_MESSAGES) < MAX_MESSAGES or _whose_message_to_drop(cred) is not None


def _accept(message: SwarmSecMessage) -> set[str]:
    if len(_MESSAGES) >= MAX_MESSAGES and (
        loudest := _whose_message_to_drop(message.envelope.credential_id)
    ):
        # Messages are in the order of their arrival, so this is the oldest one.
        oldest = next(i for i, m in _MESSAGES.items() if m.envelope.credential_id == loudest)
        _STORE.remove_message(oldest)
        _unindex(oldest)
    # Saved before it is used, so a crash cannot lose a message that was scored.
    return _index(message, _STORE.add_message(message))


def _announce(message: SwarmSecMessage, patterns: set[str]) -> None:
    for pattern in patterns:
        _in_background(_check_and_fire_webhooks(pattern))
    _in_background(_gossip_to_peers(message))
    _in_background(_broadcast_feed_update())


def _revoked(credentials: Iterable[str]) -> None:
    if not _REVOKED_CREDENTIALS.issuperset(credentials):
        _REVOKED_CREDENTIALS.update(credentials)
        _changed()
        _in_background(_broadcast_feed_update())


def _apply_revocation(update: CredentialStatusUpdate) -> bool:
    """Record a signed revocation. Returns False if it is not valid."""
    view = _VERIFIER.registrar.view
    if update.new_status != "revoked" or not verify_status_update(update, view.public_keys):
        return False
    _STORE.add_revocation(update)
    _revoked({update.credential_id})
    return True


async def _sync_registrar() -> None:
    """Read what is new in the registrar's log: credentials, revocations and key changes."""
    global _REGISTRAR_PROBLEM
    try:
        await asyncio.to_thread(_VERIFIER.registrar.sync)
        _REGISTRAR_PROBLEM = None
    except LogError as e:
        _REGISTRAR_PROBLEM = "registrar-log-not-trustworthy"
        logger.error(f"The registrar's log is not trustworthy: {e} Keeping the last good state.")
    except httpx.HTTPError as e:
        _REGISTRAR_PROBLEM = _REGISTRAR_PROBLEM or "registrar-not-reachable"
        logger.warning(f"Could not read the registrar's log: {e}")
    if _VERIFIER.registrar.view:
        _revoked(_VERIFIER.registrar.view.revocations)


async def _offer_from_history(message: SwarmSecMessage) -> bool:
    # Old messages arrive together, so the live rate limit does not apply.
    valid, _ = await _VERIFIER.verify(message, live=False)
    if not valid or not _has_room_for(message):
        return False
    if message.envelope.message_id not in _MESSAGES:
        _accept(message)
    return True


def _sign_as_member(path: str, body: bytes) -> dict[str, str]:
    key, credential = _own_identity()
    return sign_request(key, credential.credential_id, path, body)


async def _sync_history(history: HistorySync) -> None:
    """Get what this node missed: while it was off, or because of a lost or limited message."""
    if not _PEERS:
        return
    try:
        _own_identity()
    except HTTPException as e:
        logger.warning(f"Peers give their reports only to members. {e.detail}")
        return
    async with httpx.AsyncClient(**tls_client_kwargs(), timeout=10.0) as client:
        for peer in list(_PEERS):
            try:
                added = await history.fetch_from(client, peer)
            except (httpx.HTTPError, PeerError) as e:
                logger.warning(f"Could not get the history of {peer}: {e}")
                continue
            if added:
                logger.info("Got missed messages", extra={"peer": peer, "count": added})
                _in_background(_broadcast_feed_update())


def _poll_seconds() -> float:
    raw = os.environ.get("SWARMSEC_POLL_SECONDS", "").strip()
    try:
        seconds = float(raw or DEFAULT_POLL_SECONDS)
    except ValueError:
        seconds = 0
    if not 1 <= seconds <= 3600:
        raise ConfigurationError(f"SWARMSEC_POLL_SECONDS must be from 1 to 3600, not {raw!r}.")
    return seconds


async def _repeat(work: Callable[[], Awaitable[None]], seconds: float) -> None:
    while True:
        await asyncio.sleep(seconds)
        try:
            await work()
        except Exception:
            logger.exception("The regular update failed. It runs again.")


async def _poll(history: HistorySync, seconds: float) -> None:
    # Apart, so that no peer can delay the news about revoked members.
    await asyncio.gather(
        _repeat(_sync_registrar, seconds), _repeat(lambda: _sync_history(history), seconds)
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _VERIFIER, _STORE, _DISK, _RANKING, _BROADCAST_WAITS
    configure_logging()
    poll_seconds = _poll_seconds()

    configured = [p.strip() for p in os.environ.get("PEERS", "").split(",") if p.strip()]
    _PEERS[:] = [require_safe_url(p, "PEERS") for p in configured]
    _STORE = NodeStore()
    _DISK = DiskCheck(_STORE.directory)
    _VERIFIER = MessageVerifier(
        LogFollower(
            require_safe_url(os.environ.get("REGISTRAR_URL", "https://registrar:8000"), "REGISTRAR_URL"),
            StoredRegistrarLog(_STORE),
            pinned_fingerprints(),
            tls_client_kwargs(),
        )
    )
    load_or_create_token()
    if not os.environ.get("SWARMSEC_NODE_TOKEN"):
        logger.info(f"Operator token: {os.path.abspath(token_path())}")

    for state in (_MESSAGES, _FIRST_SEEN, _INDICATORS, _FEEDBACKS, _SEQ_NUMS, _SENDER_COUNTS, _OWN_CREDENTIALS):
        state.clear()
    try:
        _own_identity()
    except HTTPException:
        logger.info("No identity is set, so this node only receives.")
    for message, first_seen in _STORE.load_messages():
        _index(message, first_seen)
    _REVOKED_CREDENTIALS.clear()
    _REVOKED_CREDENTIALS.update(_STORE.load_revocations())
    _changed()
    _RANKING = asyncio.Lock()
    _BROADCAST_WAITS = False
    logger.info(f"Node started with {len(_MESSAGES)} messages. Peers: {_PEERS}")

    await _sync_registrar()
    announce_url = os.environ.get("ANNOUNCE_URL", "").strip()
    if announce_url:
        await _send_to_peers("/peers/register", {"peer_url": announce_url})
    history = HistorySync(_MESSAGES, _offer_from_history, _sign_as_member)
    first_sync = asyncio.create_task(_sync_history(history))
    # Usually this is done before anyone asks for the feed. A slow peer must not keep the node off.
    await asyncio.wait({first_sync}, timeout=FIRST_SYNC_SECONDS)

    poll = asyncio.create_task(_poll(history, poll_seconds))
    yield
    first_sync.cancel()
    poll.cancel()


# No CORS headers: browsers must not reach a node from another site.
app = FastAPI(title="SwarmSec Node", lifespan=lifespan)
app.add_middleware(LimitRequestSize, limit=MAX_REQUEST_BYTES)
app.add_exception_handler(RequestValidationError, refuse_invalid_request)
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


async def require_member(request: Request) -> None:
    """Reports are for the community, so only its members can read them from a node."""
    credential_id = request.headers.get("x-swarmsec-credential", "")
    credential = await _VERIFIER.credential(credential_id) if credential_id else None
    if (
        credential is None
        or credential_id in _REVOKED_CREDENTIALS
        or is_credential_expired(credential)
        or not is_signed_by(credential, request.headers, request.url.path, await request.body())
    ):
        raise HTTPException(status_code=401, detail="Only members can read the reports of this node.")


member = [Depends(require_member)]


class FetchRequest(BaseModel):
    ids: list[str] = Field(max_length=MAX_FETCH)


@app.get("/messages/ids", dependencies=member)
def get_message_ids() -> list[str]:
    """What this node can give to its peers."""
    # Peers refuse messages of version 1, which stay here only as this node's own history.
    return [i for i, m in list(_MESSAGES.items()) if m.envelope.schema_version == MESSAGE_VERSION]


@app.post("/messages/fetch", dependencies=member)
def fetch_messages(req: FetchRequest):
    """Give a peer the messages that it misses."""
    return [_MESSAGES[i].model_dump(mode="json") for i in req.ids if i in _MESSAGES]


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
    if message.envelope.credential_id in _REVOKED_CREDENTIALS:
        raise HTTPException(status_code=400, detail="Rejected: Credential revoked")

    if not _has_room_for(message):
        raise HTTPException(status_code=507, detail="Rejected: no room for more messages")
    is_valid, reason = await _VERIFIER.verify(message)
    if not is_valid:
        logger.warning(f"Message rejected: {reason}")
        raise HTTPException(status_code=400, detail=f"Rejected: {reason}")
    if message.envelope.message_id in _MESSAGES:  # another copy arrived meanwhile
        return {"status": "already_seen"}

    _announce(message, _accept(message))
    return {"status": "accepted"}


@app.post("/gossip/revocation")
async def receive_revocation(update: CredentialStatusUpdate):
    """Receive a credential revocation status update and gossip it."""
    if update.credential_id in _REVOKED_CREDENTIALS:
        return {"status": "already_revoked"}
    if _VERIFIER.registrar.view is None:
        raise HTTPException(status_code=503, detail="The registrar's log could not be read yet")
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


def _own_identity() -> tuple[Ed25519PrivateKey, Credential]:
    """The node's key and credential. The key never travels in a request."""
    key_file = os.environ.get("SWARMSEC_NODE_KEY_FILE", "")
    credential_file = os.environ.get("SWARMSEC_NODE_CREDENTIAL_FILE", "")
    if not key_file or not credential_file:
        raise HTTPException(
            status_code=503,
            detail="Set SWARMSEC_NODE_KEY_FILE and SWARMSEC_NODE_CREDENTIAL_FILE.",
        )
    try:
        key = load_private_key(key_file)
        with open(credential_file, encoding="utf-8") as f:
            credential = Credential.model_validate_json(f.read())
    except (OSError, ValueError) as e:
        logger.error(f"Cannot load the node identity: {e}")
        raise HTTPException(status_code=503, detail="The node identity cannot be loaded.") from e
    public_key = base64.b64encode(serialize_public_key(key.public_key())).decode("ascii")
    if public_key != credential.pseudonym_public_key:
        raise HTTPException(status_code=503, detail="The node's key does not match its credential.")
    _OWN_CREDENTIALS.add(credential.credential_id)
    return key, credential


def _sign_as_this_node(payload: StixIndicator | StixOpinion) -> SwarmSecMessage:
    key, credential = _own_identity()
    # Peers would refuse these messages, so do not report them as published.
    if credential.credential_id in _REVOKED_CREDENTIALS or is_credential_expired(credential):
        raise HTTPException(
            status_code=409, detail="The node's credential is revoked or expired. Register again."
        )

    return SwarmSecMessage(
        envelope=SignableEnvelopeFields(
            credential_id=credential.credential_id,
            sequence_number=_SEQ_NUMS.get(credential.credential_id, 0) + 1,
            payload_hash="",
        ),
        payload=payload,
    ).seal(key)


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
def health(response: Response):
    """200 if the node can do its work, 503 if somebody has to look at it.

    It works without the registrar for a while, so this alone is only a warning.
    """
    problems = [_REGISTRAR_PROBLEM] if _REGISTRAR_PROBLEM else []
    failed = _REGISTRAR_PROBLEM == "registrar-log-not-trustworthy"
    if _VERIFIER is None or _VERIFIER.registrar.view is None:
        problems.append("registrar-log-never-read")
        failed = True
    if _DISK is None or not _DISK.ok():
        problems.append("storage-not-writable")
        failed = True
    if failed:
        response.status_code = 503
    return {"status": "failed" if failed else "ok", "problems": problems}


def _snapshot() -> Snapshot:
    return Snapshot(
        dict(_MESSAGES), dict(_FIRST_SEEN), dict(_INDICATORS), dict(_FEEDBACKS), frozenset(_REVOKED_CREDENTIALS)
    )


@app.get("/query", dependencies=operator)
async def query_indicator(pattern: str):
    """Query the local node for an indicator."""
    
    if pattern not in _INDICATORS:
        raise HTTPException(status_code=404, detail="Indicator not found")
        
    result = await asyncio.to_thread(_snapshot().query, pattern)
    result["advisory_disclaimer"] = (
        "ADVISORY ONLY: SwarmSec computes local corroboration scores and trust rankings. "
        "This is NOT an automated block/allow decision; a human analyst must make that call."
    )
    return result


async def _ranked_feed() -> list[dict]:
    """The ranking of everything that this node had when it was asked, or newer.

    It takes seconds in a full node. So it runs beside the rest, and one run is for everybody who
    asked before it began.
    """
    global _FEED
    wanted = _CHANGES
    async with _RANKING:
        if _FEED[0] < wanted:
            changes = _CHANGES
            _FEED = changes, await asyncio.to_thread(_snapshot().rank)
        return _FEED[1]


@app.get("/feed", dependencies=operator)
async def get_feed(format: str = "json", min_score: float = MEDIUM_CORROBORATION_THRESHOLD):
    """Retrieve all indicators ranked by local corroboration score.

    The STIX format is for other programs, which read neither a score nor a warning. So it leaves
    out what scores less than `min_score` and what `known_address` warns about.
    """
    feed = await _ranked_feed()
    if format.lower() == "stix":
        return bundle(
            _MESSAGES[mid].payload
            for item in feed
            if item["local_corroboration_score"] >= min_score and not item["warning"]
            for mid in item["sources"]
            if mid in _MESSAGES
        )

    return {
        "ranked_indicators": feed,
        "total_indicators": len(feed),
        "total_messages": len(_MESSAGES),
        "advisory_disclaimer": (
            "ADVISORY ONLY: SwarmSec computes local corroboration scores and trust rankings. "
            "This is NOT an automated block/allow decision; a human analyst must make that call."
        ),
    }


async def _broadcast_feed_update():
    """Send the ranking to everybody who watches it. One run is enough for all changes before it."""
    global _BROADCAST_WAITS
    if not _WS_CONNECTIONS or _BROADCAST_WAITS:
        return
    _BROADCAST_WAITS = True
    async with _RANKING:  # the run that began before this change
        _BROADCAST_WAITS = False
    try:
        feed_data = await get_feed("json")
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
        await websocket.send_json(await get_feed("json"))
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        _WS_CONNECTIONS.discard(websocket)

async def _check_and_fire_webhooks(pattern: str):
    """Evaluate the current score of an indicator and fire webhooks if threshold met."""
    if not _WEBHOOKS:
        return

    for ind in await _ranked_feed():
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
async def get_peer_analytics():
    """Count what each peer reported. These counts are not a score and change no ranking."""
    return await asyncio.to_thread(_snapshot().peers, await _ranked_feed())


@app.get("/analytics/topology", dependencies=operator)
async def get_topology_graph():
    """Return the P2P sighting & endorsement graph for interactive D3 visualization."""
    graph = await asyncio.to_thread(_snapshot().topology, await _ranked_feed())
    return graph | {"configured_peers": list(_PEERS)}
