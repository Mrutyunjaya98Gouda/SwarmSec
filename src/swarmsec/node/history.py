"""Fetches the messages that this node missed from its peers."""

import json
import logging
import time
from collections.abc import Awaitable, Callable, Container

import httpx

from swarmsec.node.models import SwarmSecMessage

logger = logging.getLogger(__name__)

#: How many messages one request may ask for. The IDs fit in the limit for request bodies.
MAX_FETCH = 500
MAX_ID_LENGTH = 100  # ours have 68 characters
MAX_IDS = 100_000
MAX_ANSWER_BYTES = 32 * 1024 * 1024
RETRY_REFUSED_SECONDS = 3600


async def _request(client: httpx.AsyncClient, method: str, url: str, **kwargs):
    """Like client.request(...).json(), but a peer can't fill our memory."""
    async with client.stream(method, url, **kwargs) as answer:
        answer.raise_for_status()
        body = bytearray()
        async for chunk in answer.aiter_bytes():
            body += chunk
            if len(body) > MAX_ANSWER_BYTES:
                raise ValueError("the answer is too long")
    return json.loads(body)


class HistorySync:
    def __init__(self, known: Container[str], offer: Callable[[SwarmSecMessage], Awaitable[bool]]):
        """`offer` checks a message, and returns False if it is not valid."""
        self._known = known
        self._offer = offer
        self._refused: dict[str, float] = {}

    async def fetch_from(self, client: httpx.AsyncClient, peer: str) -> int:
        """Get what this peer has and we don't. Returns how many messages were new."""
        now = time.monotonic()
        self._refused = {m: t for m, t in self._refused.items() if now - t < RETRY_REFUSED_SECONDS}
        if len(self._refused) > 5 * MAX_IDS:
            self._refused.clear()
        ids = await _request(client, "GET", f"{peer}/messages/ids")
        ids = [i for i in ids[:MAX_IDS] if isinstance(i, str) and len(i) <= MAX_ID_LENGTH]
        missing = [i for i in ids if i not in self._known and i not in self._refused]
        added = refused = 0
        for start in range(0, len(missing), MAX_FETCH):
            wanted = missing[start : start + MAX_FETCH]
            answer = await _request(client, "POST", f"{peer}/messages/fetch", json={"ids": wanted})
            for raw in answer[:MAX_FETCH]:
                try:
                    message = SwarmSecMessage(**raw)
                    if message.envelope.message_id in self._known:
                        continue
                    valid = await self._offer(message)
                except (AttributeError, TypeError, ValueError):
                    valid = False
                added += valid
                refused += not valid
            # Also those that the peer listed and did not send.
            self._refused.update({i: now for i in wanted if i not in self._known})
        if refused:
            logger.warning("Refused messages from a peer's history", extra={"peer": peer, "count": refused})
        return added
