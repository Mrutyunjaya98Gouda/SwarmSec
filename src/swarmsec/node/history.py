"""Fetches the messages that this node missed from its peers."""

import asyncio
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
#: For everything that one peer sends in one round. A timeout for each read does not stop a peer
#: that sends one byte at a time.
MAX_SECONDS = 60


class PeerError(Exception):
    """A peer's answer can't be used."""


async def _request(client: httpx.AsyncClient, method: str, url: str, **kwargs) -> list:
    """Like client.request(...).json(), but a peer can't fill our memory."""
    async with client.stream(method, url, **kwargs) as answer:
        answer.raise_for_status()
        body = bytearray()
        async for chunk in answer.aiter_bytes():
            body += chunk
            if len(body) > MAX_ANSWER_BYTES:
                raise PeerError("the answer is too long")
    try:
        value = json.loads(body)
    except (ValueError, RecursionError) as e:
        raise PeerError("the answer is not JSON") from e
    if not isinstance(value, list):
        raise PeerError("the answer is not a list")
    return value


class HistorySync:
    def __init__(
        self,
        known: Container[str],
        offer: Callable[[SwarmSecMessage], Awaitable[bool]],
        sign: Callable[[str, bytes], dict[str, str]] = lambda path, body: {},
    ):
        """`offer` checks a message, and returns False if it is not valid. `sign` returns the
        headers that show the peer who asks."""
        self._known = known
        self._offer = offer
        self._sign = sign
        # For each peer, because one that lists a message and does not send it says nothing about
        # the others that have it.
        self._refused: dict[str, dict[str, float]] = {}

    async def fetch_from(self, client: httpx.AsyncClient, peer: str) -> int:
        """Get what this peer has and we don't. Returns how many messages were new.

        Raises httpx.HTTPError or PeerError, whatever the peer does.
        """
        try:
            async with asyncio.timeout(MAX_SECONDS):
                return await self._fetch_from(client, peer)
        except TimeoutError as e:
            raise PeerError("it takes too long") from e

    async def _fetch_from(self, client: httpx.AsyncClient, peer: str) -> int:
        now = time.monotonic()
        refused_before = {
            m: t for m, t in self._refused.get(peer, {}).items() if now - t < RETRY_REFUSED_SECONDS
        }
        if len(refused_before) > MAX_IDS:
            refused_before.clear()
        self._refused[peer] = refused_before
        ids = await _request(
            client, "GET", f"{peer}/messages/ids", headers=self._sign("/messages/ids", b"")
        )
        ids = [i for i in ids[:MAX_IDS] if isinstance(i, str) and len(i) <= MAX_ID_LENGTH]
        missing = [i for i in ids if i not in self._known and i not in refused_before]
        added = refused = 0
        for start in range(0, len(missing), MAX_FETCH):
            wanted = missing[start : start + MAX_FETCH]
            body = json.dumps({"ids": wanted}).encode()
            headers = {"Content-Type": "application/json", **self._sign("/messages/fetch", body)}
            answer = await _request(
                client, "POST", f"{peer}/messages/fetch", content=body, headers=headers
            )
            for raw in answer[:MAX_FETCH]:
                try:
                    message = SwarmSecMessage(**raw)
                    if message.envelope.message_id in self._known:
                        continue
                    valid = await self._offer(message)
                except (AttributeError, TypeError, ValueError, RecursionError):
                    valid = False
                added += valid
                refused += not valid
            # Also those that the peer listed and did not send.
            refused_before.update({i: now for i in wanted if i not in self._known})
        if refused:
            logger.warning("Refused messages from a peer's history", extra={"peer": peer, "count": refused})
        return added
