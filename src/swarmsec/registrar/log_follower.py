"""Follows the registrar's log over HTTP and keeps a copy of it."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Sequence
from typing import Protocol

import httpx
from pydantic import TypeAdapter

from swarmsec.registrar.models import TransparencyLogEntry
from swarmsec.registrar.verified_log import LogError, VerifiedLog, first_keys

logger = logging.getLogger(__name__)

PAGE_SIZE = 1000
MAX_LOOKUPS_PER_MINUTE = 10
MAX_ENTRIES = 200_000  # far above one community, and a limit on what a hostile server can send
_ENTRIES = TypeAdapter(list[TransparencyLogEntry])


class LogCopy(Protocol):
    def load(self) -> list[TransparencyLogEntry]: ...
    def add(self, entries: Sequence[TransparencyLogEntry]) -> None: ...


class LogFollower:
    """`view` is None until the log was read for the first time."""

    def __init__(
        self, url: str, copy: LogCopy, pins: frozenset[str] = frozenset(), tls: dict | None = None
    ):
        self.url = url.rstrip("/")
        self.view: VerifiedLog | None = None
        self._copy = copy
        self._pins = pins
        self._tls = tls or {}
        self._lock = threading.Lock()
        self._lookups: list[float] = []
        stored = copy.load()
        if stored:
            self.view = self._extend(stored)

    def _extend(self, entries: list[TransparencyLogEntry]) -> VerifiedLog:
        if self.view is not None:
            return self.view.extended(entries)
        keys = first_keys(entries)
        if keys is None:
            raise LogError("The log does not name the registrar's keys. Update the registrar.")
        view = VerifiedLog(keys).extended(entries)
        # The pinned keys may have been replaced since, by changes that they signed themselves.
        if self._pins and self._pins not in view.key_history:
            raise LogError("The registrar's keys do not match the pinned fingerprints.")
        return view

    def sync(self) -> bool:
        """Read what is new. Returns whether there was anything.

        Raises httpx.HTTPError if the registrar can't be reached and LogError if its log is not a
        continuation of the one that was read before. The view stays as it is in both cases.
        """
        with self._lock:
            return self._sync()

    def sync_for_unknown(self) -> None:
        """Look whether something unknown is new. Errors are only logged.

        Anyone can send unknown credential IDs, so this asks at most ten times a minute.
        """
        with self._lock:
            now = time.monotonic()
            self._lookups = [t for t in self._lookups if now - t < 60]
            if len(self._lookups) >= MAX_LOOKUPS_PER_MINUTE:
                return
            self._lookups.append(now)
            try:
                self._sync()
            except (httpx.HTTPError, LogError) as e:
                logger.warning("Could not read the registrar's log: %s", e)

    def _sync(self) -> bool:
        known = self.view
        # The last known entry is read again. If it is missing or different, so is the past.
        start = known.size - 1 if known else 0
        entries = self._download(start)
        if known:
            if not entries or entries[0].entry_hash != known.head:
                raise LogError(
                    "The registrar's log no longer contains what it contained before."
                )
            entries = entries[1:]
        if not entries:
            return False
        view = self._extend(entries)
        self._copy.add(entries)
        self.view = view
        return True

    def _download(self, start: int) -> list[TransparencyLogEntry]:
        entries: list[TransparencyLogEntry] = []
        with httpx.Client(**self._tls, timeout=10.0) as client:
            while True:
                reply = client.get(
                    f"{self.url}/log", params={"start": start + len(entries), "limit": PAGE_SIZE}
                )
                reply.raise_for_status()
                try:
                    page = _ENTRIES.validate_json(reply.content)
                except ValueError as e:
                    raise LogError("The registrar's reply is not a log.") from e
                entries += page
                if len(page) < PAGE_SIZE:
                    return entries
                if len(entries) > MAX_ENTRIES:
                    raise LogError("The registrar's log is too long.")
