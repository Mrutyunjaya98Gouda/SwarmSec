"""Hash-chained append-only transparency log.

Every credential the registrar issues (and every status update) is
appended to this log. Whoever has read it once notices if the registrar later
removes or changes an entry, see verified_log.py.

Each entry's hash chains to the previous:
    entry_hash = SHA-256(prev_hash_bytes || payload_canonical_bytes)

Storage: JSON-lines file — one JSON object per line. Simple, inspectable,
and enough for one community.
"""

from __future__ import annotations

import base64
import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.registrar.models import TransparencyLogEntry
from swarmsec.registrar.verified_log import GENESIS_HASH, entry_hash


class TransparencyLog:
    """An append-only, hash-chained log of registrar actions.

    Not thread-safe. The registrar appends under a lock.
    """

    def __init__(self, log_path: str | Path | None = None):
        """Initialize the log, optionally loading from a file.

        Args:
            log_path: Path to a JSON-lines file for persistence.
                      If None, the log exists only in memory.
        """
        self._entries: list[TransparencyLogEntry] = []
        self._log_path: Path | None = Path(log_path) if log_path else None

        if self._log_path and self._log_path.exists():
            self._load_from_file()

    def _load_from_file(self) -> None:
        """Load existing entries from the JSON-lines file."""
        with open(self._log_path, "r") as f:
            for line in f:
                line = line.strip()
                if line:
                    entry_dict = json.loads(line)
                    self._entries.append(TransparencyLogEntry(**entry_dict))

    def _persist_entry(self, entry: TransparencyLogEntry) -> None:
        """Append a single entry to the JSON-lines file, or leave the file as it was."""
        if self._log_path:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self._log_path, "ab", buffering=0) as f:
                size = f.seek(0, os.SEEK_END)
                line = (entry.model_dump_json() + "\n").encode("utf-8")
                try:
                    if f.write(line) != len(line):
                        raise OSError(f"Incomplete write to {self._log_path}")
                    os.fsync(f.fileno())
                except OSError:
                    f.truncate(size)
                    raise

    def append(self, payload: dict[str, Any]) -> TransparencyLogEntry:
        """Append a new entry to the log.

        The payload is canonicalized per RFC 8785 before hashing.

        Args:
            payload: A dict (typically a credential or status update's
                     signable fields) to log.

        Returns:
            The new TransparencyLogEntry with its computed hash.
        """
        index = len(self._entries)
        prev_hash = (
            self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        )

        payload_canonical = canonicalize(payload)
        payload_b64 = base64.b64encode(payload_canonical).decode("ascii")

        entry = TransparencyLogEntry(
            index=index,
            payload_canonical=payload_b64,
            prev_hash=prev_hash,
            entry_hash=entry_hash(prev_hash, payload_canonical),
        )

        self.add([entry])
        return entry

    def load(self) -> list[TransparencyLogEntry]:
        return list(self._entries)

    def add(self, entries: Sequence[TransparencyLogEntry]) -> None:
        """Add entries that were already checked, such as those of another machine's log."""
        for entry in entries:
            # On disk first: an entry that was not saved must not be handed out or built on.
            self._persist_entry(entry)
            self._entries.append(entry)

    def __len__(self) -> int:
        return len(self._entries)
