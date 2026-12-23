"""Durable node state: accepted messages, when they arrived, and revocations."""

import json
import logging
import os
import sqlite3
from collections.abc import Sequence
from contextlib import closing

from swarmsec.crypto.timeutil import utc_now_iso
from swarmsec.node.models import SwarmSecMessage
from swarmsec.registrar.models import CredentialStatusUpdate, TransparencyLogEntry

logger = logging.getLogger(__name__)


def state_db_path() -> str:
    """Each node on a machine needs its own file. Set SWARMSEC_NODE_STATE_DB."""
    return os.environ.get("SWARMSEC_NODE_STATE_DB", "swarmsec_node_state.db")


class NodeStore:
    def __init__(self, path: str | None = None):
        self._path = path or state_db_path()
        self.directory = os.path.dirname(os.path.abspath(self._path))
        with closing(self._connect()) as conn, conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS messages ("
                "message_id TEXT PRIMARY KEY, first_seen TEXT NOT NULL, body TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS revocations ("
                "credential_id TEXT PRIMARY KEY, body TEXT NOT NULL)"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS registrar_log ("
                "position INTEGER PRIMARY KEY, entry TEXT NOT NULL)"
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=10)

    def add_message(self, message: SwarmSecMessage) -> str:
        """Save a message and return when this node first saw it."""
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT OR IGNORE INTO messages VALUES (?, ?, ?)",
                (message.envelope.message_id, utc_now_iso(), message.model_dump_json()),
            )
            row = conn.execute(
                "SELECT first_seen FROM messages WHERE message_id = ?",
                (message.envelope.message_id,),
            ).fetchone()
        return row[0]

    def remove_message(self, message_id: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM messages WHERE message_id = ?", (message_id,))

    def load_messages(self) -> list[tuple[SwarmSecMessage, str]]:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT body, first_seen FROM messages ORDER BY rowid").fetchall()
        messages = []
        for body, seen in rows:
            try:
                raw = json.loads(body)
                raw["envelope"].setdefault("schema_version", 1)  # stored before version 2
                messages.append((SwarmSecMessage.model_validate(raw), seen))
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                # One bad row must not keep the node from starting.
                logger.error("Skipped a stored message that is not valid: %s", e)
        return messages

    def add_revocation(self, update: CredentialStatusUpdate) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT OR IGNORE INTO revocations VALUES (?, ?)",
                (update.credential_id, json.dumps(update.model_dump(mode="json"))),
            )

    def load_revocations(self) -> list[str]:
        with closing(self._connect()) as conn:
            return [r[0] for r in conn.execute("SELECT credential_id FROM revocations")]


class StoredRegistrarLog:
    """The node's own copy of the registrar's log. With it, the node works while that is down."""

    def __init__(self, store: NodeStore):
        self._store = store

    def load(self) -> list[TransparencyLogEntry]:
        with closing(self._store._connect()) as conn:
            rows = conn.execute("SELECT entry FROM registrar_log ORDER BY position").fetchall()
        return [TransparencyLogEntry.model_validate_json(row[0]) for row in rows]

    def add(self, entries: Sequence[TransparencyLogEntry]) -> None:
        with closing(self._store._connect()) as conn, conn:
            conn.executemany(
                "INSERT INTO registrar_log VALUES (?, ?)",
                [(entry.index, entry.model_dump_json()) for entry in entries],
            )
