"""Hash-chained append-only transparency log.

Every credential the registrar issues (and every status update) is
appended to this log. Its purpose: proving the registrar isn't showing
different views to different observers.

Each entry's hash chains to the previous:
    entry_hash = SHA-256(prev_hash_bytes || payload_canonical_bytes)

Storage: JSON-lines file — one JSON object per line. Simple, inspectable,
sufficient for demo scale. See NOTES.md for stated simplification.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.registrar.models import TransparencyLogEntry

# Genesis "previous hash" — 64 hex zeros
GENESIS_PREV_HASH = "0" * 64


class TransparencyLog:
    """An append-only, hash-chained log of registrar actions.

    Thread-safety note: this implementation is not thread-safe. For the
    demo/capstone scope, the registrar runs single-threaded.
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

    @staticmethod
    def _compute_entry_hash(prev_hash: str, payload_canonical: bytes) -> str:
        """Compute SHA-256(prev_hash_bytes || payload_canonical_bytes).

        prev_hash is hex-encoded; we decode it to raw bytes before hashing.
        """
        prev_hash_bytes = bytes.fromhex(prev_hash)
        hasher = hashlib.sha256()
        hasher.update(prev_hash_bytes)
        hasher.update(payload_canonical)
        return hasher.hexdigest()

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
            self._entries[-1].entry_hash if self._entries else GENESIS_PREV_HASH
        )

        payload_canonical = canonicalize(payload)
        payload_b64 = base64.b64encode(payload_canonical).decode("ascii")

        entry_hash = self._compute_entry_hash(prev_hash, payload_canonical)

        entry = TransparencyLogEntry(
            index=index,
            payload_canonical=payload_b64,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        # On disk first: an entry that was not saved must not be handed out or built on.
        self._persist_entry(entry)
        self._entries.append(entry)

        return entry

    def verify_chain(self) -> tuple[bool, str]:
        """Walk the entire log and verify every hash link.

        Returns:
            A tuple (is_valid, message). If invalid, the message describes
            which entry broke the chain.
        """
        if not self._entries:
            return True, "Log is empty — nothing to verify."

        for i, entry in enumerate(self._entries):
            # Check index is sequential
            if entry.index != i:
                return False, f"Entry {i}: expected index {i}, got {entry.index}."

            # Check prev_hash
            expected_prev = (
                self._entries[i - 1].entry_hash if i > 0 else GENESIS_PREV_HASH
            )
            if entry.prev_hash != expected_prev:
                return False, (
                    f"Entry {i}: prev_hash mismatch. "
                    f"Expected {expected_prev}, got {entry.prev_hash}."
                )

            # Recompute entry_hash
            payload_canonical = base64.b64decode(entry.payload_canonical)
            recomputed = self._compute_entry_hash(entry.prev_hash, payload_canonical)
            if entry.entry_hash != recomputed:
                return False, (
                    f"Entry {i}: entry_hash mismatch. "
                    f"Expected {recomputed}, got {entry.entry_hash}."
                )

        return True, f"Log integrity verified — {len(self._entries)} entries."

    def get_entry(self, index: int) -> TransparencyLogEntry | None:
        """Retrieve a specific entry by index."""
        if 0 <= index < len(self._entries):
            return self._entries[index]
        return None

    def get_latest(self) -> TransparencyLogEntry | None:
        """Retrieve the most recent entry."""
        return self._entries[-1] if self._entries else None

    def get_all_entries(self) -> list[TransparencyLogEntry]:
        """Return all entries in the log."""
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    # --- Merkle Audit Proofs ---

    @staticmethod
    def _merkle_hash(left: str, right: str) -> str:
        """Combine two hex hashes into a parent Merkle node hash."""
        hasher = hashlib.sha256()
        hasher.update(bytes.fromhex(left))
        hasher.update(bytes.fromhex(right))
        return hasher.hexdigest()

    def _build_merkle_tree(self) -> list[list[str]]:
        """Builds the full binary Merkle tree of entry hashes.
        
        Returns a list of levels, where level 0 is the leaves.
        """
        if not self._entries:
            return []
            
        leaves = [entry.entry_hash for entry in self._entries]
        tree = [leaves]
        current_level = leaves
        
        while len(current_level) > 1:
            next_level = []
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                if i + 1 < len(current_level):
                    right = current_level[i + 1]
                else:
                    right = left  # Duplicate odd node to balance
                next_level.append(self._merkle_hash(left, right))
            tree.append(next_level)
            current_level = next_level
            
        return tree

    def get_merkle_root(self) -> str | None:
        """Get the cryptographic root of the Merkle tree."""
        tree = self._build_merkle_tree()
        if not tree:
            return None
        return tree[-1][0]

    def get_inclusion_proof(self, index: int) -> dict[str, Any] | None:
        """Generate a Merkle inclusion proof for the entry at the given index.
        
        Returns a dict containing the root, the leaf hash, and the audit path.
        """
        if index < 0 or index >= len(self._entries):
            return None
            
        tree = self._build_merkle_tree()
        audit_path = []
        
        curr_index = index
        for level in tree[:-1]:
            is_right_child = curr_index % 2 == 1
            if is_right_child:
                sibling_hash = level[curr_index - 1]
                direction = "left"
            else:
                if curr_index + 1 < len(level):
                    sibling_hash = level[curr_index + 1]
                else:
                    sibling_hash = level[curr_index]  # Duplicated
                direction = "right"
                
            audit_path.append({"hash": sibling_hash, "direction": direction})
            curr_index = curr_index // 2
            
        return {
            "index": index,
            "leaf_hash": tree[0][index],
            "merkle_root": tree[-1][0],
            "audit_path": audit_path
        }
