"""What the registrar's log says, checked entry by entry.

The registrar, the nodes and the desktop app all build their view this way. Every entry must
continue the hash chain and carry two signatures of the registrar keys that were valid at that
point. So a reader does not have to believe the registrar about a single credential, and a
registrar that removes or changes an entry is noticed by everyone who has read it before.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
from collections.abc import Sequence
from typing import Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, Field, ValidationError, field_validator

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import deserialize_public_key
from swarmsec.registrar.credential import has_two_signatures
from swarmsec.registrar.models import Credential, CredentialStatusUpdate, TransparencyLogEntry

GENESIS_HASH = "0" * 64
KEYS_ENTRY = "swarmsec-registrar-keys"


class LogError(ValueError):
    """The log is not a correct continuation of what is known."""


class RegistrarKeys(BaseModel):
    """The registrar's keys from this entry on. Two of the keys valid before must sign it.

    The first such entry has no previous keys. It names the keys that signed everything before it.
    """

    type: Literal["swarmsec-registrar-keys"] = KEYS_ENTRY
    keys: list[str] = Field(min_length=3, max_length=3)  # base64 of the raw 32 bytes
    previous_keys: list[str] | None = None
    changed_at: str
    registrar_signatures: list[str] = Field(default_factory=list)

    @field_validator("keys")
    @classmethod
    def _three_different_keys(cls, keys: list[str]) -> list[str]:
        if len({_decode_key(key) for key in keys}) != 3:
            raise ValueError("three different keys are needed")
        return keys

    def signable_fields(self) -> dict:
        return self.model_dump(mode="json", exclude={"registrar_signatures"})


def _decode_key(key: str) -> bytes:
    raw = base64.b64decode(key, validate=True)
    if len(raw) != 32:
        raise ValueError("a registrar key has 32 bytes")
    return raw


def fingerprints(keys: Sequence[str]) -> frozenset[str]:
    """SHA-256 of each key. Operators compare and pin these."""
    return frozenset(hashlib.sha256(_decode_key(key)).hexdigest() for key in keys)


def entry_hash(prev_hash: str, payload_canonical: bytes) -> str:
    return hashlib.sha256(bytes.fromhex(prev_hash) + payload_canonical).hexdigest()


def read_payload(entry: TransparencyLogEntry) -> dict:
    payload = json.loads(base64.b64decode(entry.payload_canonical, validate=True))
    if not isinstance(payload, dict):
        raise LogError(f"Entry {entry.index} is not an object")
    return payload


def first_keys(entries: Sequence[TransparencyLogEntry]) -> list[str] | None:
    """The keys that were valid at the start of a log, or None if no entry names any."""
    for entry in entries:
        try:
            payload = read_payload(entry)
            if payload.get("type") == KEYS_ENTRY:
                named = RegistrarKeys.model_validate(payload)
                return named.previous_keys or named.keys
        except ValueError as e:
            raise LogError(f"Entry {entry.index} is damaged") from e
    return None


class VerifiedLog:
    def __init__(self, keys: Sequence[str]):
        self.size = 0
        self.head = GENESIS_HASH
        self.keys = list(keys)
        self.names_keys = False
        self.key_history = [fingerprints(keys)]
        self.credentials: dict[str, Credential] = {}
        self.revocations: dict[str, CredentialStatusUpdate] = {}

    @property
    def public_keys(self) -> list[Ed25519PublicKey]:
        return [deserialize_public_key(_decode_key(key)) for key in self.keys]

    def extended(self, entries: Sequence[TransparencyLogEntry]) -> VerifiedLog:
        """Return a new view with these entries added. Raises LogError if any of them is wrong."""
        if not entries:
            return self
        view = copy.copy(self)
        view.key_history = list(self.key_history)
        view.credentials = dict(self.credentials)
        view.revocations = dict(self.revocations)
        for entry in entries:
            try:
                view._add(entry)
            except (ValidationError, binascii.Error, ValueError, RecursionError) as e:
                raise LogError(f"Entry {view.size} is not valid: {_reason(e)}") from e
        return view

    def _add(self, entry: TransparencyLogEntry) -> None:
        payload_bytes = base64.b64decode(entry.payload_canonical, validate=True)
        if entry.index != self.size or entry.prev_hash != self.head:
            raise LogError("it does not follow the entry before it")
        if entry.entry_hash != entry_hash(entry.prev_hash, payload_bytes):
            raise LogError("its content does not match its hash")
        payload = read_payload(entry)
        # One content has one form, so nothing can hide in a second key of the same name.
        if canonicalize(payload) != payload_bytes:
            raise LogError("it is not in canonical form")

        if payload.get("type") == KEYS_ENTRY:
            self._change_keys(RegistrarKeys.model_validate(payload))
        elif "new_status" in payload:
            self._change_status(CredentialStatusUpdate.model_validate(payload))
        else:
            self._add_credential(Credential.model_validate(payload))
        self.size += 1
        self.head = entry.entry_hash

    def _require_signatures(self, document) -> None:
        if not has_two_signatures(document, self.public_keys):
            raise LogError("fewer than two registrar keys signed it")

    def _change_keys(self, change: RegistrarKeys) -> None:
        self._require_signatures(change)
        if not self.names_keys and change.previous_keys is None:
            if change.keys != self.keys:
                raise LogError("it names other keys than those that signed the log")
        else:
            if change.previous_keys != self.keys:
                raise LogError("it replaces keys that were not valid")
            # Two keys stay, so whoever stole one key can't bring in a second one of their own.
            if len(set(change.keys) & set(self.keys)) != 2:
                raise LogError("it must replace exactly one key")
        self.names_keys = True
        self.keys = change.keys
        self.key_history.append(fingerprints(change.keys))

    def _change_status(self, update: CredentialStatusUpdate) -> None:
        self._require_signatures(update)
        if update.credential_id not in self.credentials:
            raise LogError("it is about an unknown credential")
        # Revoking is final. The registrar never issues any other status.
        if update.new_status == "revoked":
            self.revocations.setdefault(update.credential_id, update)

    def _add_credential(self, credential: Credential) -> None:
        self._require_signatures(credential)
        if credential.credential_id in self.credentials:
            raise LogError("it issues a credential a second time")
        self.credentials[credential.credential_id] = credential


def _reason(error: Exception) -> str:
    if isinstance(error, ValidationError):
        return "it has a wrong structure"
    return str(error)
