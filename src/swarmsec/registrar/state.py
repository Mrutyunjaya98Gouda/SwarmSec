"""Everything the registrar keeps on disk: three keys, its log and the private organization list."""

from __future__ import annotations

import base64
import contextlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from swarmsec.crypto.keys import (
    generate_keypair,
    load_private_key,
    save_keypair,
    serialize_public_key,
)
from swarmsec.crypto.timeutil import utc_now_iso
from swarmsec.registrar.credential import sign_document
from swarmsec.registrar.models import TransparencyLogEntry
from swarmsec.registrar.org_store import OrgStore
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.registrar.verified_log import LogError, RegistrarKeys, VerifiedLog, first_keys
from swarmsec.settings import ConfigurationError

try:
    import fcntl
except ImportError:  # Windows has no such lock. The registrar is tested on Linux only.
    fcntl = None


@dataclass(frozen=True)
class RegistrarFiles:
    directory: Path
    keys: tuple[Path, Path, Path]
    log: Path
    organizations: Path

    @classmethod
    def in_directory(cls, directory: str | Path) -> RegistrarFiles:
        d = Path(directory)
        keys = (d / "registrar_1.key", d / "registrar_2.key", d / "registrar_3.key")
        return cls(d, keys, d / "transparency_log.jsonl", d / "org_credentials.json")

    @classmethod
    def from_environment(cls) -> RegistrarFiles:
        files = cls.in_directory(os.environ.get("SWARMSEC_REGISTRAR_KEY_DIR", "").strip() or ".")
        keys = tuple(
            Path(os.environ.get(f"SWARMSEC_REGISTRAR_KEY_FILE_{i}") or default)
            for i, default in enumerate(files.keys, start=1)
        )
        log = Path(os.environ.get("SWARMSEC_LOG_FILE") or files.log)
        return cls(files.directory, keys, log, files.organizations)

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        """Only one process may write. Two would continue the log from the same entry."""
        self.directory.mkdir(parents=True, exist_ok=True)
        with open(self.directory / ".registrar.lock", "w") as f:
            if fcntl:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as e:
                    raise ConfigurationError(
                        f"Another registrar process uses {self.directory}. Stop it first."
                    ) from e
            yield


def _public(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(serialize_public_key(key.public_key())).decode("ascii")


def _next_file(key_file: Path) -> Path:
    return key_file.with_name(key_file.name + ".next")


def _save_key(key: Ed25519PrivateKey, path: Path) -> None:
    save_keypair(key, path.parent, private_name=path.name, public_name=path.name + ".pub")


class RegistrarState:
    """Open this under `files.lock()`."""

    def __init__(self, files: RegistrarFiles, *, lost_key: int | None = None):
        """`lost_key` is the number of a key whose file may be missing, because it gets replaced."""
        self.files = files
        self.keys: dict[int, Ed25519PrivateKey] = {}
        try:
            self.log = TransparencyLog(files.log)
            entries = self.log.load()
            named = first_keys(entries)
        except ValueError as e:
            raise ConfigurationError(f"The transparency log {files.log} is damaged: {e}") from e

        if not entries and not any(path.exists() for path in files.keys):
            for path in files.keys:
                _save_key(generate_keypair()[0], path)
        if named is None:
            named = [_public(self._load_key(number)) for number in (1, 2, 3)]
        try:
            self.view = VerifiedLog(named).extended(entries)
        except LogError as e:
            raise ConfigurationError(f"The transparency log {files.log} is damaged: {e}") from e

        for number, expected in enumerate(self.view.keys, start=1):
            self._finish_rotation(number, expected)
            if number == lost_key and not files.keys[number - 1].exists():
                continue
            self.keys[number] = self._load_key(number)
            if _public(self.keys[number]) != expected:
                raise ConfigurationError(
                    f"{files.keys[number - 1]} is not the key that the log names. "
                    "Restore the key that belongs to this log."
                )
        self.organizations = OrgStore(str(files.organizations))
        if not self.view.names_keys:
            # Readers need this entry to check a log from before version 0.4.
            self.append(RegistrarKeys(keys=self.view.keys, changed_at=utc_now_iso()))

    def _load_key(self, number: int) -> Ed25519PrivateKey:
        path = self.files.keys[number - 1]
        try:
            return load_private_key(path)
        except FileNotFoundError as e:
            raise ConfigurationError(
                f"{path} is missing, but it belongs to this registrar. Restore it from a backup, "
                f"or replace it with: swarmsec registrar rotate-key --number {number}"
            ) from e

    def _finish_rotation(self, number: int, expected: str) -> None:
        """The log decides whether an interrupted rotation happened."""
        path = self.files.keys[number - 1]
        waiting = _next_file(path)
        if not waiting.exists():
            return
        key = load_private_key(waiting)
        if _public(key) == expected:
            _save_key(key, path)
        waiting.unlink()
        waiting.with_name(waiting.name + ".pub").unlink(missing_ok=True)

    def append(self, document) -> TransparencyLogEntry:
        """Sign a document with two of the three keys and write it to the log."""
        sign_document(document, *[self.keys[number] for number in sorted(self.keys)[:2]])
        entry = self.log.append(document.model_dump(mode="json"))
        self.view = self.view.extended([entry])
        return entry

    def rotate_key(self, number: int) -> None:
        """Replace one key. The other two sign the change, so the old key is not needed."""
        path = self.files.keys[number - 1]
        new_key = generate_keypair()[0]
        _save_key(new_key, _next_file(path))
        keys = list(self.view.keys)
        keys[number - 1] = _public(new_key)
        self.keys.pop(number, None)
        self.append(
            RegistrarKeys(keys=keys, previous_keys=self.view.keys, changed_at=utc_now_iso())
        )
        self._finish_rotation(number, keys[number - 1])
        self.keys[number] = new_key
