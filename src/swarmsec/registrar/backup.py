"""Backup and restore of a registrar in one encrypted file."""

from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from swarmsec.registrar.state import RegistrarFiles, RegistrarState
from swarmsec.settings import ConfigurationError

_MAGIC = b"SWARMSEC-REGISTRAR-BACKUP-1\n"
_NAMES = ("registrar_1.key", "registrar_2.key", "registrar_3.key", "transparency_log.jsonl",
          "org_credentials.json")


def _cipher(passphrase: str, salt: bytes) -> AESGCM:
    if len(passphrase) < 12:
        raise ConfigurationError("The passphrase needs at least 12 characters.")
    return AESGCM(Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(passphrase.encode()))


def _write_new(path: Path, content: bytes) -> None:
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())


def _check(contents: dict[str, bytes]) -> RegistrarState:
    """Open a copy the way the registrar would, so that a useless backup is noticed now."""
    if missing := [name for name in _NAMES[:3] if name not in contents]:
        raise ConfigurationError(f"There is no complete registrar here: {missing[0]} is missing.")
    with tempfile.TemporaryDirectory(prefix="swarmsec-check-") as directory:
        for name, content in contents.items():
            _write_new(Path(directory) / name, content)
        return RegistrarState(RegistrarFiles.in_directory(directory))


def create_backup(files: RegistrarFiles, target: Path, passphrase: str) -> RegistrarState:
    """The registrar may keep running. Returns the state that the backup holds."""
    sources = dict(zip(_NAMES, (*files.keys, files.log, files.organizations), strict=True))
    # The log before the organizations. The registrar writes them the other way around, so an
    # organization may be listed with a credential that is not in the log, but not the reverse.
    contents = {name: path.read_bytes() for name, path in sources.items() if path.exists()}
    log = contents.get("transparency_log.jsonl", b"")
    contents["transparency_log.jsonl"] = log[: log.rfind(b"\n") + 1]  # without a half-written entry
    state = _check(contents)

    salt, nonce = os.urandom(16), os.urandom(12)
    plain = json.dumps({n: base64.b64encode(c).decode("ascii") for n, c in contents.items()})
    sealed = _cipher(passphrase, salt).encrypt(nonce, plain.encode(), _MAGIC)
    _write_new(target, _MAGIC + salt + nonce + sealed)
    return state


def restore_backup(source: Path, files: RegistrarFiles, passphrase: str) -> RegistrarState:
    """Restore into a place without a registrar. Nothing is ever overwritten."""
    raw = source.read_bytes()
    if not raw.startswith(_MAGIC):
        raise ConfigurationError(f"{source} is not a registrar backup.")
    body = raw[len(_MAGIC):]
    if len(body) < 16 + 12 + 16:
        raise ConfigurationError(f"{source} is cut off.")
    try:
        plain = _cipher(passphrase, body[:16]).decrypt(body[16:28], body[28:], _MAGIC)
    except InvalidTag as e:
        raise ConfigurationError("Wrong passphrase, or the backup is damaged.") from e
    contents = {n: base64.b64decode(c) for n, c in json.loads(plain).items() if n in _NAMES}
    _check(contents)

    targets = dict(zip(_NAMES, (*files.keys, files.log, files.organizations), strict=True))
    with files.lock():
        for path in targets.values():
            if path.exists():
                raise ConfigurationError(f"{path} already exists. Restore into an empty directory.")
        for name, content in contents.items():
            targets[name].parent.mkdir(parents=True, exist_ok=True)
            _write_new(targets[name], content)
        return RegistrarState(files)
