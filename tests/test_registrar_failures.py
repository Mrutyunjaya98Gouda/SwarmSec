"""The registrar must not lose, change or invent history when the disk or an operator fails it."""

import base64
import os

import pytest
from fastapi.testclient import TestClient

from swarmsec.crypto.keys import generate_keypair, save_keypair, serialize_public_key
from swarmsec.registrar.allowlist import hash_secret
from swarmsec.registrar.app import app
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.settings import ConfigurationError


@pytest.fixture
def key_dir(tmp_path, monkeypatch):
    directory = tmp_path / "registrar"
    monkeypatch.setenv("SWARMSEC_REGISTRAR_KEY_DIR", str(directory))
    return directory


def register(client, org="org-a"):
    _, public = generate_keypair()
    key = base64.b64encode(serialize_public_key(public)).decode()
    return client.post("/register", json={"org_id": org, "pseudonym_public_key": key})


def test_a_failed_write_leaves_the_log_as_it_was(tmp_path, monkeypatch):
    path = tmp_path / "log.jsonl"
    log = TransparencyLog(path)
    log.append({"n": 1})
    before = path.read_bytes()

    real_fsync = os.fsync

    def disk_full(_fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", disk_full)
    with pytest.raises(OSError):
        log.append({"n": 2})
    monkeypatch.setattr(os, "fsync", real_fsync)

    assert len(log) == 1
    assert path.read_bytes() == before
    log.append({"n": 3})
    assert [e.index for e in TransparencyLog(path).load()] == [0, 1]


@pytest.mark.parametrize("damage", ["edited", "torn"])
def test_the_registrar_refuses_a_damaged_log(key_dir, damage):
    with TestClient(app) as client:
        assert register(client).status_code == 200
        assert register(client, "org-b").status_code == 200
    log = key_dir / "transparency_log.jsonl"
    lines = log.read_text().splitlines(keepends=True)
    log.write_text(lines[1] if damage == "edited" else lines[0] + lines[1][:40])
    with pytest.raises(ConfigurationError), TestClient(app):
        pass


def test_the_registrar_does_not_replace_a_lost_key(key_dir):
    with TestClient(app) as client:
        assert register(client).status_code == 200
    (key_dir / "registrar_2.key").unlink()
    with pytest.raises(ConfigurationError), TestClient(app):
        pass
    assert not (key_dir / "registrar_2.key").exists()


def test_a_private_key_is_never_readable_by_others(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "chmod", lambda *a, **k: None)  # permissions must be right from creation
    private, _ = generate_keypair()
    path, _ = save_keypair(private, tmp_path)
    assert path.stat().st_mode & 0o077 == 0


def test_a_short_write_leaves_the_log_as_it_was(tmp_path, monkeypatch):
    import io

    path = tmp_path / "log.jsonl"
    log = TransparencyLog(path)
    log.append({"n": 1})
    before = path.read_bytes()

    class HalfDisk(io.FileIO):
        def write(self, data):
            return super().write(data[: len(data) // 2])

    monkeypatch.setattr("builtins.open", lambda name, *_, **__: HalfDisk(name, "ab"))
    with pytest.raises(OSError, match="Incomplete"):
        log.append({"n": 2})
    monkeypatch.undo()
    assert path.read_bytes() == before


def test_wrong_requests_change_nothing(key_dir, monkeypatch):
    monkeypatch.delenv("SWARMSEC_DEV_MODE")
    monkeypatch.setenv("SWARMSEC_ORG_SECRETS", "org-a:" + hash_secret("a secret"))
    with TestClient(app) as client:
        size = len(client.get("/log").json())
        for key in ("", "%%%", base64.b64encode(b"x" * 31).decode()):
            body = {"org_id": "org-a", "enrolment_secret": "a secret", "pseudonym_public_key": key}
            assert client.post("/register", json=body).status_code == 400
        assert client.get("/credential/unknown").status_code == 404
        assert len(client.get("/log").json()) == size
