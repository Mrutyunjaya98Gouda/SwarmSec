"""Key rotation, backup and restore, upgrades, and interruptions in the middle of them."""

import hashlib
import shutil
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from swarmsec.cli.main import cli
from swarmsec.crypto.keys import save_keypair
from swarmsec.registrar.app import app
from swarmsec.registrar.state import RegistrarFiles, RegistrarState
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.registrar.verified_log import VerifiedLog, first_keys
from swarmsec.settings import ConfigurationError

from .registrar_helpers import new_public_key

FIXTURES = Path(__file__).parent / "fixtures" / "upgrade"
ADMIN = {"Authorization": "Bearer test-admin-token"}
PASSPHRASE = "correct horse battery"


@pytest.fixture
def directory(tmp_path, monkeypatch):
    path = tmp_path / "registrar"
    monkeypatch.setenv("SWARMSEC_REGISTRAR_KEY_DIR", str(path))
    return path


def register(client, org="org-a"):
    reply = client.post(
        "/register", json={"org_id": org, "pseudonym_public_key": new_public_key()}
    )
    assert reply.status_code == 200, reply.text
    return reply.json()["credential"]["credential_id"]


def run(*args, ok=True):
    result = CliRunner().invoke(cli, ["registrar", *map(str, args)])
    assert (result.exit_code == 0) == ok, result.output
    return result.output


def view_of(directory) -> VerifiedLog:
    """What a stranger sees who has only the log file."""
    entries = TransparencyLog(directory / "transparency_log.jsonl").load()
    return VerifiedLog(first_keys(entries)).extended(entries)


# ---- Key rotation ----


@pytest.mark.parametrize("number", [1, 2, 3])
@pytest.mark.parametrize("lost", [False, True])
def test_a_key_can_be_replaced_even_if_it_is_lost(directory, number, lost):
    with TestClient(app) as client:
        first = register(client)
    key_file = directory / f"registrar_{number}.key"
    old = key_file.read_bytes()
    if lost:
        key_file.unlink()
        with pytest.raises(ConfigurationError, match="rotate-key"), TestClient(app):
            pass
    run("rotate-key", "--number", number)
    assert key_file.read_bytes() != old
    assert key_file.stat().st_mode & 0o077 == 0

    with TestClient(app) as client:
        second = register(client, "org-b")
        assert client.post(f"/credential/{first}/revoke", headers=ADMIN).status_code == 200
        served = client.get("/pubkeys").json()["public_keys_b64"]
    view = view_of(directory)
    assert view.keys == served
    assert set(view.credentials) == {first, second} and set(view.revocations) == {first}


def test_rotation_needs_the_other_two_keys_and_a_stopped_registrar(directory):
    with TestClient(app):
        assert "Stop it first" in run("rotate-key", "--number", 1, ok=False)
    (directory / "registrar_1.key").unlink()
    before = (directory / "transparency_log.jsonl").read_bytes()
    assert "missing" in run("rotate-key", "--number", 2, ok=False)
    assert (directory / "transparency_log.jsonl").read_bytes() == before


@pytest.mark.parametrize("logged", [False, True])
def test_an_interrupted_rotation_ends_in_one_of_the_two_states(directory, monkeypatch, logged):
    """The process dies after it wrote the new key, before or after the log entry."""
    with TestClient(app) as client:
        register(client)
    old = (directory / "registrar_2.key").read_bytes()
    files = RegistrarFiles.in_directory(directory)
    state = RegistrarState(files)

    class Killed(BaseException):
        pass

    def die(*_args):
        raise Killed

    monkeypatch.setattr(state, "_finish_rotation" if logged else "append", die)
    with pytest.raises(Killed):
        state.rotate_key(2)
    waiting = (directory / "registrar_2.key.next").read_bytes()

    with TestClient(app) as client:
        register(client, "org-b")
    assert (directory / "registrar_2.key").read_bytes() == (waiting if logged else old)
    assert not list(directory.glob("*.next*"))
    view_of(directory)


def test_a_key_that_does_not_belong_to_the_log_is_refused(directory):
    with TestClient(app) as client:
        register(client)
    from swarmsec.crypto.keys import generate_keypair

    save_keypair(generate_keypair()[0], directory, private_name="registrar_3.key")
    with pytest.raises(ConfigurationError, match="not the key"), TestClient(app):
        pass


def test_two_processes_can_not_use_the_same_directory(directory):
    files = RegistrarFiles.in_directory(directory)
    with files.lock(), pytest.raises(ConfigurationError, match="Another registrar"):
        with TestClient(app):
            pass


# ---- Backup and restore ----


def test_backup_of_a_running_registrar_and_restore(directory, tmp_path, monkeypatch):
    monkeypatch.setenv("SWARMSEC_BACKUP_PASSPHRASE", PASSPHRASE)
    target = tmp_path / "registrar.backup"
    with TestClient(app) as client:
        first = register(client)
        run("backup", target)
        log = client.get("/log").json()
    assert target.stat().st_mode & 0o077 == 0
    raw = target.read_bytes()
    assert b"PRIVATE" not in raw and first.encode() not in raw
    run("backup", target, ok=False)  # does not overwrite an older backup
    run("restore", target, ok=False)  # does not overwrite a registrar

    shutil.rmtree(directory)
    run("restore", target)
    assert (directory / "registrar_1.key").stat().st_mode & 0o077 == 0
    with TestClient(app) as client:
        assert client.get("/log").json() == log
        # The organization list is back too: a second registration replaces the first one.
        register(client)
        assert client.get(f"/credential/{first}").json()["resolved_status"] == "revoked"


def test_a_backup_that_is_no_use_is_noticed(directory, tmp_path, monkeypatch):
    monkeypatch.setenv("SWARMSEC_BACKUP_PASSPHRASE", PASSPHRASE)
    target = tmp_path / "registrar.backup"
    assert "no complete registrar" in run("backup", target, ok=False)
    with TestClient(app) as client:
        register(client)
    run("backup", target)

    damaged = tmp_path / "damaged"
    for position in (5, 40, 60, target.stat().st_size - 1):
        raw = bytearray(target.read_bytes())
        raw[position] ^= 1
        damaged.write_bytes(raw)
        run("restore", "--key-dir", tmp_path / "new", damaged, ok=False)
    damaged.write_bytes(target.read_bytes()[:-10])
    run("restore", "--key-dir", tmp_path / "new", damaged, ok=False)
    run("restore", "--key-dir", tmp_path / "new", "--passphrase", "another passphrase", target, ok=False)
    run("backup", "--passphrase", "short", tmp_path / "x", ok=False)
    assert not (tmp_path / "new" / "registrar_1.key").exists()

    (directory / "registrar_2.key").unlink()
    run("backup", tmp_path / "second", ok=False)
    assert not (tmp_path / "second").exists()


def test_a_backup_during_a_write_leaves_out_the_half_entry(directory, tmp_path, monkeypatch):
    monkeypatch.setenv("SWARMSEC_BACKUP_PASSPHRASE", PASSPHRASE)
    with TestClient(app) as client:
        register(client)
    with open(directory / "transparency_log.jsonl", "a") as log:
        log.write('{"index": 2, "payload_can')
    run("backup", tmp_path / "b")
    run("restore", "--key-dir", tmp_path / "new", tmp_path / "b")
    assert view_of(tmp_path / "new").size == 2


# ---- Upgrade from 0.2 ----


def test_a_registrar_from_0_2_keeps_its_credentials(directory):
    """The log was written by the code of 0.2, see tests/fixtures/upgrade/README.md."""
    for number in (1, 2, 3):
        seed = hashlib.sha256(f"swarmsec upgrade test, registrar key {number}".encode()).digest()
        save_keypair(
            Ed25519PrivateKey.from_private_bytes(seed), directory,
            private_name=f"registrar_{number}.key", public_name=f"registrar_{number}.key.pub",
        )
    old = (FIXTURES / "registrar-0.2.0-log.jsonl").read_bytes()
    log = directory / "transparency_log.jsonl"
    log.write_bytes(old)

    for _ in range(2):  # the second start adds nothing
        with TestClient(app) as client:
            keys = client.get("/pubkeys").json()["public_keys_b64"]
        assert log.read_bytes().startswith(old)
        assert log.read_bytes().count(b"\n") == old.count(b"\n") + 1
    view = view_of(directory)
    assert view.keys == keys
    assert len(view.credentials) == 3 and len(view.revocations) == 1

    # The way back: 0.3 checks only the chain and ignores the entry that it does not know.
    run("rotate-key", "--number", 1)
    with TestClient(app) as client:
        register(client)
    assert len(view_of(directory).credentials) == 4
