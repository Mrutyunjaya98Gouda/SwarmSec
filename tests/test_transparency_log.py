"""How the log is written. tests/test_verified_log.py covers how it is checked."""

from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.registrar.verified_log import GENESIS_HASH


def test_entries_are_chained():
    log = TransparencyLog()
    first = log.append({"cred_id": "1"})
    second = log.append({"cred_id": "2"})
    assert (first.index, first.prev_hash) == (0, GENESIS_HASH)
    assert (second.index, second.prev_hash) == (1, first.entry_hash)
    assert log.load()[-1] == second


def test_the_file_gives_the_same_log_back(tmp_path):
    log = TransparencyLog(tmp_path / "log.jsonl")
    log.append({"msg": "first"})
    log.append({"msg": "second"})
    assert TransparencyLog(tmp_path / "log.jsonl").load() == log.load()
