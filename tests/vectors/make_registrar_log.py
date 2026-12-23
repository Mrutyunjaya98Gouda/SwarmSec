"""Writes registrar_log.json. Run from the repository root: python -m tests.vectors.make_registrar_log

The registrar's log is read by Python and by the desktop app. This file makes sure that both accept
and refuse the same logs. The keys come from fixed text and protect nothing.
"""

import base64
import copy
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from swarmsec.registrar.models import Credential, CredentialStatusUpdate
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.registrar.verified_log import RegistrarKeys, fingerprints
from tests.registrar_helpers import encode, sign_document

NOW = "2026-12-01T00:00:00Z"


def key(name):
    seed = hashlib.sha256(f"swarmsec vector {name}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public(name):
    return encode(key(name).public_key())


def signed(document, *signers):
    sign_document(document, *map(key, signers))
    return document


def credential(name, *signers, expires="2099-01-01T00:00:00Z", owner=None):
    return signed(
        Credential(
            credential_id=f"credential-{name}", pseudonym_public_key=public(owner or name),
            status="active", issued_at=NOW, expires_at=expires,
        ),
        *signers,
    )


def revocation(name, *signers):
    return signed(
        CredentialStatusUpdate(
            credential_id=f"credential-{name}", new_status="revoked", updated_at=NOW
        ),
        *signers,
    )


def keys(names, *signers, previous=None):
    return signed(
        RegistrarKeys.model_construct(  # without its checks, for the wrong ones
            keys=[public(n) for n in names],
            previous_keys=[public(n) for n in previous] if previous else None,
            changed_at=NOW,
        ),
        *signers,
    )


def log(*documents):
    result = TransparencyLog()
    for document in documents:
        result.append(document.model_dump(mode="json"))
    return [entry.model_dump(mode="json") for entry in result.load()]


GOOD = [
    credential("a", "r1", "r2"),  # from before logs named their keys
    keys(["r1", "r2", "r3"], "r1", "r2"),
    credential("b", "r1", "r3"),
    credential("old", "r1", "r2", expires="2020-01-01T00:00:00Z"),
    revocation("a", "r2", "r3"),
    keys(["r4", "r2", "r3"], "r2", "r3", previous=["r1", "r2", "r3"]),
    credential("c", "r4", "r2"),
    credential("a2", "r4", "r2", owner="a"),
    revocation("b", "r4", "r3"),
]


def main():
    good = log(*GOOD)
    start = GOOD[1:3]
    broken = copy.deepcopy(good)
    broken[-1]["entry_hash"] = "0" * 64
    spaced = copy.deepcopy(good)
    payload = base64.b64decode(spaced[-1]["payload_canonical"]) + b" "
    spaced[-1]["payload_canonical"] = base64.b64encode(payload).decode()
    previous = bytes.fromhex(spaced[-1]["prev_hash"])
    spaced[-1]["entry_hash"] = hashlib.sha256(previous + payload).hexdigest()
    cases = {
        "a removed entry": good[:3] + good[4:],
        "a changed hash": broken,
        "not in canonical form": spaced,
        "one signature": log(*start, credential("c", "r1")),
        "the same signature twice": log(*start, credential("c", "r1", "r1")),
        "a stranger's signature": log(*start, credential("c", "r1", "x")),
        "a replaced key": log(*GOOD, credential("d", "r1", "r2")),
        "a key change by one key": log(
            *start, keys(["r4", "r2", "r3"], "r1", "x", previous=["r1", "r2", "r3"])
        ),
        "two new keys": log(
            *start, keys(["r4", "r5", "r3"], "r1", "r2", previous=["r1", "r2", "r3"])
        ),
        "wrong previous keys": log(
            *start, keys(["r4", "r2", "r3"], "r1", "r2", previous=["r1", "r2", "r5"])
        ),
        "a repeated key": log(
            *start, keys(["r1", "r1", "r4"], "r1", "r2", previous=["r1", "r2", "r3"])
        ),
        "a credential twice": log(*start, credential("b", "r1", "r2")),
        "a revocation of nothing": log(*start, revocation("unknown", "r1", "r2")),
    }
    vectors = {
        "good": good,
        "keys": [public(n) for n in ("r4", "r2", "r3")],
        "fingerprints": sorted(fingerprints([public(n) for n in ("r4", "r2", "r3")])),
        # credential ID (or null), owner of the message's key, expected status
        "statuses": [
            ["credential-a", public("a"), "revoked"],
            ["credential-a2", public("a"), "verified"],
            ["credential-b", public("b"), "revoked"],
            ["credential-c", public("c"), "verified"],
            ["credential-c", public("a"), "invalid"],
            ["credential-old", public("old"), "expired"],
            ["credential-x", public("a"), "invalid"],
            [None, public("a"), "unregistered"],
            [None, public("b"), "revoked"],
            [None, public("x"), "unregistered"],
        ],
        "refused": cases,
    }
    path = Path(__file__).with_name("registrar_log.json")
    path.write_text(json.dumps(vectors, indent=1) + "\n")


if __name__ == "__main__":
    main()
