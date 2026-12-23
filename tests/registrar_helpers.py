"""A registrar without a server, for tests that need its signatures or a hostile log."""

import base64
import json

import httpx

from swarmsec.crypto.keys import generate_keypair, serialize_public_key
from swarmsec.crypto.timeutil import utc_now_iso
from swarmsec.node.access import sign_request
from swarmsec.registrar.credential import new_credential, sign_document
from swarmsec.registrar.log_follower import LogFollower
from swarmsec.registrar.models import CredentialStatusUpdate
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.registrar.verified_log import RegistrarKeys


def encode(public_key) -> str:
    return base64.b64encode(serialize_public_key(public_key)).decode("ascii")


def new_public_key() -> str:
    return encode(generate_keypair()[1])


def issue_credential(public_key, *signers, **options):
    credential = new_credential(public_key, **options)
    sign_document(credential, *signers)
    return credential


def update_status(credential_id, new_status, *signers):
    update = CredentialStatusUpdate(
        credential_id=credential_id, new_status=new_status, updated_at=utc_now_iso()
    )
    sign_document(update, *signers)
    return update


def read_as(member_key, credential_id, base="", client=httpx, ids=None):
    """Read from a node the way another member does: its list of IDs, or the messages with these."""
    path = "/messages/ids" if ids is None else "/messages/fetch"
    body = b"" if ids is None else json.dumps({"ids": ids}).encode()
    headers = {"Content-Type": "application/json", **sign_request(member_key, credential_id, path, body)}
    method = "GET" if ids is None else "POST"
    reply = client.request(method, base + path, content=body, headers=headers)
    assert reply.status_code == 200, reply.text
    return reply.json()


class FakeRegistrar:
    """Writes whatever it is told to, also what a correct registrar never would."""

    def __init__(self):
        self.private = [generate_keypair()[0] for _ in range(3)]
        self.log = TransparencyLog()
        self.append(RegistrarKeys(keys=self.keys, changed_at=utc_now_iso()))

    @property
    def keys(self):
        return [encode(key.public_key()) for key in self.private]

    def append(self, document, signers=None):
        if signers is None:
            signers = self.private[:2]
        sign_document(document, *signers)
        return self.log.append(document.model_dump(mode="json"))

    def issue(self, public_key=None, *, credential_id=None, signers=None, **options):
        credential = new_credential(public_key or new_public_key(), **options)
        if credential_id:
            credential.credential_id = credential_id
        self.append(credential, signers)
        return credential

    def revoke(self, credential_id, signers=None):
        update = update_status(credential_id, "revoked")
        self.append(update, signers)
        return update

    def change_key(self, number, signers=None):
        """Replace a key. By default the other two sign, as in the real registrar."""
        previous = self.keys
        others = [key for i, key in enumerate(self.private, start=1) if i != number]
        self.private[number - 1] = generate_keypair()[0]
        change = RegistrarKeys(keys=self.keys, previous_keys=previous, changed_at=utc_now_iso())
        self.append(change, signers or others)

    def answer(self, request: httpx.Request) -> httpx.Response:
        start, limit = (int(request.url.params[name]) for name in ("start", "limit"))
        entries = [e.model_dump(mode="json") for e in self.log.load()[start : start + limit]]
        return httpx.Response(200, text=json.dumps(entries))

    def follower(self, copy=None, pins=frozenset()) -> LogFollower:
        """Reads this registrar the way a node does. Only the network is replaced."""
        transport = httpx.MockTransport(lambda request: self.answer(request))
        return LogFollower(
            "http://registrar.invalid", TransparencyLog() if copy is None else copy, pins, {"transport": transport}
        )
