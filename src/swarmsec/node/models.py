"""Pydantic models for SwarmSec node messages and STIX 2.1 objects."""

import base64
import hashlib
from enum import Enum
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import BaseModel, Field

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import sign
from swarmsec.crypto.timeutil import utc_now_iso

# Receivers index messages by these IDs and ask the registrar about credential IDs.
WireId = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")]

# 2: the IDs of messages and objects are derived from their content.
MESSAGE_VERSION = 2


# -------------------------------------------------------------------------
# Constrained STIX 2.1 Models
# -------------------------------------------------------------------------

class TLPMarking(str, Enum):
    CLEAR = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
    GREEN = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
    # AMBER and RED are explicitly forbidden in this build per AGENTS.md


class StixExternalReference(BaseModel):
    """External reference for STIX objects, used for independence checking."""
    source_name: str
    url: str | None = None
    external_id: str | None = None


class StixIndicator(BaseModel):
    """A minimal STIX 2.1 Indicator object."""
    type: Literal["indicator"] = "indicator"
    id: str = Field(
        default_factory=lambda: f"indicator--{uuid4()}", pattern=r"^indicator--[A-Za-z0-9_-]{1,80}$"
    )
    created: str = Field(default_factory=utc_now_iso)
    modified: str = Field(default_factory=utc_now_iso)
    name: str | None = None
    pattern: str = Field(min_length=1, max_length=4096)  # e.g., "[ipv4-addr:value = '198.51.100.1']"
    pattern_type: str = "stix"
    valid_from: str = Field(default_factory=utc_now_iso)
    object_marking_refs: list[TLPMarking]
    external_references: list[StixExternalReference] = Field(default_factory=list, max_length=8)


class StixOpinion(BaseModel):
    """A minimal STIX 2.1 Opinion object for feedback."""
    type: Literal["opinion"] = "opinion"
    id: str = Field(
        default_factory=lambda: f"opinion--{uuid4()}", pattern=r"^opinion--[A-Za-z0-9_-]{1,80}$"
    )
    created: str = Field(default_factory=utc_now_iso)
    modified: str = Field(default_factory=utc_now_iso)
    opinion: Literal["strongly-agree", "agree", "neutral", "disagree", "strongly-disagree"]
    object_refs: list[str] = Field(min_length=1, max_length=8)  # the Indicators being opined on
    object_marking_refs: list[TLPMarking]


# -------------------------------------------------------------------------
# SwarmSec Transport Envelope
# -------------------------------------------------------------------------

class SignableEnvelopeFields(BaseModel):
    """The fields of the envelope that are canonicalized and signed."""
    schema_version: Literal[1, 2] = MESSAGE_VERSION
    credential_id: WireId
    sequence_number: int = Field(ge=1, le=2**53 - 1)  # larger numbers have no canonical form
    timestamp: str = Field(default_factory=utc_now_iso)
    message_id: WireId = Field(default_factory=lambda: str(uuid4()))
    payload_hash: str  # SHA-256 of the canonicalized STIX payload

    def model_dump_for_signature(self) -> dict[str, Any]:
        """Return a dictionary ready for RFC 8785 canonicalization."""
        return self.model_dump(mode="json")


class SwarmSecMessage(BaseModel):
    """
    The top-level message structure sent over gossip.
    Maintains strict separation between the CTI content and the transport envelope.
    """
    envelope: SignableEnvelopeFields
    signature: str = ""  # Base64 Ed25519 signature over canonicalized envelope
    payload: StixIndicator | StixOpinion

    def compute_payload_hash(self) -> str:
        """Compute the SHA-256 hash of the canonicalized payload."""
        payload_bytes = canonicalize(self.payload.model_dump(mode="json"))
        return hashlib.sha256(payload_bytes).hexdigest()

    def derive_object_id(self) -> str:
        """The ID that this sender must give to this object.

        Opinions name a report by its ID. If the sender could choose it, one ID could stand for
        different reports on different nodes. The sender is part of it, so a copy of a report
        from another sender can't take its ID.
        """
        digest = bytearray(hashlib.sha256(canonicalize({
            "type": "swarmsec-object-v2",
            "sender": self.envelope.credential_id,
            "object": self.payload.model_dump(mode="json", exclude={"id"}),
        })).digest()[:16])
        # STIX needs a UUID. Version 8 is the one for custom hashes (RFC 9562).
        digest[6] = digest[6] & 0x0F | 0x80
        digest[8] = digest[8] & 0x3F | 0x80
        return f"{self.payload.type}--{UUID(bytes=bytes(digest))}"

    def derive_message_id(self) -> str:
        envelope = self.envelope.model_dump(mode="json", exclude={"message_id"})
        return f"msg-{hashlib.sha256(canonicalize(envelope)).hexdigest()}"

    def seal(self, key: Ed25519PrivateKey) -> "SwarmSecMessage":
        """Fill in both IDs and the payload hash, and sign."""
        self.payload.id = self.derive_object_id()
        self.envelope.payload_hash = self.compute_payload_hash()
        self.envelope.message_id = self.derive_message_id()
        signature = sign(key, canonicalize(self.envelope.model_dump_for_signature()))
        self.signature = base64.b64encode(signature).decode("ascii")
        return self
