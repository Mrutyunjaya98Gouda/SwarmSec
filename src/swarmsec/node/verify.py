"""Peer-side verification of gossip messages."""

import asyncio
import base64
import logging
import os
from datetime import UTC, datetime, timedelta

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import deserialize_public_key, verify
from swarmsec.crypto.timeutil import parse_iso8601
from swarmsec.node.models import MESSAGE_VERSION, SwarmSecMessage
from swarmsec.node.rate_limit import RateLimiter
from swarmsec.registrar.credential import is_credential_expired
from swarmsec.registrar.log_follower import LogFollower
from swarmsec.registrar.models import Credential
from swarmsec.settings import ConfigurationError

logger = logging.getLogger(__name__)

# How far a sender's clock may run ahead of ours.
MAX_CLOCK_SKEW = timedelta(minutes=5)


def pinned_fingerprints() -> frozenset[str]:
    """Read the SHA-256 fingerprints of the registrar keys that this node trusts."""
    raw = os.environ.get("SWARMSEC_REGISTRAR_FINGERPRINTS", "")
    pins = frozenset(p.strip().lower() for p in raw.split(",") if p.strip())
    if pins and len(pins) != 3:
        raise ConfigurationError("SWARMSEC_REGISTRAR_FINGERPRINTS must list three different keys.")
    if any(len(p) != 64 or set(p) - set("0123456789abcdef") for p in pins):
        raise ConfigurationError("SWARMSEC_REGISTRAR_FINGERPRINTS must list SHA-256 hex digests.")
    if not pins:
        logger.warning(
            "Registrar keys are not pinned. Set SWARMSEC_REGISTRAR_FINGERPRINTS to detect a swap."
        )
    return pins


class MessageVerifier:
    """Checks messages against the node's own copy of the registrar's log."""

    def __init__(self, registrar: LogFollower):
        self.registrar = registrar
        self.rate_limiter = RateLimiter()

    async def _credential(self, credential_id: str) -> Credential | None:
        view = self.registrar.view
        if view is None or credential_id not in view.credentials:
            await asyncio.to_thread(self.registrar.sync_for_unknown)
            view = self.registrar.view
        return view.credentials.get(credential_id) if view else None

    async def verify(self, message: SwarmSecMessage, live: bool = True) -> tuple[bool, str]:
        """
        Verify an incoming gossip message. Set live=False for history from a peer,
        which skips the rate limit.

        Checks (in order):
          1. Payload hash matches envelope, and both IDs are derived from the content
          2. Credential ID is in the registrar's log, which is signed by 2 of its 3 keys
          3. Pseudonym's Ed25519 signature on the envelope is valid
          4. Credential is not revoked or expired
          5. Timestamp is not in the future (beyond a small clock skew)
          6. Rate limit is not exceeded (and message_id is not a replay)
        """
        if message.envelope.schema_version != MESSAGE_VERSION:
            return False, "Unsupported message version"

        # 1. Verify payload hash matches envelope
        try:
            expected_hash = message.compute_payload_hash()
        except ValueError:  # such as half of a surrogate pair in a text
            return False, "The payload has no canonical form"
        if expected_hash != message.envelope.payload_hash:
            return False, "Payload hash mismatch"
        if (
            message.payload.id != message.derive_object_id()
            or message.envelope.message_id != message.derive_message_id()
        ):
            return False, "ID does not belong to this content"

        # 2. The log's reader has checked the registrar's signatures on every credential in it.
        cred = await self._credential(message.envelope.credential_id)
        if cred is None:
            if self.registrar.view is None:
                return False, "The registrar's log could not be read yet"
            return False, "Unknown credential ID"

        # 3. Verify pseudonym's Ed25519 signature on the envelope
        try:
            signable_bytes = canonicalize(message.envelope.model_dump_for_signature())
            pubkey_bytes = base64.b64decode(cred.pseudonym_public_key)
            pubkey = deserialize_public_key(pubkey_bytes)

            if not verify(pubkey, signable_bytes, base64.b64decode(message.signature)):
                return False, "Invalid signature"
        except Exception as e:
            return False, f"Signature verification error: {e}"

        # 4. Verify credential status (revoked or expired)
        if cred.credential_id in self.registrar.view.revocations:
            return False, "Credential revoked"

        if is_credential_expired(cred):
            return False, "Credential expired"

        # 5. Refuse a timestamp from the future. It would skip the vesting period.
        try:
            sent_at = parse_iso8601(message.envelope.timestamp)
        except (ValueError, OverflowError):
            return False, "Invalid timestamp"
        if sent_at > datetime.now(UTC) + MAX_CLOCK_SKEW:
            return False, "Timestamp is in the future"

        # 6. Verify rate ticket (also prevents replay via message_id tracking)
        if live and not self.rate_limiter.check_and_consume(
            message.envelope.credential_id, message.envelope.message_id
        ):
            return False, "Rate limit exceeded"

        return True, "OK"
