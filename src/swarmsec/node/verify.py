"""Peer-side verification of gossip messages."""

import asyncio
import base64
import hashlib
import logging
import os
import time
from datetime import UTC, datetime, timedelta

import httpx

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import deserialize_public_key, verify
from swarmsec.crypto.timeutil import parse_iso8601
from swarmsec.node.models import MESSAGE_VERSION, SwarmSecMessage
from swarmsec.node.rate_limit import RateLimiter
from swarmsec.registrar.credential import (
    is_credential_expired,
    verify_credential,
    verify_status_update,
)
from swarmsec.registrar.models import Credential, CredentialStatusUpdate
from swarmsec.settings import ConfigurationError, require_safe_url, tls_client_kwargs

logger = logging.getLogger(__name__)

CREDENTIAL_CACHE_TTL_SECONDS = 60.0
# How far a sender's clock may run ahead of ours.
MAX_CLOCK_SKEW = timedelta(minutes=5)


def pinned_fingerprints() -> frozenset[str]:
    """Read the SHA-256 fingerprints of the registrar keys that this node trusts."""
    raw = os.environ.get("SWARMSEC_REGISTRAR_FINGERPRINTS", "")
    pins = frozenset(p.strip().lower() for p in raw.split(",") if p.strip())
    if any(len(p) != 64 or set(p) - set("0123456789abcdef") for p in pins):
        raise ConfigurationError("SWARMSEC_REGISTRAR_FINGERPRINTS must list SHA-256 hex digests.")
    if not pins:
        logger.warning(
            "Registrar keys are not pinned. Set SWARMSEC_REGISTRAR_FINGERPRINTS to detect a swap."
        )
    return pins


class MessageVerifier:
    def __init__(self, registrar_url: str):
        self.registrar_url = require_safe_url(registrar_url, "REGISTRAR_URL")
        self.tls_kwargs = tls_client_kwargs()
        self.pinned_fingerprints = pinned_fingerprints()
        self.rate_limiter = RateLimiter()
        self.registrar_pubkeys = []
        self.credential_cache = {}
        self._fetch_registrar_pubkeys()

    def _fetch_registrar_pubkeys(self):
        """Fetch the registrar's public keys for threshold credential verification."""
        try:
            with httpx.Client(**self.tls_kwargs) as client:
                resp = client.get(f"{self.registrar_url}/pubkeys", timeout=10.0)
            resp.raise_for_status()
            raw_keys = [base64.b64decode(k) for k in resp.json()["public_keys_b64"]]
        except Exception as e:
            logger.error(f"Failed to fetch registrar pubkeys: {e}")
            return
        self._accept_registrar_keys(raw_keys)

    def _accept_registrar_keys(self, raw_keys: list[bytes]) -> None:
        """Use the fetched keys only if they are three different keys that match the pins."""
        found = {hashlib.sha256(k).hexdigest() for k in raw_keys}
        if len(found) != 3:
            logger.error("The registrar did not return three different keys. Keys refused.")
            return
        if self.pinned_fingerprints and found != self.pinned_fingerprints:
            logger.error("The registrar's keys do not match the pinned fingerprints. Keys refused.")
            return
        self.registrar_pubkeys = [deserialize_public_key(k) for k in raw_keys]

    async def _get_credential_from_log(self, credential_id: str) -> dict:
        """Fetch the current state and public key of a credential.

        Uses a TTL-bounded local cache to prevent DoS/amplification while still
        picking up revocations promptly even if a revocation gossip was missed.
        """
        cached = self.credential_cache.get(credential_id)
        if cached is not None:
            fetched_at = cached.get("_fetched_at", 0.0)
            if (time.monotonic() - fetched_at) < CREDENTIAL_CACHE_TTL_SECONDS:
                return cached

        result = {
            "public_key": None,
            "status": "active",
            "resolved_status": "active",
            "registrar_signatures": [],
            "credential": None,
            "latest_status_update": None,
            "_fetched_at": time.monotonic(),
        }
        try:
            async with httpx.AsyncClient(**self.tls_kwargs) as client:
                resp = await client.get(f"{self.registrar_url}/credential/{credential_id}", timeout=10.0)
                if resp.status_code != 200:
                    logger.error(f"Failed to fetch credential: {resp.status_code}")
                    return result

                payload = resp.json()
                result["public_key"] = payload.get("pseudonym_public_key")
                result["status"] = payload.get("resolved_status") or payload.get("status", "active")
                result["resolved_status"] = result["status"]
                result["registrar_signatures"] = payload.get("registrar_signatures", [])
                result["credential"] = payload
                result["latest_status_update"] = payload.get("latest_status_update")
                result["_fetched_at"] = time.monotonic()

                self.credential_cache[credential_id] = result

        except Exception as e:
            logger.error(f"Error fetching credential: {e}")

        return result

    async def verify(self, message: SwarmSecMessage, live: bool = True) -> tuple[bool, str]:
        """
        Verify an incoming gossip message. Set live=False for history from a peer,
        which skips the rate limit.

        Checks (in order):
          1. Payload hash matches envelope, and both IDs are derived from the content
          2. Credential ID is known in the registrar's transparency log
          3. Registrar Ed25519 2-of-3 signatures on the credential are valid
          4. Pseudonym's Ed25519 signature on the envelope is valid
          5. Credential is not revoked (verifying signed status update when present) or expired
          6. Timestamp is not in the future (beyond a small clock skew)
          7. Rate limit is not exceeded (and message_id is not a replay)
        """
        if message.envelope.schema_version != MESSAGE_VERSION:
            return False, "Unsupported message version"

        # 1. Verify payload hash matches envelope
        expected_hash = message.compute_payload_hash()
        if expected_hash != message.envelope.payload_hash:
            return False, "Payload hash mismatch"
        if (
            message.payload.id != message.derive_object_id()
            or message.envelope.message_id != message.derive_message_id()
        ):
            return False, "ID does not belong to this content"

        # 2. Fetch credential info from log
        cred_info = await self._get_credential_from_log(message.envelope.credential_id)
        if not cred_info.get("public_key"):
            return False, "Unknown credential ID"

        # 3. Verify the registrar's Ed25519 signatures on the credential itself
        if not self.registrar_pubkeys:
            await asyncio.to_thread(self._fetch_registrar_pubkeys)

        if not self.registrar_pubkeys:
            return False, "Registrar public keys unavailable"

        if not cred_info.get("credential"):
            return False, "Credential unavailable"
        try:
            cred = Credential(**cred_info["credential"])
            if not verify_credential(cred, self.registrar_pubkeys):
                return False, "Credential registrar signatures invalid (threshold not met)"
        except Exception as e:
            return False, f"Credential verification error: {e}"
        if cred.credential_id != message.envelope.credential_id:
            return False, "Credential does not match the sender"

        # 4. Verify pseudonym's Ed25519 signature on the envelope
        try:
            signable_bytes = canonicalize(message.envelope.model_dump_for_signature())
            # The key comes from the signed credential, not from the reply around it.
            pubkey_bytes = base64.b64decode(cred.pseudonym_public_key)
            pubkey = deserialize_public_key(pubkey_bytes)

            if not verify(pubkey, signable_bytes, base64.b64decode(message.signature)):
                return False, "Invalid signature"
        except Exception as e:
            return False, f"Signature verification error: {e}"

        # 5. Verify credential status (revoked or expired)
        latest_update_raw = cred_info.get("latest_status_update")
        if latest_update_raw:
            try:
                update = CredentialStatusUpdate(**latest_update_raw)
                if not verify_status_update(update, self.registrar_pubkeys):
                    return False, "Credential status update signatures invalid"
                if update.new_status == "revoked":
                    return False, "Credential revoked"
            except Exception as e:
                return False, f"Status update verification error: {e}"

        if cred_info.get("status") == "revoked" or cred_info.get("resolved_status") == "revoked":
            return False, "Credential revoked"

        if is_credential_expired(cred):
            return False, "Credential expired"

        # 6. Refuse a timestamp from the future. It would skip the vesting period.
        try:
            sent_at = parse_iso8601(message.envelope.timestamp)
        except (ValueError, OverflowError):
            return False, "Invalid timestamp"
        if sent_at > datetime.now(UTC) + MAX_CLOCK_SKEW:
            return False, "Timestamp is in the future"

        # 7. Verify rate ticket (also prevents replay via message_id tracking)
        if live and not self.rate_limiter.check_and_consume(
            message.envelope.credential_id,
            message.envelope.timestamp,
            message_id=message.envelope.message_id,
        ):
            return False, "Rate limit exceeded"

        return True, "OK"
