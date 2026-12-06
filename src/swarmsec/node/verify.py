"""Peer-side verification of gossip messages."""

import base64
import logging
import os
import time

import httpx

from swarmsec.crypto.keys import deserialize_public_key, verify
from swarmsec.node.models import SwarmSecMessage
from swarmsec.node.rate_limit import RateLimiter
from swarmsec.registrar.credential import (
    is_credential_expired,
    verify_credential,
    verify_status_update,
)
from swarmsec.registrar.models import Credential, CredentialStatusUpdate

logger = logging.getLogger(__name__)

CREDENTIAL_CACHE_TTL_SECONDS = 60.0


def _tls_verify_arg() -> str | bool:
    """Return TLS CA bundle path when TLS_CA_PATH exists, else False for local dev."""
    ca_path = os.environ.get("TLS_CA_PATH")
    if ca_path and os.path.exists(ca_path):
        return ca_path
    return False


class MessageVerifier:
    def __init__(self, registrar_url: str):
        self.registrar_url = registrar_url
        self.rate_limiter = RateLimiter()
        self.registrar_pubkeys = []
        self.credential_cache = {}
        self._fetch_registrar_pubkeys()

    def _fetch_registrar_pubkeys(self):
        """Fetch the registrar's public keys for threshold credential verification."""
        cert_path = os.environ.get("TLS_CERT_PATH")
        key_path = os.environ.get("TLS_KEY_PATH")
        verify_ca = _tls_verify_arg()
        cert = (cert_path, key_path) if cert_path and key_path else None

        try:
            with httpx.Client(verify=verify_ca, cert=cert) as client:
                resp = client.get(f"{self.registrar_url}/pubkeys", timeout=10.0)
            resp.raise_for_status()
            keys_b64 = resp.json()["public_keys_b64"]
            self.registrar_pubkeys = [deserialize_public_key(base64.b64decode(k)) for k in keys_b64]
        except Exception as e:
            logger.error(f"Failed to fetch registrar pubkeys: {e}")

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
            cert_path = os.environ.get("TLS_CERT_PATH")
            key_path = os.environ.get("TLS_KEY_PATH")
            verify_ca = _tls_verify_arg()
            cert = (cert_path, key_path) if cert_path and key_path else None

            async with httpx.AsyncClient(verify=verify_ca, cert=cert) as client:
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

    async def verify(self, message: SwarmSecMessage) -> tuple[bool, str]:
        """
        Verify an incoming gossip message.

        Checks (in order):
          1. Payload hash matches envelope (tamper detection)
          2. Credential ID is known in the registrar's transparency log
          3. Registrar Ed25519 2-of-3 signatures on the credential are valid
          4. Pseudonym's Ed25519 signature on the envelope is valid
          5. Credential is not revoked (verifying signed status update when present) or expired
          6. Rate limit is not exceeded (and message_id is not a replay)
        """
        # 1. Verify payload hash matches envelope
        expected_hash = message.compute_payload_hash()
        if expected_hash != message.envelope.payload_hash:
            return False, "Payload hash mismatch"

        # 2. Fetch credential info from log
        cred_info = await self._get_credential_from_log(message.envelope.credential_id)
        if not cred_info.get("public_key"):
            return False, "Unknown credential ID"

        # 3. Verify the registrar's Ed25519 signatures on the credential itself
        if not self.registrar_pubkeys:
            self._fetch_registrar_pubkeys()

        if not self.registrar_pubkeys:
            return False, "Registrar public keys unavailable"

        if cred_info.get("credential"):
            try:
                cred = Credential(**cred_info["credential"])
                if not verify_credential(cred, self.registrar_pubkeys):
                    return False, "Credential registrar signatures invalid (threshold not met)"
            except Exception as e:
                return False, f"Credential verification error: {e}"

        # 4. Verify pseudonym's Ed25519 signature on the envelope
        try:
            from swarmsec.crypto.canonicalize import canonicalize
            signable_bytes = canonicalize(message.envelope.model_dump_for_signature())
            pubkey_bytes = base64.b64decode(cred_info["public_key"])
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

        if cred_info.get("credential"):
            try:
                cred_obj = Credential(**cred_info["credential"])
                if is_credential_expired(cred_obj):
                    return False, "Credential expired"
            except Exception:
                pass  # If we can't parse the credential object, defer to status check

        # 6. Verify rate ticket (also prevents replay via message_id tracking)
        if not self.rate_limiter.check_and_consume(
            message.envelope.credential_id,
            message.envelope.timestamp,
            message_id=message.envelope.message_id,
        ):
            return False, "Rate limit exceeded"

        return True, "OK"
