"""Credential issuance, verification, and status management.

The registrar issues credentials by signing the canonical form of a
credential's signable fields with its Ed25519 key. Any peer can verify
a credential offline using the registrar's public key.

Per AGENTS.md: the registrar knows the org-to-pseudonym mapping and
signs with ordinary Ed25519. No blind signatures.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import sign, verify
from swarmsec.registrar.models import (
    Credential,
    CredentialStatusUpdate,
)

# Each registrar key signs once. More would only cost the verifier time.
MAX_SIGNATURES = 5

# Default credential validity: 365 days
DEFAULT_VALIDITY_DAYS = 365


def new_credential(
    pseudonym_public_key_b64: str, *, validity_days: int = DEFAULT_VALIDITY_DAYS
) -> Credential:
    """Create a credential that nobody has signed yet."""
    now = datetime.now(UTC)
    return Credential(
        pseudonym_public_key=pseudonym_public_key_b64,
        status="active",
        issued_at=now.isoformat(),
        expires_at=(now + timedelta(days=validity_days)).isoformat(),
    )


def sign_document(document, *registrar_private_keys: Ed25519PrivateKey) -> None:
    """Replace the signatures of a document with one from each of these keys."""
    content = canonicalize(document.signable_fields())
    document.registrar_signatures = [
        base64.b64encode(sign(key, content)).decode("ascii") for key in registrar_private_keys
    ]


def has_two_signatures(document, registrar_public_keys: list[Ed25519PublicKey]) -> bool:
    """Whether two different registrar keys signed the document's `signable_fields()`."""
    canonical_bytes = canonicalize(document.signable_fields())
    # By key, because a signature that is there twice must not count twice.
    signed_by: set[int] = set()
    for encoded in document.registrar_signatures[:MAX_SIGNATURES]:
        try:
            signature = base64.b64decode(encoded)
        except ValueError:
            continue
        for index, key in enumerate(registrar_public_keys):
            if index not in signed_by and verify(key, canonical_bytes, signature):
                signed_by.add(index)
                break
    return len(signed_by) >= 2


def verify_credential(
    credential: Credential, registrar_public_keys: list[Ed25519PublicKey]
) -> bool:
    return has_two_signatures(credential, registrar_public_keys)


def verify_status_update(
    update: CredentialStatusUpdate, registrar_public_keys: list[Ed25519PublicKey]
) -> bool:
    return has_two_signatures(update, registrar_public_keys)


def is_credential_expired(credential: Credential) -> bool:
    """Check if a credential has passed its expiry time."""
    if not credential.expires_at:
        return False
    expires = datetime.fromisoformat(credential.expires_at)
    return datetime.now(UTC) > expires
