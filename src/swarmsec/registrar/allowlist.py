"""Enrolment: which organizations may register, and how they prove who they are.

An operator vets an organization once and gives it an enrolment secret. The
registrar stores only the secret's SHA-256. The secrets are random 256-bit
values, so a slow password hash would add nothing.
"""

import hashlib
import hmac
import json
import os
import re
import secrets

from swarmsec.settings import ConfigurationError, dev_mode

# Accepted without a secret, in dev mode only.
_DEMO_ORGS = ("org-a", "org-b", "org-c", "org-d")
_ORG_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def new_enrolment(org_id: str) -> tuple[str, str]:
    """Return a new secret for the organization and the hash for the registrar."""
    if not _ORG_ID.match(org_id):
        raise ValueError("Use letters, digits, dots, dashes and underscores in the organization ID.")
    secret = secrets.token_urlsafe(32)
    return secret, hash_secret(secret)


def load_enrolments() -> dict[str, str]:
    """Read ``org -> SHA-256`` from SWARMSEC_ORGS_FILE and SWARMSEC_ORG_SECRETS.

    The file is a JSON object. The variable is ``org:sha256,org:sha256``.
    """
    enrolments: dict[str, str] = {}
    path = os.environ.get("SWARMSEC_ORGS_FILE", "").strip()
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                enrolments.update(json.load(f))
        except (OSError, ValueError, TypeError) as e:
            raise ConfigurationError(f"Cannot read SWARMSEC_ORGS_FILE: {e}") from e
    for item in filter(None, (i.strip() for i in os.environ.get("SWARMSEC_ORG_SECRETS", "").split(","))):
        org_id, _, digest = item.partition(":")
        enrolments[org_id] = digest
    for org_id, digest in enrolments.items():
        if not _ORG_ID.match(org_id) or not isinstance(digest, str) or not _SHA256.match(digest):
            raise ConfigurationError(f"Invalid enrolment entry for organization {org_id!r}")
    return enrolments


def is_enrolled(org_id: str, secret: str | None) -> bool:
    """Check an organization's enrolment secret."""
    expected = load_enrolments().get(org_id)
    if expected is not None:
        return hmac.compare_digest(hash_secret(secret or ""), expected)
    return dev_mode() and org_id in _DEMO_ORGS
