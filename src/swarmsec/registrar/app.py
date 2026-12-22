"""FastAPI registrar service.

Exposes endpoints for registration, credential retrieval, revocation,
and transparency log verification.
"""

import base64
import hashlib
import hmac
import json
import logging
import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import (
    generate_keypair,
    serialize_public_key,
    sign,
)
from swarmsec.registrar.allowlist import is_enrolled, load_enrolments
from swarmsec.registrar.credential import (
    issue_credential,
    update_status,
    verify_status_update,
)
from swarmsec.registrar.models import (
    Credential,
    CredentialLookupResponse,
    CredentialStatusUpdate,
    RegistrationRequest,
    RegistrationResponse,
    TransparencyLogEntry,
)
from swarmsec.registrar.org_store import OrgStore
from swarmsec.registrar.transparency_log import TransparencyLog
from swarmsec.settings import ConfigurationError, dev_mode

# The operator copies the key fingerprints from this log.
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Global state for the demo registrar
_REGISTRAR_PRIVATE_KEYS = []
_REGISTRAR_PUBLIC_KEYS = []
_TRANSPARENCY_LOG = None
# Internal org-to-pseudonym mapping (deliberate per AGENTS.md; never published to gossip)
_ORG_STORE = OrgStore(None)
# Replacing a credential is two log entries. Requests run in parallel threads.
_ISSUE_LOCK = threading.Lock()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    global _REGISTRAR_PRIVATE_KEYS, _REGISTRAR_PUBLIC_KEYS, _TRANSPARENCY_LOG, _ORG_STORE

    from swarmsec.crypto.keys import load_private_key, save_keypair

    _REGISTRAR_PRIVATE_KEYS.clear()
    _REGISTRAR_PUBLIC_KEYS.clear()

    key_dir = os.environ.get("SWARMSEC_REGISTRAR_KEY_DIR", "").strip()
    if key_dir:
        os.makedirs(key_dir, exist_ok=True)

    # Checked before the keys, because a registrar with history must not get new ones.
    default_log_file = os.path.join(key_dir, "transparency_log.jsonl") if key_dir else None
    log_file = os.environ.get("SWARMSEC_LOG_FILE", default_log_file)
    try:
        _TRANSPARENCY_LOG = TransparencyLog(log_file)
        is_valid, reason = _TRANSPARENCY_LOG.verify_chain()
    except ValueError as e:
        is_valid, reason = False, str(e)
    if not is_valid:
        raise ConfigurationError(f"The transparency log {log_file} is damaged: {reason}")

    for i in range(1, 4):
        default_key_file = os.path.join(key_dir, f"registrar_{i}.key") if key_dir else f"registrar_{i}.key"
        key_file = os.environ.get(f"SWARMSEC_REGISTRAR_KEY_FILE_{i}", default_key_file)
        if os.path.exists(key_file):
            priv = load_private_key(key_file)
            _REGISTRAR_PRIVATE_KEYS.append(priv)
            _REGISTRAR_PUBLIC_KEYS.append(priv.public_key())
        elif len(_TRANSPARENCY_LOG) > 0:
            raise ConfigurationError(
                f"{key_file} is missing, but the log already holds credentials signed with it. "
                "Restore the key from a backup."
            )
        else:
            priv, pub = generate_keypair()
            _REGISTRAR_PRIVATE_KEYS.append(priv)
            _REGISTRAR_PUBLIC_KEYS.append(pub)
            dir_name = os.path.dirname(key_file) or "."
            base_name = os.path.basename(key_file)
            save_keypair(
                priv,
                directory=dir_name,
                private_name=base_name,
                public_name=base_name + ".pub"
            )

    _ORG_STORE = OrgStore(os.path.join(key_dir, "org_credentials.json") if key_dir else None)

    if dev_mode():
        logger.warning("SWARMSEC_DEV_MODE is on: demo organizations register without a secret.")
    elif not load_enrolments():
        logger.warning("No organizations are enrolled, so every registration will be refused.")
    if _ORG_STORE.is_empty and len(_TRANSPARENCY_LOG) > 0:
        logger.warning(
            "The log holds credentials that are not linked to an organization. "
            "Revoke the ones you no longer trust."
        )
    logger.info("Registrar key fingerprints: %s", ",".join(key_fingerprints()))

    yield

    # Cleanup (none needed)


app = FastAPI(title="SwarmSec Registrar", lifespan=lifespan)


def key_fingerprints() -> list[str]:
    """SHA-256 of each public key. Nodes pin these with SWARMSEC_REGISTRAR_FINGERPRINTS."""
    return [hashlib.sha256(serialize_public_key(pub)).hexdigest() for pub in _REGISTRAR_PUBLIC_KEYS]


def _add_second_signature(document: Credential | CredentialStatusUpdate) -> None:
    signature = sign(_REGISTRAR_PRIVATE_KEYS[1], canonicalize(document.signable_fields()))
    document.registrar_signatures.append(base64.b64encode(signature).decode("ascii"))


def _revoke(credential_id: str) -> CredentialStatusUpdate:
    update = update_status(credential_id, "revoked", _REGISTRAR_PRIVATE_KEYS[0])
    _add_second_signature(update)
    _TRANSPARENCY_LOG.append(update.model_dump(mode="json"))
    return update


class VerificationResult(BaseModel):
    is_valid: bool
    message: str


@app.get("/health")
def health_check():
    """Simple health check endpoint."""
    return {"status": "ok"}


@app.get("/pubkeys")
def get_public_keys():
    """Return the registrar's public keys (needed by peers for 2-of-3 verification)."""
    return {
        "public_keys_b64": [base64.b64encode(serialize_public_key(pub)).decode("ascii") for pub in _REGISTRAR_PUBLIC_KEYS]
    }


@app.post("/register", response_model=RegistrationResponse)
def register(request: RegistrationRequest):
    """Register a pseudonym and receive a credential.

    An organization has one active credential. Registering again replaces it,
    which is also how an organization rotates its key.
    """
    if not is_enrolled(request.org_id, request.enrolment_secret):
        # The same answer for an unknown organization and a wrong secret.
        raise HTTPException(status_code=403, detail="Unknown organization or wrong enrolment secret.")

    try:
        # Validate that the provided key is valid base64 and exactly 32 bytes (raw Ed25519)
        pub_bytes = base64.b64decode(request.pseudonym_public_key, validate=True)
        if len(pub_bytes) != 32:
            raise ValueError("Pseudonym public key must be exactly 32 bytes.")
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail="Invalid Ed25519 pseudonym public key (must be valid base64 of 32 bytes).",
        ) from e

    with _ISSUE_LOCK:
        if not _ORG_STORE.may_issue(request.org_id):
            raise HTTPException(status_code=429, detail="Too many credentials issued today.")

        previous = _ORG_STORE.current(request.org_id)
        if previous is not None:
            _, status, _ = _lookup_credential_in_log(previous)
            if status != "revoked":
                _revoke(previous)

        # Two of the three registrar keys sign, to satisfy the 2-of-3 threshold.
        cred = issue_credential(request.pseudonym_public_key, _REGISTRAR_PRIVATE_KEYS[0])
        _add_second_signature(cred)

        # Recorded first. If the log write then fails, the organization has no
        # usable credential, and it never has two.
        _ORG_STORE.record(
            request.org_id, cred.credential_id, request.pseudonym_public_key, cred.issued_at
        )
        log_entry = _TRANSPARENCY_LOG.append(cred.model_dump(mode="json"))

    return RegistrationResponse(credential=cred, log_entry=log_entry)


def _lookup_credential_in_log(credential_id: str) -> tuple[dict | None, str, CredentialStatusUpdate | None]:
    """Resolve an issued credential and its latest signed status update from the log."""
    cred_data: dict | None = None
    resolved_status = "active"
    latest_update: CredentialStatusUpdate | None = None

    for entry in _TRANSPARENCY_LOG.get_all_entries():
        payload = json.loads(base64.b64decode(entry.payload_canonical).decode("utf-8"))
        if payload.get("credential_id") != credential_id:
            continue
        if "pseudonym_public_key" in payload and cred_data is None:
            cred_data = {
                "credential_id": payload["credential_id"],
                "pseudonym_public_key": payload["pseudonym_public_key"],
                "status": payload.get("status", "active"),
                "issued_at": payload.get("issued_at", ""),
                "expires_at": payload.get("expires_at", ""),
                "registrar_signatures": payload.get("registrar_signatures", []),
            }
            resolved_status = cred_data["status"]
        elif "new_status" in payload:
            update = CredentialStatusUpdate(**payload)
            if update.registrar_signatures and verify_status_update(update, _REGISTRAR_PUBLIC_KEYS):
                resolved_status = update.new_status
                latest_update = update

    return cred_data, resolved_status, latest_update


@app.get("/credential/{credential_id}", response_model=CredentialLookupResponse)
def get_credential(credential_id: str):
    """Retrieve an issued credential from the log alongside any signed revocation."""
    cred_data, resolved_status, latest_update = _lookup_credential_in_log(credential_id)
    if cred_data is None:
        raise HTTPException(status_code=404, detail="Credential not found")

    return CredentialLookupResponse(
        **cred_data,
        resolved_status=resolved_status,
        latest_status_update=latest_update,
    )


@app.post("/credential/{credential_id}/revoke", response_model=CredentialStatusUpdate)
def revoke_credential(
    credential_id: str,
    authorization: str | None = Header(default=None),
):
    """Revoke a known credential and append the signed status update to the log."""
    expected_token = os.environ.get("SWARMSEC_ADMIN_TOKEN", "").strip()
    if not expected_token:
        raise HTTPException(
            status_code=503, detail="Revocation is off until SWARMSEC_ADMIN_TOKEN is set."
        )
    if not hmac.compare_digest(
        (authorization or "").encode(), f"Bearer {expected_token}".encode()
    ):
        raise HTTPException(
            status_code=401,
            detail="Admin bearer token required for credential revocation.",
        )

    cred_data, _, _ = _lookup_credential_in_log(credential_id)
    if cred_data is None:
        raise HTTPException(status_code=404, detail="Credential not found")

    with _ISSUE_LOCK:
        return _revoke(credential_id)


@app.get("/revocations", response_model=list[CredentialStatusUpdate])
def get_revocations():
    """Return every signed revocation, so that a node can catch up on what it missed."""
    updates = []
    for entry in _TRANSPARENCY_LOG.get_all_entries():
        payload = json.loads(base64.b64decode(entry.payload_canonical).decode("utf-8"))
        if payload.get("new_status") == "revoked":
            updates.append(CredentialStatusUpdate(**payload))
    return updates


@app.get("/log", response_model=list[TransparencyLogEntry])
def get_log():
    """Return the full transparency log."""
    return _TRANSPARENCY_LOG.get_all_entries()


@app.get("/log/verify", response_model=VerificationResult)
def verify_log():
    """Verify the integrity of the transparency log."""
    is_valid, msg = _TRANSPARENCY_LOG.verify_chain()
    return VerificationResult(is_valid=is_valid, message=msg)


@app.get("/log/root")
def get_log_root():
    """Get the cryptographic root of the Merkle tree."""
    root = _TRANSPARENCY_LOG.get_merkle_root()
    if not root:
        return {"merkle_root": None, "tree_size": 0}
    return {"merkle_root": root, "tree_size": len(_TRANSPARENCY_LOG)}


@app.get("/log/proof/{index}")
def get_log_proof(index: int):
    """Retrieve an inclusion proof for the entry at the given index."""
    proof = _TRANSPARENCY_LOG.get_inclusion_proof(index)
    if not proof:
        raise HTTPException(status_code=404, detail="Entry index out of bounds")
    return proof

