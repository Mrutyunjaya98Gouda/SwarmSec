"""FastAPI registrar service.

Exposes endpoints for registration, credential retrieval, revocation,
and transparency log verification.
"""

import base64
import hmac
import logging
import os
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header, HTTPException, Query, Response
from fastapi.exceptions import RequestValidationError

from swarmsec.crypto.timeutil import utc_now_iso
from swarmsec.registrar.allowlist import is_enrolled, load_enrolments
from swarmsec.registrar.credential import new_credential
from swarmsec.registrar.models import (
    CredentialLookupResponse,
    CredentialStatusUpdate,
    RegistrationRequest,
    RegistrationResponse,
    TransparencyLogEntry,
)
from swarmsec.registrar.state import RegistrarFiles, RegistrarState
from swarmsec.registrar.verified_log import fingerprints
from swarmsec.service import DiskCheck, LimitRequestSize, configure_logging, refuse_invalid_request
from swarmsec.settings import dev_mode

logger = logging.getLogger(__name__)

_STATE: RegistrarState | None = None
_DISK: DiskCheck | None = None
# Replacing a credential is two log entries. Requests run in parallel threads.
_WRITE_LOCK = threading.Lock()
MAX_REQUEST_BYTES = 16 * 1024


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _STATE, _DISK
    configure_logging()  # the operator copies the key fingerprints from this log
    files = RegistrarFiles.from_environment()
    with files.lock():
        _STATE = RegistrarState(files)
        _DISK = DiskCheck(files.log.parent)
        if dev_mode():
            logger.warning("SWARMSEC_DEV_MODE is on: demo organizations register without a secret.")
        elif not load_enrolments():
            logger.warning("No organizations are enrolled, so every registration will be refused.")
        if _STATE.organizations.is_empty and _STATE.view.credentials:
            logger.warning(
                "The log holds credentials that are not linked to an organization. "
                "Revoke the ones you no longer trust."
            )
        logger.info("Registrar key fingerprints: %s", ",".join(sorted(fingerprints(_STATE.view.keys))))
        yield


app = FastAPI(title="SwarmSec Registrar", lifespan=lifespan)
app.add_middleware(LimitRequestSize, limit=MAX_REQUEST_BYTES)
app.add_exception_handler(RequestValidationError, refuse_invalid_request)


def _revoke(credential_id: str) -> CredentialStatusUpdate:
    """Revoke a credential, or return the revocation that is already there."""
    if credential_id not in _STATE.view.revocations:
        _STATE.append(
            CredentialStatusUpdate(
                credential_id=credential_id, new_status="revoked", updated_at=utc_now_iso()
            )
        )
    return _STATE.view.revocations[credential_id]


@app.get("/health")
def health_check(response: Response):
    """200 if the registrar can work, 503 if it can't write to its log."""
    writable = _DISK is not None and _DISK.ok()
    if not writable:
        response.status_code = 503
    return {"status": "ok" if writable else "failed", "problems": [] if writable else ["log-not-writable"]}


@app.get("/pubkeys")
def get_public_keys():
    """Return the current public keys. Readers of the log find them there, with every change."""
    return {"public_keys_b64": _STATE.view.keys}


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

    with _WRITE_LOCK:
        organizations = _STATE.organizations
        if not organizations.may_issue(request.org_id):
            raise HTTPException(status_code=429, detail="Too many credentials issued today.")

        previous = organizations.current(request.org_id)
        if previous in _STATE.view.credentials:
            _revoke(previous)

        credential = new_credential(request.pseudonym_public_key)
        # Recorded first. If the log write then fails, the organization has no
        # usable credential, and it never has two.
        organizations.record(
            request.org_id,
            credential.credential_id,
            request.pseudonym_public_key,
            credential.issued_at,
        )
        log_entry = _STATE.append(credential)

    return RegistrationResponse(credential=credential, log_entry=log_entry)


@app.get("/credential/{credential_id}", response_model=CredentialLookupResponse)
def get_credential(credential_id: str):
    """Retrieve an issued credential from the log alongside any signed revocation."""
    credential = _STATE.view.credentials.get(credential_id)
    if credential is None:
        raise HTTPException(status_code=404, detail="Credential not found")
    revocation = _STATE.view.revocations.get(credential_id)
    return CredentialLookupResponse(
        **credential.model_dump(),
        resolved_status="revoked" if revocation else "active",
        latest_status_update=revocation,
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

    with _WRITE_LOCK:
        if credential_id not in _STATE.view.credentials:
            raise HTTPException(status_code=404, detail="Credential not found")
        return _revoke(credential_id)


@app.get("/log", response_model=list[TransparencyLogEntry])
def get_log(
    start: int = Query(default=0, ge=0), limit: int = Query(default=1000, ge=1, le=1000)
):
    """Return up to 1000 entries from `start` on. Readers check every one of them themselves."""
    return _STATE.log.load()[start : start + limit]
