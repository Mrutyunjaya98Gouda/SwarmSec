"""Who may use a node: the operator with a token, and members with a signed request."""

import base64
import hashlib
import hmac
import os
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Header, HTTPException, WebSocketException, status

from swarmsec.crypto.canonicalize import canonicalize
from swarmsec.crypto.keys import deserialize_public_key, sign, verify
from swarmsec.crypto.timeutil import parse_iso8601, utc_now_iso
from swarmsec.registrar.models import Credential

# How far the clocks of two members may differ. A copied request works for that long.
MAX_REQUEST_AGE = timedelta(minutes=5)

_token: str | None = None


def token_path() -> str:
    return os.environ.get("SWARMSEC_NODE_TOKEN_FILE", "swarmsec_node.token")


def load_or_create_token() -> str:
    """Use SWARMSEC_NODE_TOKEN, or a random token kept in a file that only the owner can read."""
    global _token
    configured = os.environ.get("SWARMSEC_NODE_TOKEN", "").strip()
    if configured:
        _token = configured
        return _token
    path = token_path()
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(path, encoding="utf-8") as f:
            _token = f.read().strip()
        if not _token:
            raise RuntimeError(f"The token file is empty: {path}") from None
        return _token
    _token = secrets.token_urlsafe(32)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(_token)
    return _token


def _matches(authorization: str | None) -> bool:
    if _token is None:
        return False
    return hmac.compare_digest((authorization or "").encode(), f"Bearer {_token}".encode())


def require_operator(authorization: str | None = Header(default=None)) -> None:
    if not _matches(authorization):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="This endpoint needs the node's operator token.",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_operator_ws(authorization: str | None = Header(default=None)) -> None:
    if not _matches(authorization):
        raise WebSocketException(code=status.WS_1008_POLICY_VIOLATION)


def _request_content(credential_id: str, time: str, path: str, body: bytes) -> bytes:
    return canonicalize({
        "type": "swarmsec-request-v1", "credential": credential_id, "time": time, "path": path,
        "body": hashlib.sha256(body).hexdigest(),
    })


def sign_request(key: Ed25519PrivateKey, credential_id: str, path: str, body: bytes) -> dict[str, str]:
    """Headers with which a member asks another node for reports."""
    time = utc_now_iso()
    signature = sign(key, _request_content(credential_id, time, path, body))
    return {
        "X-SwarmSec-Credential": credential_id,
        "X-SwarmSec-Time": time,
        "X-SwarmSec-Signature": base64.b64encode(signature).decode("ascii"),
    }


def is_signed_by(credential: Credential, headers: Mapping[str, str], path: str, body: bytes) -> bool:
    """Whether the holder of this credential signed this request within the last minutes."""
    try:
        time = headers["x-swarmsec-time"]
        if abs(datetime.now(UTC) - parse_iso8601(time)) > MAX_REQUEST_AGE:
            return False
        return verify(
            deserialize_public_key(base64.b64decode(credential.pseudonym_public_key)),
            _request_content(credential.credential_id, time, path, body),
            base64.b64decode(headers["x-swarmsec-signature"], validate=True),
        )
    except (KeyError, ValueError, OverflowError):
        return False
