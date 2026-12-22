"""Access control for the node's operator endpoints."""

import hmac
import os
import secrets

from fastapi import Header, HTTPException, WebSocketException, status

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
