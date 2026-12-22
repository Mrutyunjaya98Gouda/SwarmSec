"""Security settings shared by the registrar, the node and the CLI."""

import logging
import os
from ipaddress import ip_address
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)


class ConfigurationError(RuntimeError):
    """The service must not start with this configuration."""


def dev_mode() -> bool:
    """True when the operator has asked for local development shortcuts."""
    return os.environ.get("SWARMSEC_DEV_MODE", "").strip().lower() in ("1", "true", "yes")


def tls_verify() -> str | bool:
    """Return the TLS verification setting. Verification is on unless dev mode is set.

    TLS_CA_PATH selects a private CA. Without it, the system's CAs are used.
    """
    ca_path = os.environ.get("TLS_CA_PATH", "").strip()
    if ca_path:
        if not os.path.exists(ca_path):
            raise ConfigurationError(f"TLS_CA_PATH does not exist: {ca_path}")
        return ca_path
    if dev_mode():
        logger.warning("SWARMSEC_DEV_MODE is on: TLS certificates are NOT checked.")
        return False
    return True


def tls_client_kwargs() -> dict:
    """Return httpx options, with a client certificate when one is configured."""
    cert_path = os.environ.get("TLS_CERT_PATH", "").strip()
    key_path = os.environ.get("TLS_KEY_PATH", "").strip()
    if bool(cert_path) != bool(key_path):
        raise ConfigurationError("Set both TLS_CERT_PATH and TLS_KEY_PATH, or neither.")
    for path in filter(None, (cert_path, key_path)):
        if not os.path.exists(path):
            raise ConfigurationError(f"TLS client file does not exist: {path}")
    return {"verify": tls_verify(), "cert": (cert_path, key_path) if cert_path else None}


def is_loopback(host: str | None) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host or "").is_loopback
    except ValueError:
        return False


def require_safe_url(url: str, what: str) -> str:
    """Accept https URLs, and plain http only for this machine or in dev mode."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
        raise ConfigurationError(f"{what} is not a valid http(s) URL: {url!r}")
    if parts.scheme == "http" and not (dev_mode() or is_loopback(parts.hostname)):
        raise ConfigurationError(f"{what} must use https: {url!r}")
    return url.rstrip("/")
