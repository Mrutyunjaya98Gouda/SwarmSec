"""Finds indicators that would hurt their reader: private and reserved addresses, public DNS
servers, and what the operator's own organization uses. Blocking them breaks things, whoever
reports them. The score stays as it is. The same as desktop/shared/knownAddresses.ts.
"""

import json
import re
from collections.abc import Iterable
from importlib.resources import files
from ipaddress import IPv4Network, IPv6Network, ip_network

from swarmsec.node.scoring import LITERAL, SPACE, host_and_path, without_values

_ADDRESS = re.compile(r"ipv4-addr|ipv6-addr|domain-name|url:|network-traffic")
_NEGATION = re.compile(r"!=|<>|\bnot\b", re.ASCII)
_WILDCARD = re.compile(r"[<>]|\b(like|matches|exists|issuperset)\b", re.ASCII)
_KNOWN: list[tuple[str, str]] = json.loads(
    files("swarmsec.node").joinpath("known_addresses.json").read_text(encoding="utf-8")
)
MORE = "more than what it names"
OWN = "one of your own addresses"


def _parse(text: str) -> IPv4Network | IPv6Network | str:
    """A network, or a domain name if it is none."""
    name = text.strip(SPACE).lower().rstrip(".")
    try:
        # Python also reads "/255.0.0.0" and "%eth0", which are not STIX.
        if not re.fullmatch(r"[0-9a-f.:]+(/[0-9]{1,3})?", name):
            return name
        network = ip_network(name, strict=False)
    except ValueError:
        return name
    mapped = getattr(network.network_address, "ipv4_mapped", None)
    if mapped and network.prefixlen >= 96:
        return IPv4Network((mapped, network.prefixlen - 96), strict=False)
    return network


def _overlap(a: IPv4Network | IPv6Network | str, b: IPv4Network | IPv6Network | str) -> bool:
    if isinstance(a, str) or isinstance(b, str):
        return isinstance(a, str) and isinstance(b, str) and (
            a == b or a.endswith(f".{b}") or b.endswith(f".{a}")
        )
    return a.version == b.version and a.overlaps(b)


_KNOWN_PARSED = [(_parse(address), name) for address, name in _KNOWN]


def _target(quoted: str, is_url: bool) -> IPv4Network | IPv6Network | str:
    value = re.sub(r"\\(.)", r"\1", quoted, flags=re.S)
    if is_url or "://" in value:
        host = re.sub(r":[0-9]*\Z", "", host_and_path(value)[0])
        value = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    return _parse(value)


def known_address(pattern: str, own: Iterable[str] = ()) -> str | None:
    """Say what a STIX pattern points at if that is a well-known or an own address.

    It looks at every value, whatever path and operator it stands with. A warning too many costs a
    look, a missing one can cost the connection. Names count only in patterns about addresses,
    because a file may be called "test".
    """
    known = [(_parse(address), OWN) for address in own if address.strip(SPACE)] + _KNOWN_PARSED
    structure = without_values(pattern)
    is_text = "[" not in pattern  # an address without any STIX around it
    about_addresses = is_text or bool(_ADDRESS.search(structure))
    values = [m[2] for m in LITERAL.finditer(pattern) if m[2] is not None and not m[1]]
    targets = (_target(v, "url:value" in structure) for v in ([pattern] if is_text else values))
    named = (t for t in targets if t and (about_addresses or not isinstance(t, str)))
    if match := next((name for t in named for address, name in known if _overlap(t, address)), None):
        return match
    is_open = _NEGATION.search(structure) or (about_addresses and _WILDCARD.search(structure))
    return MORE if is_open and not is_text else None
