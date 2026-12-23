"""Finds indicators that would hurt their reader: private and reserved addresses, public DNS
servers, and what the operator's own organization uses. Blocking them breaks things, whoever
reports them. The score stays as it is. The same as desktop/shared/knownAddresses.ts.
"""

import json
import re
from collections.abc import Iterable
from importlib.resources import files
from ipaddress import IPv4Network, IPv6Network, ip_network

from swarmsec.node.scoring import host_and_path

_VALUE = re.compile(r"(ipv4-addr|ipv6-addr|domain-name|url):value\s*=\s*'((?:[^'\\]|\\.)+)'", re.I)
_KNOWN: list[tuple[str, str]] = json.loads(
    files("swarmsec.node").joinpath("known_addresses.json").read_text(encoding="utf-8")
)
OWN = "one of your own addresses"


def _parse(text: str) -> IPv4Network | IPv6Network | str:
    """A network, or a domain name if it is none."""
    name = text.strip().lower().rstrip(".")
    try:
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


def known_address(pattern: str, own: Iterable[str] = ()) -> str | None:
    """Say what a STIX pattern points at if that is a well-known or an own address."""
    known = [(_parse(address), OWN) for address in own if address.strip()] + _KNOWN_PARSED
    for kind, quoted in _VALUE.findall(pattern):
        value = re.sub(r"\\(.)", r"\1", quoted)
        if kind.lower() == "url":
            host = re.sub(r"^.*@", "", host_and_path(value)[0])
            value = re.sub(r":\d*$", "", host)
            value = value[1:-1] if value.startswith("[") and value.endswith("]") else value
        target = _parse(value)
        for address, name in known:
            if target and _overlap(target, address):
                return name
    return None
