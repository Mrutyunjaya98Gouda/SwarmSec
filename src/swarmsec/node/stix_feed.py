"""The feed for other programs: a STIX 2.1 bundle that every reader accepts.

A member can put any text into most fields of a report. The ranking shows it as it is, but one bad
object can make a program refuse a whole bundle. So only indicators that are certainly valid get in.
"""

import re
from collections.abc import Iterable
from uuid import uuid4

from swarmsec.crypto.timeutil import parse_iso8601
from swarmsec.node.models import StixIndicator

_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?Z", re.ASCII)
_ID = re.compile(r"indicator--[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_TEXT = r"'(?:[^'\\]|\\['\\])*'"
_ORDERED = rf"(?:{_TEXT}|-?\d{{1,15}}(?:\.\d{{1,15}})?)"
_VALUE = rf"(?:{_ORDERED}|true|false)"
_OBJECT = r"[a-z][a-z0-9-]{2,249}:"
_STEP = rf"(?:\.(?:[A-Za-z_][A-Za-z0-9_-]*|{_TEXT})|\[(?:\d{{1,9}}|\*)\])"
_TEST = (
    rf"(?!{_OBJECT}[^\s=!<>]*hashes){_OBJECT}[A-Za-z_][A-Za-z0-9_-]*{_STEP}*\s*"
    rf"(?:(?:=|!=)\s*{_VALUE}|(?:<=|>=|<|>)\s*{_ORDERED}"
    rf"|\s(?:LIKE|ISSUBSET|ISSUPERSET)\s+{_TEXT}|\sIN\s*\(\s*{_VALUE}(?:\s*,\s*{_VALUE})*\s*\))"
)


def _hash_test(name: str, digits: int) -> str:
    """Readers refuse a hash of the wrong length. The stix2 library also refuses a list with one."""
    return rf"{_OBJECT}(?:[a-z_]+\.)*hashes\.{name}\s*!?=\s*'[0-9A-Fa-f]{{{digits}}}'"


_TESTS = "|".join([
    _TEST,
    _hash_test("(?:MD5|'MD5')", 32),
    _hash_test("(?:SHA1|'SHA-?1')", 40),
    _hash_test("(?:SHA256|'SHA-?256')", 64),
    _hash_test("(?:SHA512|'SHA-?512')", 128),
])
# One observation. STIX has more, such as FOLLOWEDBY. Those stay in the ranking only.
_PATTERN = re.compile(rf"\[\s*(?:{_TESTS})(?:\s+(?:AND|OR)\s+(?:{_TESTS}))*\s*\]", re.ASCII)


def _times_are_valid(indicator: StixIndicator) -> bool:
    times = (indicator.created, indicator.modified, indicator.valid_from)
    if not all(_TIME.fullmatch(t) for t in times):
        return False
    try:
        created, modified, _ = map(parse_iso8601, times)
    except (ValueError, OverflowError):
        return False
    return created <= modified


def is_exportable(indicator: StixIndicator) -> bool:
    return (
        indicator.pattern_type == "stix"
        and _ID.fullmatch(indicator.id) is not None
        and _PATTERN.fullmatch(indicator.pattern) is not None
        and _times_are_valid(indicator)
    )


def bundle(indicators: Iterable[StixIndicator]) -> dict:
    objects = []
    for indicator in filter(is_exportable, indicators):
        item = indicator.model_dump(mode="json", exclude_none=True)
        # STIX wants a name and at least one other field in each reference.
        item["external_references"] = [
            r for r in item["external_references"] if r["source_name"] and len(r) > 1
        ]
        objects.append({k: v for k, v in item.items() if v != []} | {"spec_version": "2.1"})
    result = {"type": "bundle", "id": f"bundle--{uuid4()}"}
    return result | {"objects": objects} if objects else result
