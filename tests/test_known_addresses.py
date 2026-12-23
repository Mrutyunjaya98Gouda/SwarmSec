"""Indicators that would hurt whoever blocks them."""

import json
from pathlib import Path

import pytest

from swarmsec.node.known_addresses import known_address

VECTORS = json.loads((Path(__file__).parent / "vectors/known_addresses.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("pattern, own, expected", VECTORS)
def test_the_cases_shared_with_the_desktop_app(pattern, own, expected):
    assert known_address(pattern, own) == expected
