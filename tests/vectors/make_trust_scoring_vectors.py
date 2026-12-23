"""Adds random cases to trust_scoring_vectors.json, with the Python node's answers.

The cases written by hand stay as they are. The desktop app must give the same answers:

    python -m tests.vectors.make_trust_scoring_vectors            # renews the 40 committed cases
    python -m tests.vectors.make_trust_scoring_vectors 5000 /tmp/many.json
    SWARMSEC_TRUST_VECTORS=/tmp/many.json npx vitest run --config desktop/vitest.config.ts sharedVectors
"""

import json
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from swarmsec.node.scoring import get_pattern_entropy_weight
from tests.test_shared_vectors import score_vector

VECTORS = Path(__file__).with_name("trust_scoring_vectors.json")
START = datetime(2026, 5, 1, tzinfo=UTC)
ADDRESSES = [
    "https://feed.example/a", "https://FEED.example:443/b?c#d", "http://feed.example:8080", "feed.example/x",
    "feed.example", "https://user:pw@other.example/", "https://other.example", "//other.example/a",
    "https://feed.example?x=/y", "mailto:a@b.example", "x:/y", "https:///path", " https://feed.example/ ",
]
PATTERNS = [
    "[ipv4-addr:value = '203.0.113.1']", "[domain-name:value = 'evil.example']", "e" * 64, " " + "E" * 64,
    "[file:hashes.'SHA-256' = 'aa']", "[file:hashes.MD5 = 'aa' AND file:name = 'x']", "[mutex:name = 'x']",
    "[windows-registry-key:key = 'HKLM']", "[network-traffic:src_port = 4444]", "[process:name = 'x']",
    "[x509-certificate:hashes.'SHA-1' = 'aa']", "[x-jarm:value = 'aa']",
    *(f"[url:value = '{address}']" for address in ADDRESSES),
    "[url:value = 'https://a.example' OR url:value='https://b.example/x']",
]
# For the weight only. Each tries to weigh more than it should.
DECORATED = [
    "[ipv4-addr:value = '198.41.0.4' AND x:text = 'windows-registry-key network-traffic:dst_port jarm']",
    "[ipv4-addr:value = '198.41.0.4' /* windows-registry-key jarm */]", "[ipv4-addr:value = '1' /* md5",
    "[ipv4-addr:value = '198.41.0.4' OR file:hashes.'SHA-256' = 'aa']", "[domain-name:value = 'md5.net']",
    "[windows-registry-key:key = 'a' AND network-traffic:dst_port = 1 AND x509-certificate:hashes.MD5 = 'a']",
    "[file:name = 'it\\'s md5']", "[file:name = 'md5", "[file:hashes.'SHA-256' = 'aa'\tAND file:size = 1]",
    "[url:value = 'https://a.net/x' AND file:name = 'x']", "[x:android = 'a']", "[domain-name:value = '\u0130 md5']",
]
WORDS = ["Loader", "loader", "of\tthe", "same", "campaign", "\u00e9t\u00e9", "x\u00a0y", "seen", "twice", " "]


def time(rng: random.Random) -> str:
    # Whole hours on few days, so that equal times and bursts are common.
    moment = START + timedelta(days=rng.choice([0, 0, 1, 9]), hours=rng.randrange(4), minutes=rng.choice([0, 0, 4, 30]))
    return moment.isoformat().replace("+00:00", "Z")


def random_case(number: int) -> dict:
    rng = random.Random(number)
    patterns = rng.sample(PATTERNS, 2)
    senders = [f"peer-{i:012d}" for i in range(rng.randint(2, 7))]
    messages, indicators = [], []

    def add(kind: str, payload: dict) -> None:
        n = len(messages)
        message = {
            "kind": kind, "credential_id": rng.choice(senders), "timestamp": time(rng),
            "message_id": f"msg-{rng.randrange(10**9):09d}-{n}",
            "payload": {"id": f"{kind}--{number:08x}-0000-4000-8000-{n:012x}", "tlp": "GREEN", **payload},
        }
        if rng.random() < 0.3:
            message["first_seen"] = time(rng)
        messages.append(message)

    for i in range(rng.randint(1, 8)):
        payload = {"pattern": patterns[0 if i == 0 else rng.random() < 0.3], "external_references": [
            {"source_name": "x", "url": rng.choice(ADDRESSES)} for _ in range(rng.choice([0, 0, 1, 1, 2]))
        ]}
        if rng.random() < 0.5:
            payload["name"] = " ".join(rng.choices(WORDS, k=rng.randint(1, 6)))
        add("indicator", payload)
        indicators.append(messages[-1])
    for _ in range(rng.randint(0, 12)):
        targets = rng.sample(indicators, rng.randint(1, min(2, len(indicators))))
        add("opinion", {
            "opinion": rng.choice(["agree", "agree", "strongly-agree", "neutral", "disagree", "strongly-disagree"]),
            "object_refs": [rng.choice([t["payload"]["id"], t["message_id"]]) for t in targets],
        })
    case = {"name": f"random-{number}", "target_pattern": patterns[0], "messages": messages}
    return {**case, "expected": score_vector(case)}


def main(count: int | str = 40, target: str = str(VECTORS)) -> None:
    data = json.loads(VECTORS.read_text())
    by_hand = [v for v in data["scoring_vectors"] if not v["name"].startswith("random-")]
    data["scoring_vectors"] = by_hand + [random_case(n) for n in range(int(count))]
    patterns = dict.fromkeys([case["pattern"] for case in data["entropy_cases"]] + PATTERNS + DECORATED)
    data["entropy_cases"] = [{"pattern": p, "expected": get_pattern_entropy_weight(p)} for p in patterns]
    Path(target).write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:])
