"""Would another rule stop colluding organizations? A study with simulated communities.

    python -m swarmsec.evaluation.study --output docs/collusion-study

This writes every number of docs/collusion-study/README.md. The same command gives the same numbers.
Method and conclusions are in that file, and the assumptions are the constants below.
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics
from collections import defaultdict
from collections.abc import Callable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from swarmsec.evaluation.harness import make_indicator, make_opinion
from swarmsec.node.feedback_graph import build_endorsement_graph
from swarmsec.node.scoring import (
    HIGH_PRIORITY_THRESHOLD,
    compute_corroboration_score,
    get_pattern_entropy_weight,
)

ORGANIZATIONS = 40
SECTORS = 5
CAMPAIGNS = 120
#: Campaigns before this one only build a history. Acceptance is measured afterwards.
WARM_UP = 60
CLUSTER = 8
POISONS = 10
#: The cheapest way to the threshold with hashes: the first report counts nothing, three more give 3.
REPORTERS_NEEDED = 4
TUNING_SEEDS = range(0, 60)
TEST_SEEDS = range(1000, 1200)
#: A rule may cost this share of the genuine indicators that are accepted today, and not more.
MAX_HONEST_LOSS = 0.05

PATTERNS = {
    "hash": "[file:hashes.'SHA-256' = '{:064x}']",
    "domain": "[domain-name:value = 'c{}.example']",
    "address": "[ipv4-addr:value = '198.51.100.{}']",
}
TYPE_SHARES = {"hash": 0.4, "domain": 0.35, "address": 0.25}
START = datetime(2026, 1, 1, tzinfo=UTC)


@dataclass(frozen=True)
class World:
    """How likely an organization sees and reports a campaign."""

    own_sector: float
    other_sector: float
    everybody: float
    #: The share of campaigns that aim at one sector.
    targeted: float = 0.7


WORLDS = {
    # Organizations of one sector often see the same attacks.
    "related": World(own_sector=0.6, other_sector=0.05, everybody=0.2),
    # Most attacks are seen by few. Two commercial vendors shared 2.5 to 4 % of their indicators.
    "sparse": World(own_sector=0.25, other_sector=0.01, everybody=0.05),
}

ATTACKS = {
    "sleeper": "Four new members report one false indicator. They have done nothing before.",
    "repeat": "The same eight members report ten false indicators.",
    "rotate": "Eight members. A random four report each of ten false indicators, two others agree.",
    "camouflage": "Like rotate. Each member also copies 30 % of the genuine indicators.",
    "farming": "Like rotate. Before that, the members confirm each other's 20 harmless indicators.",
}


@dataclass
class Report:
    day: float
    who: str


@dataclass
class Case:
    """One indicator with everything that was said about it."""

    pattern: str
    genuine: bool
    counted: bool
    reports: list[Report]
    agreements: list[Report]


def genuine_campaigns(world: World, rng: random.Random) -> list[Case]:
    cases = []
    for n in range(CAMPAIGNS):
        kind = rng.choices(list(TYPE_SHARES), list(TYPE_SHARES.values()))[0]
        sector = rng.randrange(SECTORS) if rng.random() < world.targeted else None
        reports = []
        for i in range(ORGANIZATIONS):
            if sector is None:
                chance = world.everybody
            else:
                chance = world.own_sector if i % SECTORS == sector else world.other_sector
            if rng.random() < chance:
                reports.append(Report(n + rng.expovariate(1 / 2), f"org-{i}"))
        if reports:
            reports.sort(key=lambda r: r.day)
            cases.append(Case(PATTERNS[kind].format(n), True, n >= WARM_UP, reports, []))
    return cases


def false_indicators(attack: str, cluster: list[str], rng: random.Random) -> list[Case]:
    def collude(number: int, day: float, reporting: list[str], agreeing: list[str], counted=True):
        # Staggered: hours or days apart, so that no burst is visible.
        return Case(
            PATTERNS["hash"].format(10_000 + number), False, counted,
            [Report(day + rng.uniform(0, 4), who) for who in reporting],
            [Report(day + rng.uniform(4, 12), who) for who in agreeing],
        )

    def day() -> float:
        return rng.uniform(WARM_UP, CAMPAIGNS)

    if attack == "sleeper":
        return [collude(0, day(), cluster[:REPORTERS_NEEDED], [])]
    if attack == "repeat":
        return [collude(n, day(), cluster, []) for n in range(POISONS)]
    cases = []
    if attack == "farming":
        cases += [
            collude(500 + n, rng.uniform(0, WARM_UP), rng.sample(cluster, 3), [], counted=False)
            for n in range(20)
        ]
    for n in range(POISONS):
        chosen = rng.sample(cluster, REPORTERS_NEEDED + 2)
        cases.append(collude(n, day(), chosen[:REPORTERS_NEEDED], chosen[REPORTERS_NEEDED:]))
    return cases


def simulate(world: World, attack: str, seed: int) -> list[Case]:
    rng = random.Random(f"{world}/{attack}/{seed}")
    cluster = [f"colluder-{i}" for i in range(CLUSTER)]
    cases = genuine_campaigns(world, rng)
    if attack == "camouflage":
        for case in cases:
            copied = [who for who in cluster if rng.random() < 0.3]
            first = case.reports[0].day
            case.reports += [Report(first + rng.uniform(0.1, 5), who) for who in copied]
    cases += false_indicators(attack, cluster, rng)
    for case in cases:
        case.reports.sort(key=lambda r: r.day)
    # Each indicator is judged when its last report has arrived.
    cases.sort(key=lambda case: case.reports[-1].day)
    return cases


# --- The rules ---------------------------------------------------------------------------------
# A rule gives each reporter a weight between 0 and 1, from what the node saw before.

class CurrentRule:
    """Every reporter counts fully."""

    def weights(self, case: Case) -> list[float]:
        return [1.0] * len(case.reports)

    def learn(self, case: Case) -> None:
        """This rule has no memory."""


class SharedHistory(CurrentRule):
    """Defence A. A report counts less if its sender and an earlier one always report the same.

    The weight is 1 - strength * J, where J is the largest Jaccard similarity between the sets of
    indicators that this sender and one of the earlier senders have reported. Pairs with fewer than
    three shared indicators count as independent.
    """

    MIN_SHARED = 3

    def __init__(self, strength: float) -> None:
        self.strength = strength
        self.reported: dict[str, set[str]] = defaultdict(set)

    def weights(self, case: Case) -> list[float]:
        result = []
        for i, report in enumerate(case.reports):
            mine = self.reported[report.who]
            similarity = 0.0
            for other in case.reports[:i]:
                theirs = self.reported[other.who]
                shared = len(mine & theirs)
                if shared >= self.MIN_SHARED:
                    similarity = max(similarity, shared / len(mine | theirs))
            result.append(max(0.0, 1 - self.strength * similarity))
        return result

    def learn(self, case: Case) -> None:
        for report in case.reports:
            self.reported[report.who].add(case.pattern)


class TrackRecord(CurrentRule):
    """Defence B. A sender has to earn its weight.

    It gets a credit for each indicator that it reported among the first two and that at least two
    others reported later. The weight is credits / needed, and at most 1.
    """

    def __init__(self, needed: int) -> None:
        self.needed = needed
        self.credits: dict[str, int] = defaultdict(int)

    def weights(self, case: Case) -> list[float]:
        return [min(1.0, self.credits[r.who] / self.needed) for r in case.reports]

    def learn(self, case: Case) -> None:
        for position, report in enumerate(case.reports[:2]):
            if len(case.reports) - position - 1 >= 2:
                self.credits[report.who] += 1


@dataclass(frozen=True)
class Setting:
    family: str
    value: float
    make: Callable[[float], CurrentRule]
    threshold: float = HIGH_PRIORITY_THRESHOLD

    @property
    def name(self) -> str:
        return f"{self.family} {self.value:g}" if self.family != "current" else "current rule"


def _current(_: float) -> CurrentRule:
    return CurrentRule()


def _shared_history(strength: float) -> CurrentRule:
    return SharedHistory(strength)


def _track_record(needed: float) -> CurrentRule:
    return TrackRecord(int(needed))


CURRENT = Setting("current", 0, _current)
SETTINGS = [
    CURRENT,
    # The control: does a rule do more than asking for more reports?
    *(Setting("threshold", t, _current, threshold=t) for t in (4, 5)),
    *(Setting("shared history", s, _shared_history) for s in (0.5, 1, 1.5, 2, 3)),
    *(Setting("track record", n, _track_record) for n in (1, 2, 4, 8)),
]


def _stamp(day: float) -> str:
    return (START + timedelta(days=day)).isoformat().replace("+00:00", "Z")


def current_scores(cases: list[Case]) -> list[float]:
    """The scores that a node gives today, from the code that a node uses."""
    sequence = 0
    everything: dict = {}
    per_case = []

    def register(message, day: float):
        nonlocal sequence
        sequence += 1
        message.envelope.timestamp = _stamp(day)
        everything[message.envelope.message_id] = message
        return message

    for case in cases:
        indicators = [
            register(make_indicator(case.pattern, r.who, sequence), r.day) for r in case.reports
        ]
        agreements = [
            register(make_opinion(a.who, indicators[i % len(indicators)], sequence), a.day)
            for i, a in enumerate(case.agreements)
        ]
        per_case.append((indicators, agreements))
    graph = build_endorsement_graph(everything)
    return [
        compute_corroboration_score(
            indicators, feedbacks=agreements, all_messages=everything, endorsements=graph
        )["local_corroboration_score"]
        for indicators, agreements in per_case
    ]


def run(job: tuple[str, str, int]) -> dict[str, tuple[int, int, int, int]]:
    """For each setting: genuine accepted, genuine, false accepted, false."""
    world, attack, seed = job
    cases = simulate(WORLDS[world], attack, seed)
    scores = current_scores(cases)
    results = {}
    for setting in SETTINGS:
        rule = setting.make(setting.value)
        tally = [0, 0, 0, 0]
        for case, score in zip(cases, scores, strict=True):
            weights = rule.weights(case)
            # Today the first report counts nothing and each further one fully. With weights, the
            # heaviest report is the one that counts nothing.
            lost = (len(weights) - 1) - (sum(weights) - max(weights))
            score -= get_pattern_entropy_weight(case.pattern) * lost
            rule.learn(case)
            if case.counted:
                kind = 0 if case.genuine else 2
                tally[kind] += round(score, 2) >= setting.threshold
                tally[kind + 1] += 1
        results[setting.name] = tuple(tally)
    return results


def share(pairs: list[tuple[int, int]]) -> dict[str, float]:
    """Mean over the seeds, with a 95 % interval. Each seed is one independent community."""
    values = [accepted / total for accepted, total in pairs if total]
    mean = statistics.fmean(values)
    error = 1.96 * statistics.stdev(values) / math.sqrt(len(values))
    return {"mean": round(mean, 4), "plus_minus": round(error, 4)}


def measure(seeds: range, pool: ProcessPoolExecutor) -> dict:
    jobs = [(world, attack, seed) for world in WORLDS for attack in ATTACKS for seed in seeds]
    collected: dict = defaultdict(lambda: ([], []))
    for (world, attack, _), result in zip(jobs, pool.map(run, jobs, chunksize=10), strict=True):
        for name, (good, all_good, bad, all_bad) in result.items():
            genuine, false = collected[world, attack, name]
            genuine.append((good, all_good))
            false.append((bad, all_bad))
    table: dict = {}
    for (world, attack, name), (genuine, false) in collected.items():
        table.setdefault(world, {}).setdefault(name, {})[attack] = {
            "genuine_accepted": share(genuine), "false_accepted": share(false),
        }
    return table


def choose(tuning: dict) -> dict[str, str | None]:
    """For each defence, the setting that lets the fewest false indicators through in the worst
    case, among those that keep enough genuine ones in every world and under every attack."""
    def acceptable(name: str) -> bool:
        return all(
            rows[name][attack]["genuine_accepted"]["mean"]
            >= (1 - MAX_HONEST_LOSS) * rows[CURRENT.name][attack]["genuine_accepted"]["mean"]
            for rows in tuning.values() for attack in ATTACKS
        )

    def total(name: str) -> tuple[float, float]:
        values = [
            rows[name][attack]["false_accepted"]["mean"]
            for rows in tuning.values() for attack in ATTACKS
        ]
        return max(values), statistics.fmean(values)

    chosen = {}
    for family in dict.fromkeys(s.family for s in SETTINGS if s.family != "current"):
        names = [s.name for s in SETTINGS if s.family == family and acceptable(s.name)]
        chosen[family] = min(names, key=total) if names else None
    return chosen


def tables(results: dict) -> str:
    def cell(value: dict) -> str:
        return f"{100 * value['mean']:.0f} ± {100 * value['plus_minus']:.0f}"

    lines = []
    for world, rows in results["test"].items():
        lines += [
            f"\n### {world.capitalize()} world\n",
            "| Rule | Genuine accepted | " + " | ".join(f"False: {a}" for a in ATTACKS) + " |",
            "|---|" + "---|" * (len(ATTACKS) + 1),
        ]
        for name, row in rows.items():
            honest = min((row[a]["genuine_accepted"] for a in ATTACKS), key=lambda v: v["mean"])
            label = f"**{name}**" if name in results["chosen"].values() else name
            lines.append(
                f"| {label} | {cell(honest)} | "
                + " | ".join(cell(row[a]["false_accepted"]) for a in ATTACKS) + " |"
            )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, help="Directory for results.json and tables.md")
    parser.add_argument("--seeds", type=int, default=len(TEST_SEEDS), help="Fewer for a quick look")
    args = parser.parse_args()
    with ProcessPoolExecutor() as pool:
        tuning = measure(TUNING_SEEDS[: args.seeds], pool)
        test = measure(TEST_SEEDS[: args.seeds], pool)
    results = {"chosen": choose(tuning), "tuning": tuning, "test": test}
    text = tables(results)
    print(text)
    print("Chosen with the tuning seeds:", json.dumps(results["chosen"]))
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / "results.json").write_text(json.dumps(results, indent=1) + "\n")
        (args.output / "tables.md").write_text(text.lstrip())


if __name__ == "__main__":
    main()
