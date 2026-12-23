"""The simulation itself. CI also repeats the whole study and compares it with the published numbers."""

import pytest

from swarmsec.evaluation.study import (
    ATTACKS,
    WORLDS,
    Case,
    Report,
    SharedHistory,
    TrackRecord,
    current_scores,
    run,
    simulate,
)


def case(name, *who):
    return Case(f"[file:name = '{name}']", True, True, [Report(i, w) for i, w in enumerate(who)], [])


@pytest.mark.parametrize("attack", ATTACKS)
def test_the_same_seed_gives_the_same_result(attack):
    first = run(("related", attack, 7))
    assert run(("related", attack, 7)) == first
    assert simulate(WORLDS["related"], attack, 7) != simulate(WORLDS["related"], attack, 8)


def test_the_first_report_counts_nothing_and_the_others_their_weight():
    cases = [c for c in simulate(WORLDS["related"], "sleeper", 1) if "file:hashes" in c.pattern]
    for one, score in zip(cases, current_scores(cases), strict=True):
        assert score == len(one.reports) - 1


def test_shared_history_lowers_the_weight_of_pairs_that_always_agree():
    rule = SharedHistory(1)
    for n in range(3):
        rule.learn(case(n, "a", "b"))
        rule.learn(case(f"alone {n}", "c"))
    assert rule.weights(case("new", "a", "b", "c")) == [1, 0, 1]
    assert rule.weights(case("new", "c", "b", "a")) == [1, 1, 0]


def test_track_record_gives_no_credit_for_late_or_unconfirmed_reports():
    rule = TrackRecord(2)
    rule.learn(case(1, "early", "second", "third", "late"))
    rule.learn(case(2, "alone"))
    assert rule.weights(case(3, "early", "second", "third", "late", "alone")) == [0.5, 0.5, 0, 0, 0]
