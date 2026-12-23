"""Feedback graph and correlated-evidence down-weighting logic.

This module builds an endorsement graph from Opinion messages and computes
down-weighting penalties to detect coordinated feedback from dense clusters
of mutually-endorsing pseudonyms.

Terminology per AGENTS.md:
  - "Correlated-evidence down-weighting," not "collusion detection."
  - "Credentialed collusion resistance," not "Sybil resistance."
"""

import math
from collections.abc import Collection

from swarmsec.node.models import SwarmSecMessage


def build_endorsement_graph(
    all_messages: dict[str, SwarmSecMessage], revoked: Collection[str] = ()
) -> tuple[dict[str, dict[str, int]], dict[str, int]]:
    """
    Builds a directed graph of who endorsed whom, without the members in ``revoked``.

    Returns:
      graph: giver_cred -> (target_cred -> count)
      totals: giver_cred -> total_endorsements_given
    """
    graph: dict[str, dict[str, int]] = {}
    totals: dict[str, int] = {}

    messages = [m for m in all_messages.values() if m.envelope.credential_id not in revoked]

    # First, map indicator IDs to their creator's credential ID
    indicator_creators: dict[str, str] = {}
    for msg in messages:
        if msg.payload.type == "indicator":
            indicator_creators[msg.payload.id] = msg.envelope.credential_id
            indicator_creators[msg.envelope.message_id] = msg.envelope.credential_id

    # Then, tally the feedback (Opinions)
    for msg in messages:
        if msg.payload.type == "opinion":
            giver = msg.envelope.credential_id

            for target_indicator_id in msg.payload.object_refs:
                target_cred = indicator_creators.get(target_indicator_id)
                if target_cred and target_cred != giver:  # Don't count self-endorsement
                    if giver not in graph:
                        graph[giver] = {}
                        totals[giver] = 0
                    graph[giver][target_cred] = graph[giver].get(target_cred, 0) + 1
                    totals[giver] += 1

    return graph, totals


def get_repeated_voices(
    givers: Collection[str], reporters: Collection[str], graph: dict[str, dict[str, int]]
) -> set[str]:
    """
    Find members who say the same thing as a group that only endorses itself.

    ``givers`` gave the same verdict on one indicator, and ``reporters`` reported it. A giver belongs
    to a group if it endorsed at least two other members, and each of them endorsed it back and is
    among the givers. One voice of a group counts, or none if a reporter belongs to it too.

    A member can add links that point to others, but not links that others give. So this asks for
    links in both directions, and for all of a giver's endorsements. Otherwise a single member could
    make independent givers look like a group. Those with the fewest links are counted first.
    """
    givers, reporters = set(givers), set(reporters)
    others = {giver: graph.get(giver, {}).keys() - reporters for giver in givers}
    links = {g: {o for o in others[g] if o in givers and g in graph.get(o, {})} for g in givers}
    counted: set[str] = set()
    repeated: set[str] = set()
    for giver in sorted(givers, key=lambda g: (len(links[g]), g)):
        in_group = len(others[giver]) >= 2 and links[giver] == others[giver]
        with_reporter = any(giver in graph.get(r, {}) for r in graph.get(giver, {}).keys() & reporters)
        if in_group and (with_reporter or links[giver] & counted):
            repeated.add(giver)
        else:
            counted.add(giver)
    return repeated


def get_feedback_weight(
    giver_cred: str,
    target_cred: str,
    graph: dict[str, dict[str, int]],
    totals: dict[str, int],
    repeated: Collection[str] | None = None,
) -> float:
    """
    Computes the weight of feedback from giver_cred toward target_cred.

    ``repeated`` is the result of ``get_repeated_voices`` for one indicator. Without it, everybody
    who endorsed the target is compared.

    Down-weights when any of these signals are present:
      1. Repeat endorsement: giver endorses the same target multiple times.
      2. Mutual endorsement: target also endorses the giver (bidirectional edge).
      3. Repeated voice: the giver belongs to a group that only endorses itself, and another
         voice of the group already counts.

    Formula:
      repeat_penalty = (endorsements_to_target - 1) / max(1, total - 1)
      mutual_penalty = amplifier based on target->giver edge weight
      final_weight = 0 for a repeated voice, otherwise
                     max(0, 1 - repeat_penalty - mutual_amplification)
    """
    if repeated is None:
        givers = [giver for giver, targets in graph.items() if target_cred in targets]
        repeated = get_repeated_voices(givers, {target_cred}, graph)
    if giver_cred in repeated:
        return 0.0

    giver_graph = graph.get(giver_cred, {})
    endorsements_to_target = giver_graph.get(target_cred, 0)
    total_endorsements = totals.get(giver_cred, 0)

    # --- Signal 1: Repeat endorsement penalty ---
    if endorsements_to_target <= 1 or total_endorsements <= 1:
        repeat_penalty = 0.0
    else:
        repeat_penalty = (endorsements_to_target - 1) / (total_endorsements - 1)

    # --- Signal 2: Mutual endorsement amplification ---
    target_graph = graph.get(target_cred, {})
    target_total = totals.get(target_cred, 0)
    target_to_giver = target_graph.get(giver_cred, 0)

    mutual_penalty = 0.0
    if target_to_giver > 0:
        if target_total > 1 and target_to_giver > 1:
            mutual_penalty = (target_to_giver - 1) / (target_total - 1)
        else:
            # Even a single mutual endorsement is a weak signal
            mutual_penalty = 0.1

    # Amplify repeat penalty by mutual signal
    mutual_amplification = repeat_penalty * mutual_penalty

    final_weight = max(0.0, 1.0 - repeat_penalty - mutual_amplification)

    return math.floor(final_weight * 100 + 0.5) / 100  # rounds like the desktop app
