"""The ranking of what a node knows, and what an analyst asks about it."""

import os
from collections.abc import Collection, Iterable
from typing import NamedTuple

from swarmsec.node.feedback_graph import (
    build_endorsement_graph,
    get_feedback_weight,
    get_repeated_voices,
)
from swarmsec.node.known_addresses import known_address
from swarmsec.node.models import SwarmSecMessage
from swarmsec.node.scoring import HIGH_PRIORITY_THRESHOLD, compute_corroboration_score


def warning_for(pattern: str) -> str | None:
    own = os.environ.get("SWARMSEC_OWN_ADDRESSES", "").split(",")
    if name := known_address(pattern, own):
        return f"Do not block this without a check. It is, or contains, {name}."
    return None


class Snapshot(NamedTuple):
    """What a node knows at one moment. A thread can read it while the node goes on."""

    messages: dict[str, SwarmSecMessage]
    first_seen: dict[str, str]
    indicators: dict[str, list[str]]  # pattern -> message IDs
    feedbacks: dict[str, list[str]]  # ID of an indicator or message -> message IDs
    revoked: Collection[str]

    def not_revoked(self, message_ids: Iterable[str]) -> list[SwarmSecMessage]:
        messages = [self.messages[i] for i in message_ids if i in self.messages]
        return [m for m in messages if m.envelope.credential_id not in self.revoked]

    def feedback_on(self, messages: list[SwarmSecMessage]) -> list[SwarmSecMessage]:
        ids = dict.fromkeys(
            feedback
            for message in messages
            for target in (message.payload.id, message.envelope.message_id)
            for feedback in self.feedbacks.get(target, ())
        )
        return self.not_revoked(ids)

    def score(self, messages: list[SwarmSecMessage], feedback: list[SwarmSecMessage], endorsements=None) -> dict:
        return compute_corroboration_score(
            messages,
            feedbacks=feedback,
            all_messages=self.messages if feedback else None,
            revoked_credentials=self.revoked,
            first_seen=self.first_seen,
            endorsements=endorsements,
        )

    def query(self, pattern: str) -> dict:
        messages = self.not_revoked(self.indicators[pattern])
        return self.score(messages, self.feedback_on(messages)) | {
            "sources": list(self.indicators[pattern]),
            "pattern": pattern,
            "warning": warning_for(pattern),
        }

    def rank(self) -> list[dict]:
        """All indicators, the highest score first and then the latest."""
        endorsements = build_endorsement_graph(self.messages, self.revoked)
        items = []
        for pattern, message_ids in self.indicators.items():
            messages = self.not_revoked(message_ids)
            if not messages:
                continue
            feedback = self.feedback_on(messages)
            score = self.score(messages, feedback, endorsements)
            times = [m.envelope.timestamp for m in messages]
            items.append({
                "pattern": pattern,
                "warning": warning_for(pattern),
                "local_corroboration_score": score["local_corroboration_score"],
                "status": score["status"],
                "independent_sources": score["independent_sources"],
                "flags": score["flags"],
                "downweighted": "feedback_downweighted" in score["flags"],
                "reports_count": len(messages),
                "feedback_count": len(feedback),
                "first_seen": min(times),
                "last_seen": max(times),
                "sources": [m.envelope.message_id for m in messages],
                "indicator_ids": [m.payload.id for m in messages],
                "identities": list({m.envelope.credential_id for m in messages}),
            })
        items.sort(key=lambda x: (x["local_corroboration_score"], x["last_seen"]), reverse=True)
        return items

    def peers(self, feed: list[dict]) -> dict[str, dict[str, int]]:
        """Count what each peer reported. These counts are not a score and change no ranking."""
        peers: dict[str, dict[str, int]] = {}

        def of(peer: str) -> dict[str, int]:
            nothing = {"reports": 0, "high_trust_contributions": 0, "flagged_contributions": 0}
            return peers.setdefault(peer, nothing)

        for item in feed:
            for peer in item["identities"]:
                counts = of(peer)
                counts["reports"] += 1
                counts["high_trust_contributions"] += (
                    item["local_corroboration_score"] >= HIGH_PRIORITY_THRESHOLD
                )
                counts["flagged_contributions"] += item["downweighted"]
        # Also those who only gave opinions.
        for message in self.messages.values():
            peer = message.envelope.credential_id
            if message.payload.type == "opinion" and peer not in self.revoked:
                of(peer)
        return peers

    def topology(self, feed: list[dict]) -> dict:
        """Who endorsed whom and who reported what, for a drawing."""
        graph, totals = build_endorsement_graph(self.messages, self.revoked)
        givers: dict[str, list[str]] = {}
        for giver, targets in graph.items():
            for target in targets:
                givers.setdefault(target, []).append(giver)
        repeated = {target: get_repeated_voices(g, {target}, graph) for target, g in givers.items()}
        endorsement_edges = []
        for giver, targets in graph.items():
            for target, count in targets.items():
                weight = get_feedback_weight(giver, target, graph, totals, repeated[target])
                endorsement_edges.append({
                    "source": giver,
                    "target": target,
                    "count": count,
                    "weight": weight,
                    "downweighted": weight < 1.0,
                })
        sighting_edges = []
        for item in feed:
            counts: dict[str, int] = {}
            for message in self.not_revoked(item["sources"]):
                peer = message.envelope.credential_id
                counts[peer] = counts.get(peer, 0) + 1
            for peer, count in counts.items():
                sighting_edges.append({
                    "source": peer,
                    "target": f"ind::{item['pattern']}",
                    "pattern": item["pattern"],
                    "count": count,
                    "downweighted": item["downweighted"],
                })
        return {
            "peers": self.peers(feed),
            "indicators": feed,
            "sighting_edges": sighting_edges,
            "endorsement_edges": endorsement_edges,
        }
