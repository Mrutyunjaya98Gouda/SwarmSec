"""Trust scoring and corroboration logic for SwarmSec.

Fixed-parameter, deterministic formula (never randomized per node, never an
ensemble — per AGENTS.md). Output terminology uses "local corroboration score"
and "trust ranking" (never "confidence").
"""

import math
import re
from datetime import datetime

from swarmsec.crypto.timeutil import parse_iso8601
from swarmsec.node.models import SwarmSecMessage

# Canonical corroboration thresholds shared across API, CLI, TUI, Web UI, and Evaluation
MEDIUM_CORROBORATION_THRESHOLD = 1.0
HIGH_CORROBORATION_THRESHOLD = 2.0
HIGH_PRIORITY_THRESHOLD = 3.0


# The desktop app has the same three functions in shared/trust.ts. Both sides must split addresses,
# split words and round alike, or two members see different scores for the same reports.
SPACE = " \t\r\n"  # Python and JavaScript disagree about what else is one
_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*", re.ASCII)


def host_and_path(url: str) -> tuple[str, str]:
    """Return the host with a port that is not the usual one, and the path."""
    address = url.strip(SPACE).lower()
    scheme, separator, rest = address.partition("://")
    if separator and _SCHEME.fullmatch(scheme):
        address = rest
    address = address.partition("?")[0].partition("#")[0]
    host, slash, path = address.partition("/")
    host = host.rpartition("@")[2]
    for usual in (":", ":80", ":443"):
        if host.endswith(usual):
            return host.removesuffix(usual), slash + path
    return host, slash + path


def _words(text: str) -> set[str]:
    return set(re.split(r"[ \t\r\n]+", text.lower())) - {""}


def _round(value: float) -> float:
    return math.floor(value * 100 + 0.5) / 100


# A text in quotes, or a comment. After a dot it belongs to a path, such as file:hashes.'SHA-256'.
# One without an end reaches to the end of the pattern, so that nothing is searched twice.
LITERAL = re.compile(r"(\.?)'((?:[^'\\]|\\.)*)['\\]?|/\*(?:[^*]|\*(?!/))*(?:\*/)?", re.S)

# With this, two members never reach "high corroboration" and three never cause an alert, whatever
# pattern they choose.
MAX_ENTROPY_WEIGHT = 1.4


def without_values(pattern: str) -> str:
    """The pattern in lower case, without the values that its author could fill with anything."""
    return LITERAL.sub(lambda m: m[0] if m[1] else "''", pattern).lower()


def get_pattern_entropy_weight(pattern: str) -> float:
    """
    Determine the entropy and specificity weight of a STIX pattern, from 0.5 to MAX_ENTROPY_WEIGHT.

    Only the structure counts, not the words in values. If a pattern has alternatives (OR), the
    weakest one decides, because it is enough for a match.
    """
    structure = without_values(pattern)
    raw_hash = re.fullmatch(r"[0-9a-f]{64}", structure.strip(SPACE))
    bases = [
        weight
        for weight, names in (
            (1.0, ("file:hashes", "sha-256", "md5")),
            (1.2, ("windows-registry-key", "mutex:name")),
            (0.8, ("url:value",)),
            (0.7, ("domain-name:value",)),
            (0.5, ("ipv4-addr:value", "ipv6-addr:value")),
        )
        if any(name in structure for name in names)
    ] or [1.0 if raw_hash else 0.5]
    if re.search(r"\bor\b", structure, re.ASCII):
        return min(bases)

    multiplier = 1.0

    # Composite Indicators (AND combinations)
    if re.search(r"\band\b", structure, re.ASCII):
        multiplier *= 1.2

    # Deep URI paths
    urls = re.findall(r"url:value\s*=\s*'([^']+)'", pattern.lower())
    if "url:value" in structure and any(len(host_and_path(u)[1]) > 1 for u in urls):
        multiplier *= 1.5

    # Port constraints
    if "network-traffic:dst_port" in structure or "network-traffic:src_port" in structure:
        multiplier *= 1.2

    # TLS fingerprint / JARM
    if "x509-certificate:hashes" in structure or "jarm" in structure:
        multiplier *= 1.5

    return min(MAX_ENTROPY_WEIGHT, _round(bases[0] * multiplier))


def _sent_at(message: SwarmSecMessage) -> tuple[datetime, str]:
    """The order in which messages count. The ID decides between equal times."""
    return parse_iso8601(message.envelope.timestamp), message.envelope.message_id


def _no_earlier_than_seen(message: SwarmSecMessage, first_seen: dict[str, str] | None) -> datetime:
    """An indicator is not older than the moment we got it, whatever it claims."""
    claimed = parse_iso8601(message.envelope.timestamp)
    seen = (first_seen or {}).get(message.envelope.message_id)
    return max(claimed, parse_iso8601(seen)) if seen else claimed


def _no_later_than_seen(message: SwarmSecMessage, first_seen: dict[str, str] | None) -> datetime:
    """Feedback was not given after the moment we got it, whatever it claims."""
    claimed = parse_iso8601(message.envelope.timestamp)
    seen = (first_seen or {}).get(message.envelope.message_id)
    return min(claimed, parse_iso8601(seen)) if seen else claimed


def _source_hosts(message: SwarmSecMessage) -> set[str]:
    urls = [ref.url for ref in message.payload.external_references if ref.url]
    return {host_and_path(url)[0] or url.strip(SPACE).lower() for url in urls}


def _sentiment(feedback: SwarmSecMessage) -> float:
    return {"disagree": -1.0, "strongly-disagree": -1.0, "neutral": 0.0}.get(feedback.payload.opinion, 1.0)


def compute_corroboration_score(
    messages: list[SwarmSecMessage], 
    feedbacks: list[SwarmSecMessage] = None,
    all_messages: dict = None,
    revoked_credentials: set[str] = None,
    first_seen: dict[str, str] | None = None,
    endorsements: tuple[dict, dict] | None = None,
) -> dict:
    """
    Compute the local corroboration score for a set of messages reporting the same indicator.
    
    Implements the fixed-parameter formula:
    1. Base score for a single source = 0.
    2. Additional sources (independent) add weight based on pattern entropy.
    3. A report that shares a source or its text with a counted one is not independent (weight = 0).
       Reports that name the fewest sources are counted first. Otherwise one member could name the
       sources of all others and an early date, and turn their reports into copies of its own.
    4. Revoked senders are left out before anything else.

    ``first_seen`` maps message IDs to when this node received them. Senders
    choose their own timestamps, so vesting must not rely on those alone.

    ``endorsements`` is the result of ``build_endorsement_graph(all_messages, revoked)``. Pass it when scoring
    many indicators, because building it reads every message.
    """
    revoked = revoked_credentials or set()
    messages = [m for m in messages if m.envelope.credential_id not in revoked]
    feedbacks = [f for f in feedbacks or [] if f.envelope.credential_id not in revoked]
    if not messages:
        return {
            "status": "UNKNOWN",
            "local_corroboration_score": 0.0,
            "independent_sources": 0,
            "flags": []
        }
        
    pattern = messages[0].payload.pattern
    entropy_weight = get_pattern_entropy_weight(pattern)
    
    flags = set()
    sorted_messages = sorted(messages, key=_sent_at)

    # One report for each member, the earliest one.
    first_reports: dict[str, SwarmSecMessage] = {}
    for msg in sorted_messages:
        first_reports.setdefault(msg.envelope.credential_id, msg)
    seen_credentials = set(first_reports)

    reports = [
        (_source_hosts(msg), _words(getattr(msg.payload, "description", "") or msg.payload.name or ""))
        for msg in first_reports.values()
    ]
    reports.sort(key=lambda report: len(report[0]))  # stable, so the earlier one of two comes first
    if len(reports) > 1 and not reports[0][0]:
        flags.add("missing_external_references")

    independent_sources_count = 0
    counted_hosts: set[str] = set()
    counted_texts: list[set[str]] = []
    for hosts, text in reports:
        same_source = bool(hosts & counted_hosts)
        same_text = any(len(text & other) / len(text | other) > 0.8 for other in counted_texts if text)
        if same_source:
            flags.add("feed_overlap")
        if same_text:
            flags.add("semantic_overlap")
        if not same_source and not same_text:
            independent_sources_count += 1
            counted_hosts |= hosts
            if text:
                counted_texts.append(text)
    # The first source counts 0.
    score = sum(entropy_weight for _ in range(independent_sources_count - 1))

    # Process feedback (Opinions)
    if feedbacks and all_messages:
        from swarmsec.node.feedback_graph import (
            build_endorsement_graph,
            get_feedback_weight,
            get_repeated_voices,
        )
        graph, totals = endorsements or build_endorsement_graph(all_messages, revoked)
        
        # Map indicator IDs and message IDs to their creators' credential IDs
        indicator_creators = {}
        for m in sorted_messages:
            indicator_creators[m.payload.id] = m.envelope.credential_id
            indicator_creators[m.envelope.message_id] = m.envelope.credential_id
            
        # Sort feedbacks chronologically to calculate inter-arrival velocity
        sorted_feedbacks = sorted(feedbacks, key=_sent_at)
        
        # The first verdict of each member that is for or against. Groups are looked for on each side.
        verdicts: dict[str, float] = {}
        for fb in sorted_feedbacks:
            giver_id = fb.envelope.credential_id
            if giver_id not in first_reports and _sentiment(fb):
                verdicts.setdefault(giver_id, _sentiment(fb))
        repeated = set()
        for side in (1.0, -1.0):
            givers = [giver_id for giver_id, verdict in verdicts.items() if verdict == side]
            repeated |= get_repeated_voices(givers, first_reports, graph)

        # Keep track of previous feedback time to detect bursts
        prev_feedback_dt = None
        
        for fb in sorted_feedbacks:
            giver_id = fb.envelope.credential_id
            
            sentiment = _sentiment(fb)
            
            # Find the actual target credential ID for this specific feedback
            target_cred_id = None
            for ref in fb.payload.object_refs:
                if ref in indicator_creators:
                    target_cred_id = indicator_creators[ref]
                    break
                    
            if not target_cred_id:
                # Fallback to first reporter if we somehow can't match it
                target_cred_id = sorted_messages[0].envelope.credential_id
                
            if giver_id == target_cred_id or giver_id in seen_credentials:
                continue
                
            # Graph-based correlated-evidence penalty (repeat, mutual, repeated voice of a group).
            # This is the ONLY signal that raises "feedback_downweighted".
            # Time-decay and burst-velocity penalties are informational multipliers
            # — they should NOT be confused with correlated-evidence down-weighting.
            graph_weight = get_feedback_weight(giver_id, target_cred_id, graph, totals, repeated)
            if graph_weight < 1.0:
                flags.add("feedback_downweighted")

            try:
                indicator_dt = min(
                    _no_earlier_than_seen(m, first_seen) for m in sorted_messages
                )
                feedback_dt = _no_later_than_seen(fb, first_seen)

                # 1. Vesting: Time since indicator published
                delta_since_publish = (feedback_dt - indicator_dt).total_seconds()
                time_decay = 0.5
                if delta_since_publish > 7 * 86400:
                    time_decay = 1.0
                elif delta_since_publish > 300:
                    fraction = (delta_since_publish - 300) / (7 * 86400 - 300)
                    time_decay = 0.5 + (0.5 * fraction)

                # 2. Velocity: Time since previous feedback (burst penalty)
                burst_penalty = 1.0
                if prev_feedback_dt is not None:
                    delta_since_prev = (feedback_dt - prev_feedback_dt).total_seconds()
                    if 0 <= delta_since_prev < 3600:  # within 1 hour of another feedback
                        burst_penalty = 0.7  # 30% penalty for clustering tightly in time
                        flags.add("velocity_burst_penalty")

                prev_feedback_dt = feedback_dt

            except Exception:
                time_decay = 0.5  # fallback if parsing fails
                burst_penalty = 1.0

            weight = graph_weight * time_decay * burst_penalty
                
            if weight > 0 and sentiment != 0.0:
                seen_credentials.add(giver_id)
                independent_sources_count += (1 if sentiment > 0 else 0)
                
                # Feedback weight depends on the entropy of the indicator and the graph penalty
                score += (entropy_weight * weight * sentiment)
                
    if independent_sources_count <= 1:
        status = "UNCONFIRMED — single source, awaiting corroboration"
    elif score >= HIGH_CORROBORATION_THRESHOLD:
        status = "CONFIRMED — high corroboration"
    elif score >= MEDIUM_CORROBORATION_THRESHOLD:
        status = "CONFIRMED — medium corroboration"
    else:
        status = "UNCONFIRMED — insufficient corroboration score"
        
    return {
        "status": status,
        "local_corroboration_score": _round(score),
        "independent_sources": independent_sources_count,
        "flags": sorted(list(flags))
    }
