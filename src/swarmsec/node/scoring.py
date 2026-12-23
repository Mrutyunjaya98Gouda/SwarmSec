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
_SCHEME = re.compile(r"[a-z][a-z0-9+.-]*", re.ASCII)


def host_and_path(url: str) -> tuple[str, str]:
    """Return the host with a port that is not the usual one, and the path."""
    address = url.strip().lower()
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


def get_pattern_entropy_weight(pattern: str) -> float:
    """
    Determine the entropy and specificity weight of a STIX pattern.
    High entropy (e.g., hashes, registry keys, mutexes) = 1.0 to 1.5
    Medium entropy (e.g., URLs, domains) = 0.8 to 1.2
    Low entropy (e.g., IP addresses) = 0.5 to 0.6
    """
    pattern_lower = pattern.lower()
    base_weight = 0.5
    
    # 1. Base Entity Entropy
    if "file:hashes" in pattern_lower or "sha-256" in pattern_lower or "md5" in pattern_lower:
        base_weight = 1.0
    elif len(pattern.strip()) == 64 and all(c in "0123456789abcdefABCDEF" for c in pattern.strip()):
        base_weight = 1.0  # Raw SHA-256 hash string
    elif "windows-registry-key" in pattern_lower or "mutex:name" in pattern_lower:
        base_weight = 1.2
    elif "url:value" in pattern_lower:
        base_weight = 0.8
    elif "domain-name:value" in pattern_lower:
        base_weight = 0.7
    elif "ipv4-addr:value" in pattern_lower or "ipv6-addr:value" in pattern_lower:
        base_weight = 0.5
        
    # 2. Specificity Multipliers
    multiplier = 1.0
    
    # Composite Indicators (AND combinations)
    if " and " in pattern_lower:
        multiplier *= 1.2
        
    # Deep URI paths
    if "url:value" in pattern_lower:
        urls = re.findall(r"url:value\s*=\s*'([^']+)'", pattern_lower)
        if any(len(host_and_path(u)[1]) > 1 for u in urls):
            multiplier *= 1.5
                
    # Port constraints
    if "network-traffic:dst_port" in pattern_lower or "network-traffic:src_port" in pattern_lower:
        multiplier *= 1.2
        
    # TLS fingerprint / JARM
    if "x509-certificate:hashes" in pattern_lower or "jarm" in pattern_lower:
        multiplier *= 1.5

    return _round(base_weight * multiplier)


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
    3. Overlapping external_references flag as not independent (weight = 0).

    ``first_seen`` maps message IDs to when this node received them. Senders
    choose their own timestamps, so vesting must not rely on those alone.

    ``endorsements`` is the result of ``build_endorsement_graph(all_messages)``. Pass it when scoring
    many indicators, because building it reads every message.
    """
    if not messages:
        return {
            "status": "UNKNOWN",
            "local_corroboration_score": 0.0,
            "independent_sources": 0,
            "flags": []
        }
        
    pattern = messages[0].payload.pattern
    entropy_weight = get_pattern_entropy_weight(pattern)
    
    seen_credentials = set()
    seen_feeds = set()
    seen_descriptions = []
    flags = set()
    
    independent_sources_count = 0
    score = 0.0
    
    # Sort messages by timestamp to process the "first" reporter first
    sorted_messages = sorted(messages, key=_sent_at)
    
    for msg in sorted_messages:
        cred_id = msg.envelope.credential_id
        
        if revoked_credentials and cred_id in revoked_credentials:
            continue
            
        # Deduplicate multiple messages from the same credential (they shouldn't exist due to 
        # rate limits or they just don't add corroboration value)
        if cred_id in seen_credentials:
            continue
            
        seen_credentials.add(cred_id)
        
        # Independence check: do they share the same external_reference URL/domain?
        is_independent = True
        has_references = False
        
        for ref in getattr(msg.payload, "external_references", []):
            if ref.url:
                has_references = True
                domain = host_and_path(ref.url)[0] or ref.url.strip().lower()
                if domain in seen_feeds:
                    is_independent = False
                    flags.add("feed_overlap")
                else:
                    seen_feeds.add(domain)
                    
        desc = getattr(msg.payload, "description", "") or getattr(msg.payload, "name", "")
        if desc:
            desc_tokens = _words(desc)
            if desc_tokens:
                for seen_desc in seen_descriptions:
                    intersection = len(desc_tokens & seen_desc)
                    union = len(desc_tokens | seen_desc)
                    if union > 0 and (intersection / union) > 0.8:
                        is_independent = False
                        flags.add("semantic_overlap")
                seen_descriptions.append(desc_tokens)
                
        if independent_sources_count > 0 and not has_references:
            flags.add("missing_external_references")
            
        if is_independent:
            independent_sources_count += 1
            # Base score is 0 for the first source
            if independent_sources_count > 1:
                score += entropy_weight
                
    # Process feedback (Opinions)
    if feedbacks and all_messages:
        from swarmsec.node.feedback_graph import (
            build_endorsement_graph,
            get_feedback_weight,
        )
        graph, totals = endorsements or build_endorsement_graph(all_messages)
        
        # Map indicator IDs and message IDs to their creators' credential IDs
        indicator_creators = {}
        for m in sorted_messages:
            indicator_creators[m.payload.id] = m.envelope.credential_id
            indicator_creators[m.envelope.message_id] = m.envelope.credential_id
            
        # Sort feedbacks chronologically to calculate inter-arrival velocity
        sorted_feedbacks = sorted(feedbacks, key=_sent_at)
        
        # Keep track of previous feedback time to detect bursts
        prev_feedback_dt = None
        
        for fb in sorted_feedbacks:
            giver_id = fb.envelope.credential_id
            
            if revoked_credentials and giver_id in revoked_credentials:
                continue
                
            sentiment = 1.0
            if fb.payload.opinion in ("disagree", "strongly-disagree"):
                sentiment = -1.0
            elif fb.payload.opinion == "neutral":
                sentiment = 0.0
            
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
                
            # Graph-based correlated-evidence penalty (repeat, mutual, cluster density).
            # This is the ONLY signal that raises "feedback_downweighted".
            # Time-decay and burst-velocity penalties are informational multipliers
            # — they should NOT be confused with correlated-evidence down-weighting.
            graph_weight = get_feedback_weight(giver_id, target_cred_id, graph, totals)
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
