/**
 * Deterministic, fixed-parameter local corroboration & trust ranking model.
 *
 * Strictly aligned to `src/swarmsec/node/scoring.py` and `feedback_graph.py`
 * and verified against shared cross-language JSON vectors (`tests/vectors/trust_scoring_vectors.json`).
 *
 * AGENTS.md hard constraints:
 * - Single published fixed-parameter formula (never randomized, never an ensemble).
 * - Uses "local corroboration score" / "trust ranking" (never "confidence").
 * - Uses "correlated-evidence down-weighting" (never "collusion detection").
 * - Advisory only — never automates block/allow decisions.
 */

import {
  extractDisplayFromPattern,
  type SignedThreatMessage,
  type StixIndicator,
  type StixOpinion,
  type StixSighting,
} from "./reports";

export interface TrustThresholds {
  mediumCorroboration: number;
  highCorroboration: number;
}

export const DEFAULT_TRUST_THRESHOLDS: TrustThresholds = {
  mediumCorroboration: 1.0,
  highCorroboration: 2.0,
};

export type TrustRankingTier =
  | "UNCONFIRMED"
  | "MEDIUM_CORROBORATION"
  | "HIGH_CORROBORATION"
  | "EXPIRED";

export interface VerifiedThreatRecord {
  message: SignedThreatMessage;
  /** False for a sender whose credential excludes it, such as a revoked one. */
  counts: boolean;
  /** When this computer received the message. Senders choose their own timestamps. */
  receivedAt?: string;
}

/** Senders whose clock runs further ahead than this are refused. Matches verify.py. */
export const MAX_CLOCK_SKEW_MS = 5 * 60_000;

export function isFromTheFuture(timestamp: string, nowMs = Date.now()): boolean {
  const sentAt = Date.parse(timestamp);
  return Number.isNaN(sentAt) || sentAt > nowMs + MAX_CLOCK_SKEW_MS;
}

export interface CorroborationSummary {
  pattern: string;
  indicatorTypeLabel: string;
  indicatorValue: string;
  primaryIndicatorId: string;
  localCorroborationScore: number;
  rankingTier: TrustRankingTier;
  statusText: string;
  independentSources: number;
  rawIndicatorCount: number;
  sightingCount: number;
  opinionCount: number;
  flags: string[];
  downweighted: boolean;
  explanation: string[];
  reporters: string[];
  latestTimestamp: string;
  validUntil?: string;
}

// The Python node has the same functions in node/scoring.py. Both sides must split addresses,
// split words and order messages alike, or two members see different scores for the same reports.
const ADDRESS = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^/?#]*@)?([^/?#]*)(\/[^?#]*)?/;

/** The host with a port that is not the usual one, and the path. */
export function hostAndPath(url: string): [string, string] {
  const [, host, path = ""] = ADDRESS.exec(url.trim().toLowerCase())!;
  return [host.replace(/:(80|443)?$/, ""), path];
}

function words(text: string): Set<string> {
  return new Set(text.toLowerCase().split(/[ \t\r\n]+/).filter((word) => word !== ""));
}

/** Like the Python node. Math.round would give -0 for small negative scores. */
function roundScore(value: number): number {
  return Math.floor(value * 100 + 0.5) / 100;
}

/** The order in which messages count. The ID decides between equal times. */
function bySendingTime(a: { message: SignedThreatMessage }, b: { message: SignedThreatMessage }) {
  const [x, y] = [a.message.envelope, b.message.envelope];
  return Date.parse(x.timestamp) - Date.parse(y.timestamp) || (x.message_id < y.message_id ? -1 : 1);
}

/**
 * Matches Python `get_pattern_entropy_weight(pattern)` in `src/swarmsec/node/scoring.py`.
 */
export function getPatternEntropyWeight(pattern: string): number {
  const patternLower = pattern.toLowerCase();
  const trimmed = pattern.trim();
  let baseWeight = 0.5;

  // 1. Base Entity Entropy
  if (
    patternLower.includes("file:hashes") ||
    patternLower.includes("sha-256") ||
    patternLower.includes("md5")
  ) {
    baseWeight = 1.0;
  } else if (trimmed.length === 64 && /^[0-9a-f]+$/i.test(trimmed)) {
    baseWeight = 1.0;
  } else if (
    patternLower.includes("windows-registry-key") ||
    patternLower.includes("mutex:name")
  ) {
    baseWeight = 1.2;
  } else if (patternLower.includes("url:value")) {
    baseWeight = 0.8;
  } else if (patternLower.includes("domain-name:value")) {
    baseWeight = 0.7;
  } else if (
    patternLower.includes("ipv4-addr:value") ||
    patternLower.includes("ipv6-addr:value")
  ) {
    baseWeight = 0.5;
  }

  // 2. Specificity Multipliers
  let multiplier = 1.0;

  if (patternLower.includes(" and ")) {
    multiplier *= 1.2;
  }

  if (patternLower.includes("url:value")) {
    const urls = [...patternLower.matchAll(/url:value\s*=\s*'([^']+)'/g)];
    if (urls.some(([, url]) => hostAndPath(url)[1].length > 1)) {
      multiplier *= 1.5;
    }
  }

  if (
    patternLower.includes("network-traffic:dst_port") ||
    patternLower.includes("network-traffic:src_port")
  ) {
    multiplier *= 1.2;
  }

  if (
    patternLower.includes("x509-certificate:hashes") ||
    patternLower.includes("jarm")
  ) {
    multiplier *= 1.5;
  }

  return roundScore(baseWeight * multiplier);
}

export interface EndorsementGraph {
  edges: Map<string, Map<string, number>>; // giver_cred -> (target_cred -> count)
  totals: Map<string, number>; // giver_cred -> total endorsements given
}

export function buildEndorsementGraph(records: VerifiedThreatRecord[]): EndorsementGraph {
  const edges = new Map<string, Map<string, number>>();
  const totals = new Map<string, number>();

  const targetCreators = new Map<string, string>();
  for (const rec of records) {
    if (!rec.counts) continue;
    const p = rec.message.payload;
    if (p.type === "indicator" || p.type === "sighting") {
      targetCreators.set(p.id, rec.message.envelope.credential_id);
      targetCreators.set(rec.message.envelope.message_id, rec.message.envelope.credential_id);
    }
  }

  for (const rec of records) {
    if (!rec.counts) continue;
    if (rec.message.payload.type !== "opinion") continue;
    const giver = rec.message.envelope.credential_id;

    for (const refId of rec.message.payload.object_refs) {
      const target = targetCreators.get(refId);
      if (!target || target === giver) continue;

      let giverMap = edges.get(giver);
      if (!giverMap) {
        giverMap = new Map<string, number>();
        edges.set(giver, giverMap);
      }
      giverMap.set(target, (giverMap.get(target) ?? 0) + 1);
      totals.set(giver, (totals.get(giver) ?? 0) + 1);
    }
  }

  return { edges, totals };
}

export function computeClusterDensity(
  giverCred: string,
  targetCred: string,
  graph: EndorsementGraph
): number {
  const giverTargets = graph.edges.get(giverCred);
  if (!giverTargets || giverTargets.size <= 1) return 0;

  const otherTargets = Array.from(giverTargets.keys()).filter((id) => id !== targetCred);
  if (otherTargets.length === 0) return 0;

  let mutualCount = 0;
  for (const other of otherTargets) {
    const otherEdges = graph.edges.get(other);
    if (otherEdges && otherEdges.has(targetCred)) {
      mutualCount += 1;
    }
  }
  return mutualCount / otherTargets.length;
}

/**
 * Matches Python `get_feedback_weight(...)` in `src/swarmsec/node/feedback_graph.py`.
 */
export function computeFeedbackGraphWeight(
  giverCred: string,
  targetCred: string,
  graph: EndorsementGraph
): number {
  const giverEdges = graph.edges.get(giverCred);
  const endorsementsToTarget = giverEdges?.get(targetCred) ?? 0;
  const totalEndorsements = graph.totals.get(giverCred) ?? 0;

  // Signal 1: Repeat endorsement penalty
  const repeatPenalty =
    endorsementsToTarget <= 1 || totalEndorsements <= 1
      ? 0
      : (endorsementsToTarget - 1) / (totalEndorsements - 1);

  // Signal 2: Mutual endorsement amplification
  const targetEdges = graph.edges.get(targetCred);
  const targetTotal = graph.totals.get(targetCred) ?? 0;
  const targetToGiver = targetEdges?.get(giverCred) ?? 0;
  let mutualPenalty = 0;
  if (targetToGiver > 0) {
    mutualPenalty =
      targetTotal > 1 && targetToGiver > 1 ? (targetToGiver - 1) / (targetTotal - 1) : 0.1;
  }
  const mutualAmplification = repeatPenalty * mutualPenalty;

  // Signal 3: Cluster density penalty
  const clusterPenalty = computeClusterDensity(giverCred, targetCred, graph);

  const finalWeight = Math.max(0, 1 - repeatPenalty - mutualAmplification - clusterPenalty);
  return roundScore(finalWeight);
}

/**
 * Sightings and opinions name a report by its ID. A later report that reuses the ID
 * would inherit them, so only the first record that arrived may use an ID.
 * The Python node refuses such messages when they arrive.
 */
export function withoutReusedIds(records: VerifiedThreatRecord[]): VerifiedThreatRecord[] {
  const arrival = (r: VerifiedThreatRecord) =>
    Date.parse(r.receivedAt ?? r.message.envelope.timestamp);
  const used = new Set<string>();
  const refused = new Set<VerifiedThreatRecord>();
  for (const rec of [...records].sort((a, b) => arrival(a) - arrival(b))) {
    if (!rec.counts) continue;
    const ids = [rec.message.envelope.message_id, rec.message.payload.id];
    if (ids.some((id) => used.has(id))) {
      refused.add(rec);
    } else {
      ids.forEach((id) => used.add(id));
    }
  }
  return records.filter((r) => !refused.has(r));
}

/** What the ranking looks up. Without it, each indicator would need a pass over all records. */
interface RecordIndex {
  indicators: Map<string, { message: SignedThreatMessage; payload: StixIndicator }[]>; // by pattern
  sightings: Map<string, { message: SignedThreatMessage; payload: StixSighting }[]>; // by indicator ID
  opinions: Map<string, { message: SignedThreatMessage; payload: StixOpinion }[]>; // by target ID
  receivedAt: Map<string, number>; // by message ID
  graph: EndorsementGraph;
}

function indexRecords(records: VerifiedThreatRecord[]): RecordIndex {
  const index: Omit<RecordIndex, "graph"> = {
    indicators: new Map(),
    sightings: new Map(),
    opinions: new Map(),
    receivedAt: new Map(),
  };
  const add = <T>(map: Map<string, T[]>, key: string, value: T) => {
    const list = map.get(key);
    if (list) list.push(value);
    else map.set(key, [value]);
  };
  const used = withoutReusedIds(records);
  for (const { message, counts, receivedAt } of used) {
    if (receivedAt) index.receivedAt.set(message.envelope.message_id, Date.parse(receivedAt));
    if (!counts) continue;
    const { payload } = message;
    if (payload.type === "indicator") add(index.indicators, payload.pattern, { message, payload });
    if (payload.type === "sighting") add(index.sightings, payload.sighting_of_ref, { message, payload });
    if (payload.type === "opinion") {
      const opinion = { message, payload };
      for (const ref of payload.object_refs) add(index.opinions, ref, opinion);
    }
  }
  return { ...index, graph: buildEndorsementGraph(used) };
}

export function computePatternCorroboration(
  pattern: string,
  records: VerifiedThreatRecord[],
  options: { nowMs?: number; thresholds?: TrustThresholds } = {}
): CorroborationSummary | null {
  return summarize(pattern, indexRecords(records), options);
}

function summarize(
  pattern: string,
  index: RecordIndex,
  options: { nowMs?: number; thresholds?: TrustThresholds }
): CorroborationSummary | null {
  const nowMs = options.nowMs ?? Date.now();
  const thresholds = options.thresholds ?? DEFAULT_TRUST_THRESHOLDS;

  const indicatorRecords = [...(index.indicators.get(pattern) ?? [])];
  if (indicatorRecords.length === 0) return null;

  const sightingRecords = indicatorRecords.flatMap(
    ({ payload }) => index.sightings.get(payload.id) ?? []
  );
  // An opinion may name an indicator or a sighting, by the ID of the object or of its message.
  const relevantOpinions = [
    ...new Set(
      [...indicatorRecords, ...sightingRecords].flatMap(({ message, payload }) => [
        ...(index.opinions.get(payload.id) ?? []),
        ...(index.opinions.get(message.envelope.message_id) ?? []),
      ])
    ),
  ];

  indicatorRecords.sort(bySendingTime);
  const firstIndicator = indicatorRecords[0];
  const display = extractDisplayFromPattern(pattern);
  const entropyWeight = getPatternEntropyWeight(pattern);

  // Filter expired indicators if valid_until is present
  const activeIndicators = indicatorRecords.filter(
    (r) => !r.payload.valid_until || Date.parse(r.payload.valid_until) >= nowMs
  );
  if (activeIndicators.length === 0) {
    const latestTs =
      indicatorRecords[indicatorRecords.length - 1].message.envelope.timestamp;
    return {
      pattern,
      indicatorTypeLabel: display.indicatorTypeLabel,
      indicatorValue: display.indicatorValue,
      primaryIndicatorId: firstIndicator.payload.id,
      localCorroborationScore: 0,
      rankingTier: "EXPIRED",
      statusText: "EXPIRED — all indicator validity windows elapsed",
      independentSources: 0,
      rawIndicatorCount: indicatorRecords.length,
      sightingCount: sightingRecords.length,
      opinionCount: relevantOpinions.length,
      flags: ["expired"],
      downweighted: false,
      explanation: ["All signed STIX indicators for this pattern have passed their valid_until time."],
      reporters: Array.from(
        new Set([
          ...indicatorRecords.map((r) => r.message.envelope.credential_id),
          ...sightingRecords.map((s) => s.message.envelope.credential_id),
        ])
      ),
      latestTimestamp: latestTs,
      validUntil: firstIndicator.payload.valid_until,
    };
  }

  // Merge active indicators & sightings chronologically for observation corroboration
  const activeIndicatorIds = new Set(activeIndicators.map((i) => i.payload.id));
  const activeSightings = sightingRecords.filter((s) =>
    activeIndicatorIds.has(s.payload.sighting_of_ref)
  );

  const sortedObservations: {
    message: SignedThreatMessage;
    payload: StixIndicator | StixSighting;
  }[] = [...activeIndicators, ...activeSightings].sort(bySendingTime);

  const seenCredentials = new Set<string>();
  const seenFeeds = new Set<string>();
  const seenDescriptions: Set<string>[] = [];
  const flags = new Set<string>();
  const explanation: string[] = [];

  const observationCreators = new Map<string, string>();
  for (const obs of sortedObservations) {
    observationCreators.set(obs.payload.id, obs.message.envelope.credential_id);
    observationCreators.set(obs.message.envelope.message_id, obs.message.envelope.credential_id);
  }

  let independentSources = 0;
  let score = 0;

  for (const obs of sortedObservations) {
    const credId = obs.message.envelope.credential_id;
    if (seenCredentials.has(credId)) {
      explanation.push(`Deduplicated repeat ${obs.payload.type} from ${credId}.`);
      continue;
    }
    seenCredentials.add(credId);

    let isIndependent = true;
    let hasReferences = false;

    for (const ref of obs.payload.external_references ?? []) {
      if (ref.url) {
        hasReferences = true;
        const domain = hostAndPath(ref.url)[0] || ref.url.trim().toLowerCase();
        if (seenFeeds.has(domain)) {
          isIndependent = false;
          flags.add("feed_overlap");
          explanation.push(
            `${obs.payload.type} from ${credId} shares external reference host "${domain}" (flagged feed_overlap, +0.00).`
          );
        } else {
          seenFeeds.add(domain);
        }
      }
    }

    const desc =
      obs.payload.description || ("name" in obs.payload ? obs.payload.name ?? "" : "");
    if (desc) {
      const tokens = words(desc);
      if (tokens.size > 0) {
        for (const seenDesc of seenDescriptions) {
          let intersection = 0;
          for (const t of tokens) {
            if (seenDesc.has(t)) intersection += 1;
          }
          const union = tokens.size + seenDesc.size - intersection;
          if (intersection / union > 0.8) {
            isIndependent = false;
            flags.add("semantic_overlap");
            explanation.push(
              `${obs.payload.type} from ${credId} exhibits >80% text similarity to prior report (flagged semantic_overlap, +0.00).`
            );
          }
        }
        seenDescriptions.push(tokens);
      }
    }

    if (independentSources > 0 && !hasReferences) {
      flags.add("missing_external_references");
    }

    if (isIndependent) {
      independentSources += 1;
      if (independentSources === 1) {
        explanation.push(
          `Initial verified ${obs.payload.type} by ${credId} (entropy weight ${entropyWeight.toFixed(2)}; base score 0.00).`
        );
      } else {
        score += entropyWeight;
        explanation.push(
          `Independent corroborating ${obs.payload.type} from ${credId} added +${entropyWeight.toFixed(2)}.`
        );
      }
    }
  }

  // Process Opinions using exact Python graph-based correlated-evidence down-weighting + vesting + burst
  if (relevantOpinions.length > 0) {
    const { graph, receivedAt } = index;
    relevantOpinions.sort(bySendingTime);

    // A report is not older than the moment we got it, and an opinion was not given
    // after we got it, whatever the sender claims. Otherwise a changed date skips vesting.
    const publishMs = Math.min(
      ...sortedObservations.map(({ message: { envelope } }) =>
        Math.max(Date.parse(envelope.timestamp), receivedAt.get(envelope.message_id) ?? -Infinity)
      )
    );
    let prevOpinionMs: number | null = null;

    for (const op of relevantOpinions) {
      const giver = op.message.envelope.credential_id;

      let targetCredId: string | undefined;
      for (const ref of op.payload.object_refs) {
        const found = observationCreators.get(ref);
        if (found) {
          targetCredId = found;
          break;
        }
      }
      if (!targetCredId) {
        targetCredId = sortedObservations[0].message.envelope.credential_id;
      }

      if (giver === targetCredId || seenCredentials.has(giver)) {
        continue;
      }

      let sentiment = 1.0;
      if (op.payload.opinion === "disagree" || op.payload.opinion === "strongly-disagree") {
        sentiment = -1.0;
      } else if (op.payload.opinion === "neutral") {
        sentiment = 0.0;
      }

      const graphWeight = computeFeedbackGraphWeight(giver, targetCredId, graph);
      if (graphWeight < 1.0) {
        flags.add("feedback_downweighted");
      }

      const opMs = Math.min(
        Date.parse(op.message.envelope.timestamp),
        receivedAt.get(op.message.envelope.message_id) ?? Infinity
      );
      let timeDecay = 0.5;
      let burstPenalty = 1.0;
      if (!Number.isNaN(publishMs) && !Number.isNaN(opMs)) {
        const deltaSincePublish = (opMs - publishMs) / 1000;
        if (deltaSincePublish > 7 * 86400) {
          timeDecay = 1.0;
        } else if (deltaSincePublish > 300) {
          const fraction = (deltaSincePublish - 300) / (7 * 86400 - 300);
          timeDecay = 0.5 + 0.5 * fraction;
        }

        if (prevOpinionMs !== null) {
          const deltaSincePrev = (opMs - prevOpinionMs) / 1000;
          if (deltaSincePrev >= 0 && deltaSincePrev < 3600) {
            burstPenalty = 0.7;
            flags.add("velocity_burst_penalty");
          }
        }
        prevOpinionMs = opMs;
      }

      const weight = graphWeight * timeDecay * burstPenalty;
      if (weight > 0 && sentiment !== 0.0) {
        seenCredentials.add(giver);
        if (sentiment > 0) {
          independentSources += 1;
        }
        const delta = entropyWeight * weight * sentiment;
        score += delta;
        explanation.push(
          `STIX Opinion (${op.payload.opinion}) from ${giver}: graphWeight=${graphWeight.toFixed(2)}, vesting=${timeDecay.toFixed(2)}, burst=${burstPenalty.toFixed(2)} -> ${delta >= 0 ? "+" : ""}${delta.toFixed(2)}.`
        );
      } else if (graphWeight === 0) {
        explanation.push(
          `STIX Opinion from ${giver} down-weighted to 0.00 due to dense mutual endorsement clustering.`
        );
      }
    }
  }

  let rankingTier: TrustRankingTier;
  let statusText: string;

  if (independentSources <= 1) {
    rankingTier = "UNCONFIRMED";
    statusText = "UNCONFIRMED — single source, awaiting corroboration";
  } else if (score >= thresholds.highCorroboration) {
    rankingTier = "HIGH_CORROBORATION";
    statusText = "CONFIRMED — high corroboration";
  } else if (score >= thresholds.mediumCorroboration) {
    rankingTier = "MEDIUM_CORROBORATION";
    statusText = "CONFIRMED — medium corroboration";
  } else {
    rankingTier = "UNCONFIRMED";
    statusText = "UNCONFIRMED — insufficient corroboration score";
  }

  const allObsLatest = sortedObservations[sortedObservations.length - 1];

  return {
    pattern,
    indicatorTypeLabel: display.indicatorTypeLabel,
    indicatorValue: display.indicatorValue,
    primaryIndicatorId: activeIndicators[0].payload.id,
    localCorroborationScore: roundScore(score),
    rankingTier,
    statusText,
    independentSources,
    rawIndicatorCount: activeIndicators.length,
    sightingCount: activeSightings.length,
    opinionCount: relevantOpinions.length,
    flags: Array.from(flags).sort(),
    downweighted: flags.has("feedback_downweighted"),
    explanation,
    reporters: Array.from(new Set(sortedObservations.map((r) => r.message.envelope.credential_id))),
    latestTimestamp: allObsLatest.message.envelope.timestamp,
    validUntil: activeIndicators[0].payload.valid_until,
  };
}

export function computeAllIndicatorTrust(
  allRecords: VerifiedThreatRecord[],
  options: { nowMs?: number; thresholds?: TrustThresholds } = {}
): CorroborationSummary[] {
  const index = indexRecords(allRecords);
  const summaries = [...index.indicators.keys()]
    .map((pattern) => summarize(pattern, index, options))
    .filter((summary) => summary !== null);

  summaries.sort((a, b) => {
    if (b.localCorroborationScore !== a.localCorroborationScore) {
      return b.localCorroborationScore - a.localCorroborationScore;
    }
    return Date.parse(b.latestTimestamp) - Date.parse(a.latestTimestamp);
  });

  return summaries;
}
