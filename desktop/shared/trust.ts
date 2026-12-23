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

/** Python and JavaScript disagree about what else is a space. */
export function trimSpace(text: string): string {
  let [start, end] = [0, text.length];
  while (start < end && " \t\r\n".includes(text[start])) start += 1;
  while (end > start && " \t\r\n".includes(text[end - 1])) end -= 1;
  return text.slice(start, end);
}

/** The host with a port that is not the usual one, and the path. */
export function hostAndPath(url: string): [string, string] {
  const [, host, path = ""] = ADDRESS.exec(trimSpace(url).toLowerCase())!;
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
 * A text in quotes, or a comment. After a dot it belongs to a path, such as file:hashes.'SHA-256'.
 * One without an end reaches to the end of the pattern, so that nothing is searched twice.
 */
export const LITERAL = /(?:(\.?)'((?:[^'\\]|\\.)*)(?:'|\\?$))|(?:\/\*(?:[^*]|\*(?!\/))*(?:\*\/)?)/gs;

/**
 * With this, two members never reach "high corroboration" and three never cause an alert, whatever
 * pattern they choose.
 */
const MAX_ENTROPY_WEIGHT = 1.4;

/** The pattern in lower case, without the values that its author could fill with anything. */
export function withoutValues(pattern: string): string {
  return pattern.replace(LITERAL, (all, dot?: string) => (dot ? all : "''")).toLowerCase();
}

const BASE_WEIGHTS: [number, string[]][] = [
  [1.0, ["file:hashes", "sha-256", "md5"]],
  [1.2, ["windows-registry-key", "mutex:name"]],
  [0.8, ["url:value"]],
  [0.7, ["domain-name:value"]],
  [0.5, ["ipv4-addr:value", "ipv6-addr:value"]],
];

/**
 * Matches Python `get_pattern_entropy_weight(pattern)` in `src/swarmsec/node/scoring.py`.
 *
 * Only the structure counts, not the words in values. If a pattern has alternatives (OR), the
 * weakest one decides, because it is enough for a match.
 */
export function getPatternEntropyWeight(pattern: string): number {
  const structure = withoutValues(pattern);
  const has = (...names: string[]) => names.some((name) => structure.includes(name));

  const bases = BASE_WEIGHTS.filter(([, names]) => has(...names)).map(([weight]) => weight);
  if (bases.length === 0) bases.push(/^[0-9a-f]{64}$/.test(trimSpace(structure)) ? 1.0 : 0.5);
  if (/\bor\b/.test(structure)) return Math.min(...bases);

  let multiplier = 1.0;
  if (/\band\b/.test(structure)) multiplier *= 1.2;
  if (has("url:value")) {
    const urls = [...pattern.toLowerCase().matchAll(/url:value\s*=\s*'([^']+)'/g)];
    if (urls.some(([, url]) => hostAndPath(url)[1].length > 1)) multiplier *= 1.5;
  }
  if (has("network-traffic:dst_port", "network-traffic:src_port")) multiplier *= 1.2;
  if (has("x509-certificate:hashes", "jarm")) multiplier *= 1.5;

  return Math.min(MAX_ENTROPY_WEIGHT, roundScore(bases[0] * multiplier));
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

  const flags = new Set<string>();
  const explanation: string[] = [];

  const observationCreators = new Map<string, string>();
  for (const obs of sortedObservations) {
    observationCreators.set(obs.payload.id, obs.message.envelope.credential_id);
    observationCreators.set(obs.message.envelope.message_id, obs.message.envelope.credential_id);
  }

  // One report for each member, the earliest one.
  const seenCredentials = new Set<string>();
  const reports: { type: string; credId: string; hosts: Set<string>; text: Set<string> }[] = [];
  for (const { message, payload } of sortedObservations) {
    const credId = message.envelope.credential_id;
    if (seenCredentials.has(credId)) {
      explanation.push(`Deduplicated repeat ${payload.type} from ${credId}.`);
      continue;
    }
    seenCredentials.add(credId);
    const urls = (payload.external_references ?? []).flatMap(({ url }) => (url ? [url] : []));
    reports.push({
      type: payload.type,
      credId,
      hosts: new Set(urls.map((url) => hostAndPath(url)[0] || trimSpace(url).toLowerCase())),
      text: words(payload.description || ("name" in payload ? (payload.name ?? "") : "")),
    });
  }

  // Reports that name the fewest sources are counted first. Otherwise one member could name the
  // sources of all others and an early date, and turn their reports into copies of its own.
  reports.sort((a, b) => a.hosts.size - b.hosts.size);
  if (reports.length > 1 && reports[0].hosts.size === 0) flags.add("missing_external_references");

  let independentSources = 0;
  let score = 0;
  const countedHosts = new Set<string>();
  const countedTexts: Set<string>[] = [];

  for (const { type, credId, hosts, text } of reports) {
    const sharedHost = [...hosts].find((host) => countedHosts.has(host));
    if (sharedHost !== undefined) {
      flags.add("feed_overlap");
      explanation.push(
        `${type} from ${credId} shares external reference host "${sharedHost}" (flagged feed_overlap, +0.00).`
      );
    }
    const sameText = text.size > 0 && countedTexts.some((other) => {
      const shared = [...text].filter((word) => other.has(word)).length;
      return shared / (text.size + other.size - shared) > 0.8;
    });
    if (sameText) {
      flags.add("semantic_overlap");
      explanation.push(
        `${type} from ${credId} exhibits >80% text similarity to a counted report (flagged semantic_overlap, +0.00).`
      );
    }
    if (sharedHost !== undefined || sameText) continue;

    hosts.forEach((host) => countedHosts.add(host));
    if (text.size > 0) countedTexts.push(text);
    independentSources += 1;
    if (independentSources === 1) {
      explanation.push(
        `First counted ${type} by ${credId} (entropy weight ${entropyWeight.toFixed(2)}; base score 0.00).`
      );
    } else {
      score += entropyWeight;
      explanation.push(`Independent corroborating ${type} from ${credId} added +${entropyWeight.toFixed(2)}.`);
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
