/**
 * Deterministic, fixed-parameter local corroboration & trust ranking model.
 *
 * AGENTS.md hard constraints:
 * - Single published fixed-parameter formula (never randomized, never an ensemble).
 * - Uses "local corroboration score" / "trust ranking" (never "confidence").
 * - Uses "correlated-evidence down-weighting" (never "collusion detection").
 * - Advisory only — never automates block/allow decisions.
 *
 * Formula (documented in code & README):
 *   1. Validate signature & expiry before counting any report or opinion.
 *   2. Deduplicate repeated reports/opinions by the same pseudonymous peerId.
 *   3. Base score for a single source = 0.0 (UNCONFIRMED — single source).
 *   4. Each additional independent reporter adds entropyWeight(indicatorType):
 *        sha256 = 1.0, url = 0.8, domain = 0.7, ipv4 = 0.5, ipv6 = 0.5
 *      If two reports cite the same externalRef hostname, the duplicate is
 *      flagged `feed_overlap` and contributes 0.0.
 *   5. Signed opinions (endorsements/disagreements) from distinct peers add:
 *        entropyWeight * graphWeight * timeDecay * burstPenalty * sentiment
 *      where:
 *        graphWeight = max(0, 1 - repeatPenalty - mutualAmplification - clusterDensity)
 *        (raises `feedback_downweighted` whenever graphWeight < 1.0)
 *        timeDecay   = 0.5 within 5 min, linearly vesting to 1.0 at 7 days
 *        burstPenalty= 0.7 when consecutive opinions arrive within 1 hour
 */

import type {
  IndicatorType,
  SignedThreatMessage,
  ThreatOpinionPayload,
  ThreatReportPayload,
} from "./reports";
import { indicatorKey, isReportExpired } from "./reports";

export const INDICATOR_ENTROPY_WEIGHTS: Record<IndicatorType, number> = {
  sha256: 1.0,
  url: 0.8,
  domain: 0.7,
  ipv4: 0.5,
  ipv6: 0.5,
};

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
  signatureValid: boolean;
}

export interface CorroborationSummary {
  indicatorKey: string;
  indicatorType: IndicatorType;
  indicatorValue: string;
  stixPattern: string;
  localCorroborationScore: number;
  rankingTier: TrustRankingTier;
  statusText: string;
  independentSources: number;
  rawReportCount: number;
  opinionCount: number;
  flags: string[];
  downweighted: boolean;
  explanation: string[];
  reporters: string[];
  latestTimestamp: string;
  earliestExpiresAt: string;
}

export interface EndorsementGraph {
  edges: Map<string, Map<string, number>>; // giver -> (target -> count)
  totals: Map<string, number>; // giver -> total endorsements given
}

export function buildEndorsementGraph(records: VerifiedThreatRecord[]): EndorsementGraph {
  const edges = new Map<string, Map<string, number>>();
  const totals = new Map<string, number>();

  const reportCreators = new Map<string, string>();
  for (const rec of records) {
    if (!rec.signatureValid) continue;
    if (rec.message.payload.kind === "indicator") {
      reportCreators.set(rec.message.payload.reportId, rec.message.envelope.senderPeerId);
      reportCreators.set(rec.message.envelope.messageId, rec.message.envelope.senderPeerId);
    }
  }

  for (const rec of records) {
    if (!rec.signatureValid) continue;
    if (rec.message.payload.kind !== "opinion") continue;
    const giver = rec.message.envelope.senderPeerId;
    const target = reportCreators.get(rec.message.payload.targetReportId);
    if (!target || target === giver) continue;

    let giverMap = edges.get(giver);
    if (!giverMap) {
      giverMap = new Map<string, number>();
      edges.set(giver, giverMap);
    }
    giverMap.set(target, (giverMap.get(target) ?? 0) + 1);
    totals.set(giver, (totals.get(giver) ?? 0) + 1);
  }

  return { edges, totals };
}

export function computeClusterDensity(
  giverPeerId: string,
  targetPeerId: string,
  graph: EndorsementGraph
): number {
  const giverTargets = graph.edges.get(giverPeerId);
  if (!giverTargets || giverTargets.size <= 1) return 0;

  const otherTargets = Array.from(giverTargets.keys()).filter((id) => id !== targetPeerId);
  if (otherTargets.length === 0) return 0;

  let mutualCount = 0;
  for (const other of otherTargets) {
    const otherEdges = graph.edges.get(other);
    if (otherEdges && otherEdges.has(targetPeerId)) {
      mutualCount += 1;
    }
  }
  return mutualCount / otherTargets.length;
}

export function computeFeedbackGraphWeight(
  giverPeerId: string,
  targetPeerId: string,
  graph: EndorsementGraph
): number {
  const giverEdges = graph.edges.get(giverPeerId);
  const endorsementsToTarget = giverEdges?.get(targetPeerId) ?? 0;
  const totalEndorsements = graph.totals.get(giverPeerId) ?? 0;

  // Signal 1: Repeat endorsement penalty
  const repeatPenalty =
    endorsementsToTarget <= 1 || totalEndorsements <= 1
      ? 0
      : (endorsementsToTarget - 1) / (totalEndorsements - 1);

  // Signal 2: Mutual endorsement amplification
  const targetEdges = graph.edges.get(targetPeerId);
  const targetTotal = graph.totals.get(targetPeerId) ?? 0;
  const targetToGiver = targetEdges?.get(giverPeerId) ?? 0;
  let mutualPenalty = 0;
  if (targetToGiver > 0) {
    mutualPenalty =
      targetTotal > 1 && targetToGiver > 1 ? (targetToGiver - 1) / (targetTotal - 1) : 0.1;
  }
  const mutualAmplification = repeatPenalty * mutualPenalty;

  // Signal 3: Cluster density penalty
  const clusterPenalty = computeClusterDensity(giverPeerId, targetPeerId, graph);

  const finalWeight = Math.max(0, 1 - repeatPenalty - mutualAmplification - clusterPenalty);
  return Math.round(finalWeight * 100) / 100;
}

function extractUrlHost(urlStr?: string): string | null {
  if (!urlStr) return null;
  try {
    return new URL(urlStr).hostname.toLowerCase();
  } catch {
    return urlStr.trim().toLowerCase() || null;
  }
}

export function computeIndicatorTrust(
  key: string,
  allRecords: VerifiedThreatRecord[],
  options: {
    nowMs?: number;
    thresholds?: TrustThresholds;
  } = {}
): CorroborationSummary | null {
  const nowMs = options.nowMs ?? Date.now();
  const thresholds = options.thresholds ?? DEFAULT_TRUST_THRESHOLDS;

  const validReports: { message: SignedThreatMessage; payload: ThreatReportPayload }[] = [];
  const validOpinions: { message: SignedThreatMessage; payload: ThreatOpinionPayload }[] = [];

  for (const rec of allRecords) {
    if (!rec.signatureValid) continue;
    if (rec.message.payload.kind === "indicator") {
      const k = indicatorKey(rec.message.payload.indicatorType, rec.message.payload.indicatorValue);
      if (k === key) {
        validReports.push({ message: rec.message, payload: rec.message.payload });
      }
    } else if (rec.message.payload.kind === "opinion") {
      if (rec.message.payload.targetIndicatorKey === key) {
        validOpinions.push({ message: rec.message, payload: rec.message.payload });
      }
    }
  }

  if (validReports.length === 0) return null;

  validReports.sort(
    (a, b) => Date.parse(a.message.envelope.timestamp) - Date.parse(b.message.envelope.timestamp)
  );
  const activeReports = validReports.filter((r) => !isReportExpired(r.payload, nowMs));
  const first = validReports[0];
  const latest = validReports[validReports.length - 1];
  const entropyWeight = INDICATOR_ENTROPY_WEIGHTS[first.payload.indicatorType];

  if (activeReports.length === 0) {
    return {
      indicatorKey: key,
      indicatorType: first.payload.indicatorType,
      indicatorValue: first.payload.indicatorValue,
      stixPattern: first.payload.stixPattern,
      localCorroborationScore: 0,
      rankingTier: "EXPIRED",
      statusText: "EXPIRED — all reports past validity window",
      independentSources: 0,
      rawReportCount: validReports.length,
      opinionCount: validOpinions.length,
      flags: ["expired"],
      downweighted: false,
      explanation: ["All signed reports for this indicator have passed their expiresAt timestamp."],
      reporters: Array.from(new Set(validReports.map((r) => r.message.envelope.senderPeerId))),
      latestTimestamp: latest.message.envelope.timestamp,
      earliestExpiresAt: first.payload.expiresAt,
    };
  }

  const seenPeers = new Set<string>();
  const seenHosts = new Set<string>();
  const flags = new Set<string>();
  const explanation: string[] = [];

  let independentSources = 0;
  let score = 0;

  for (const rep of activeReports) {
    const peerId = rep.message.envelope.senderPeerId;
    if (seenPeers.has(peerId)) {
      explanation.push(`Deduplicated repeat report from ${peerId}.`);
      continue;
    }
    seenPeers.add(peerId);

    const refHost = extractUrlHost(rep.payload.externalRef);
    let independent = true;
    if (refHost) {
      if (seenHosts.has(refHost)) {
        independent = false;
        flags.add("feed_overlap");
        explanation.push(
          `Report from ${peerId} shares external reference host "${refHost}" (flagged feed_overlap, +0.00).`
        );
      } else {
        seenHosts.add(refHost);
      }
    }

    if (independent) {
      independentSources += 1;
      if (independentSources === 1) {
        explanation.push(
          `Initial verified report by ${peerId} (${rep.payload.indicatorType}, entropy weight ${entropyWeight.toFixed(1)}; base score 0.00).`
        );
      } else {
        score += entropyWeight;
        explanation.push(
          `Independent corroborating report from ${peerId} added +${entropyWeight.toFixed(2)}.`
        );
      }
    }
  }

  // Correlated-evidence down-weighting on signed opinions
  if (validOpinions.length > 0) {
    const graph = buildEndorsementGraph(allRecords);
    const reportCreators = new Map<string, string>();
    for (const r of activeReports) {
      reportCreators.set(r.payload.reportId, r.message.envelope.senderPeerId);
      reportCreators.set(r.message.envelope.messageId, r.message.envelope.senderPeerId);
    }

    validOpinions.sort(
      (a, b) => Date.parse(a.message.envelope.timestamp) - Date.parse(b.message.envelope.timestamp)
    );

    const publishMs = Date.parse(activeReports[0].message.envelope.timestamp);
    let prevOpinionMs: number | null = null;

    for (const op of validOpinions) {
      const giver = op.message.envelope.senderPeerId;
      const targetPeer =
        reportCreators.get(op.payload.targetReportId) ?? activeReports[0].message.envelope.senderPeerId;

      if (giver === targetPeer || seenPeers.has(giver)) {
        continue;
      }

      let sentiment = 1.0;
      if (op.payload.verdict === "disagree" || op.payload.verdict === "strongly-disagree") {
        sentiment = -1.0;
      } else if (op.payload.verdict === "neutral") {
        sentiment = 0.0;
      }

      const graphWeight = computeFeedbackGraphWeight(giver, targetPeer, graph);
      if (graphWeight < 1.0) {
        flags.add("feedback_downweighted");
      }

      const opMs = Date.parse(op.message.envelope.timestamp);
      const deltaSec = (opMs - publishMs) / 1000;
      let timeDecay = 0.5;
      if (deltaSec > 7 * 86400) {
        timeDecay = 1.0;
      } else if (deltaSec > 300) {
        timeDecay = 0.5 + 0.5 * ((deltaSec - 300) / (7 * 86400 - 300));
      }

      let burstPenalty = 1.0;
      if (prevOpinionMs !== null) {
        const sincePrevSec = (opMs - prevOpinionMs) / 1000;
        if (sincePrevSec >= 0 && sincePrevSec < 3600) {
          burstPenalty = 0.7;
          flags.add("velocity_burst_penalty");
        }
      }
      prevOpinionMs = opMs;

      const effectiveWeight = graphWeight * timeDecay * burstPenalty;
      if (effectiveWeight > 0 && sentiment !== 0) {
        seenPeers.add(giver);
        if (sentiment > 0) independentSources += 1;
        const delta = entropyWeight * effectiveWeight * sentiment;
        score += delta;
        explanation.push(
          `Opinion (${op.payload.verdict}) from ${giver}: graphWeight=${graphWeight.toFixed(2)}, vesting=${timeDecay.toFixed(2)}, burst=${burstPenalty.toFixed(2)} -> ${delta >= 0 ? "+" : ""}${delta.toFixed(2)}.`
        );
      } else if (graphWeight === 0) {
        explanation.push(
          `Opinion from ${giver} down-weighted to 0.00 due to dense mutual endorsement clustering.`
        );
      }
    }
  }

  const roundedScore = Math.round(score * 100) / 100;
  let rankingTier: TrustRankingTier;
  let statusText: string;

  if (independentSources <= 1) {
    rankingTier = "UNCONFIRMED";
    statusText = "UNCONFIRMED — single source, awaiting corroboration";
  } else if (roundedScore >= thresholds.highCorroboration) {
    rankingTier = "HIGH_CORROBORATION";
    statusText = "CONFIRMED — high corroboration";
  } else if (roundedScore >= thresholds.mediumCorroboration) {
    rankingTier = "MEDIUM_CORROBORATION";
    statusText = "CONFIRMED — medium corroboration";
  } else {
    rankingTier = "UNCONFIRMED";
    statusText = "UNCONFIRMED — insufficient corroboration score";
  }

  return {
    indicatorKey: key,
    indicatorType: first.payload.indicatorType,
    indicatorValue: first.payload.indicatorValue,
    stixPattern: first.payload.stixPattern,
    localCorroborationScore: roundedScore,
    rankingTier,
    statusText,
    independentSources,
    rawReportCount: activeReports.length,
    opinionCount: validOpinions.length,
    flags: Array.from(flags).sort(),
    downweighted: flags.has("feedback_downweighted"),
    explanation,
    reporters: Array.from(new Set(activeReports.map((r) => r.message.envelope.senderPeerId))),
    latestTimestamp: latest.message.envelope.timestamp,
    earliestExpiresAt: activeReports[0].payload.expiresAt,
  };
}

export function computeAllIndicatorTrust(
  allRecords: VerifiedThreatRecord[],
  options: { nowMs?: number; thresholds?: TrustThresholds } = {}
): CorroborationSummary[] {
  const keys = new Set<string>();
  for (const rec of allRecords) {
    if (rec.signatureValid && rec.message.payload.kind === "indicator") {
      keys.add(indicatorKey(rec.message.payload.indicatorType, rec.message.payload.indicatorValue));
    }
  }

  const summaries: CorroborationSummary[] = [];
  for (const k of keys) {
    const s = computeIndicatorTrust(k, allRecords, options);
    if (s) summaries.push(s);
  }

  summaries.sort((a, b) => {
    if (b.localCorroborationScore !== a.localCorroborationScore) {
      return b.localCorroborationScore - a.localCorroborationScore;
    }
    return Date.parse(b.latestTimestamp) - Date.parse(a.latestTimestamp);
  });

  return summaries;
}
