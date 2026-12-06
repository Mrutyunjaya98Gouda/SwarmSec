import { useMemo, useState } from "react";
import {
  ShieldAlert,
  Send,
  ThumbsUp,
  ThumbsDown,
  Copy,
  Check,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Search,
} from "lucide-react";
import type { StoredThreatRecord } from "@shared/events";
import {
  normalizeIndicator,
  type CreateOpinionInput,
  type CreateReportInput,
  type IndicatorType,
  type ReportCategory,
  type ReportSeverity,
  type TlpMarking,
} from "@shared/reports";
import {
  computeAllIndicatorTrust,
  type CorroborationSummary,
  type TrustThresholds,
} from "@shared/trust";
import {
  Badge,
  Button,
  Card,
  Input,
  Label,
  Textarea,
} from "@renderer/components/ui/primitives";
import { formatDateTime } from "@renderer/lib/utils";

interface ThreatIntelConsoleProps {
  storedMessages: StoredThreatRecord[];
  thresholds: TrustThresholds;
  localPeerId: string | null;
  isConnected: boolean;
  onPublishReport: (input: CreateReportInput) => Promise<{ sentDirect: number; sentRelayed: number }>;
  onPublishOpinion: (input: CreateOpinionInput) => Promise<void>;
}

export function ThreatIntelConsole({
  storedMessages,
  thresholds,
  localPeerId,
  isConnected,
  onPublishReport,
  onPublishOpinion,
}: ThreatIntelConsoleProps) {
  const [indicatorType, setIndicatorType] = useState<IndicatorType>("ipv4");
  const [indicatorValue, setIndicatorValue] = useState("");
  const [category, setCategory] = useState<ReportCategory>("c2");
  const [severity, setSeverity] = useState<ReportSeverity>("high");
  const [tlp, setTlp] = useState<TlpMarking>("GREEN");
  const [ttlHours, setTtlHours] = useState("72");
  const [description, setDescription] = useState("");
  const [externalRef, setExternalRef] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [publishNotice, setPublishNotice] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [search, setSearch] = useState("");
  const [tierFilter, setTierFilter] = useState<string>("ALL");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const summaries = useMemo(
    () =>
      computeAllIndicatorTrust(
        storedMessages.map((m) => ({ message: m.message, signatureValid: m.signatureValid })),
        { thresholds }
      ),
    [storedMessages, thresholds]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return summaries.filter((s) => {
      if (tierFilter !== "ALL" && s.rankingTier !== tierFilter) return false;
      if (
        q &&
        !s.indicatorValue.toLowerCase().includes(q) &&
        !s.stixPattern.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [summaries, search, tierFilter]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setPublishNotice(null);

    const check = normalizeIndicator(indicatorType, indicatorValue);
    if (!check.ok) {
      setFormError(check.error);
      return;
    }

    const parsedTtl = Number(ttlHours);
    if (!Number.isFinite(parsedTtl) || parsedTtl < 1 || parsedTtl > 2160) {
      setFormError("TTL must be between 1 and 2160 hours (90 days).");
      return;
    }

    setSubmitting(true);
    try {
      const delivery = await onPublishReport({
        indicatorType,
        indicatorValue: check.value,
        category,
        severity,
        tlp,
        ttlHours: parsedTtl,
        description: description.trim() || undefined,
        externalRef: externalRef.trim() || undefined,
      });
      setIndicatorValue("");
      setDescription("");
      setExternalRef("");
      setPublishNotice(
        isConnected
          ? `Signed & shared (${delivery.sentDirect} direct WebRTC, ${delivery.sentRelayed} host-relayed).`
          : "Signed & stored locally (join/host a LAN session to broadcast to peers)."
      );
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const findPrimaryReportId = (key: string): string | null => {
    const found = storedMessages.find(
      (m) =>
        m.signatureValid &&
        m.message.payload.kind === "indicator" &&
        `${m.message.payload.indicatorType}:${m.message.payload.indicatorValue}` === key
    );
    return found && found.message.payload.kind === "indicator" ? found.message.payload.reportId : null;
  };

  const handleCopyExport = (summary: CorroborationSummary, format: "json" | "cef") => {
    const text =
      format === "json"
        ? JSON.stringify(summary, null, 2)
        : `CEF:0|SwarmSec|LAN_CTI|1.0|${summary.rankingTier}|SwarmSec Local Corroboration|${summary.localCorroborationScore}|pattern=${summary.stixPattern} sources=${summary.independentSources} downweighted=${summary.downweighted}`;
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedId(`${summary.indicatorKey}-${format}`);
      setTimeout(() => setCopiedId(null), 1600);
    });
  };

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-5 py-5">
      {/* Mandatory Advisory Banner per AGENTS.md */}
      <div className="flex items-start gap-3 rounded-lg border border-info/35 bg-info/10 p-3.5 font-mono text-xs">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-info" />
        <p className="text-foreground/95">
          <strong className="text-info">ADVISORY ONLY:</strong> SwarmSec computes deterministic
          local corroboration scores and trust rankings from signed reports. This output is NOT an
          automated block/allow decision — a human analyst must make that call.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Create & Sign Report Form */}
        <Card className="p-5 lg:col-span-4">
          <h2 className="flex items-center gap-2 font-mono text-base font-semibold">
            <ShieldAlert className="h-4 w-4 text-primary-light" />
            Share Signed CTI Report
          </h2>
          <p className="mt-1 text-xs text-muted-foreground">
            Reports are normalized, RFC 8785 canonicalized, and Ed25519-signed in the Main Process
            before sharing. TLP is constrained to CLEAR/GREEN.
          </p>

          <form onSubmit={(e) => void handleSubmit(e)} className="mt-4 space-y-3.5">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1">
                <Label htmlFor="ind-type">Indicator Type</Label>
                <select
                  id="ind-type"
                  value={indicatorType}
                  onChange={(e) => setIndicatorType(e.target.value as IndicatorType)}
                  className="h-9 w-full rounded-md border border-border bg-input px-2.5 font-mono text-xs text-foreground"
                >
                  <option value="ipv4">IPv4 Address (0.5)</option>
                  <option value="ipv6">IPv6 Address (0.5)</option>
                  <option value="domain">Domain Name (0.7)</option>
                  <option value="url">URL (0.8)</option>
                  <option value="sha256">SHA-256 Hash (1.0)</option>
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="ind-tlp">TLP Marking</Label>
                <select
                  id="ind-tlp"
                  value={tlp}
                  onChange={(e) => setTlp(e.target.value as TlpMarking)}
                  className="h-9 w-full rounded-md border border-border bg-input px-2.5 font-mono text-xs text-foreground"
                >
                  <option value="GREEN">TLP:GREEN</option>
                  <option value="CLEAR">TLP:CLEAR</option>
                </select>
              </div>
            </div>

            <div className="space-y-1">
              <Label htmlFor="ind-val">Indicator Value</Label>
              <Input
                id="ind-val"
                placeholder={
                  indicatorType === "ipv4"
                    ? "203.0.113.42"
                    : indicatorType === "domain"
                      ? "c2.malicious.example"
                      : indicatorType === "url"
                        ? "https://evil.example/payload"
                        : indicatorType === "sha256"
                          ? "64-character lowercase SHA-256 hex"
                          : "2001:db8::1"
                }
                value={indicatorValue}
                onChange={(e) => setIndicatorValue(e.target.value)}
                required
              />
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div className="space-y-1">
                <Label htmlFor="ind-cat">Category</Label>
                <select
                  id="ind-cat"
                  value={category}
                  onChange={(e) => setCategory(e.target.value as ReportCategory)}
                  className="h-9 w-full rounded-md border border-border bg-input px-2 font-mono text-xs text-foreground"
                >
                  <option value="c2">C2</option>
                  <option value="malware">Malware</option>
                  <option value="phishing">Phishing</option>
                  <option value="scanning">Scanning</option>
                  <option value="exfiltration">Exfil</option>
                  <option value="other">Other</option>
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="ind-sev">Severity</Label>
                <select
                  id="ind-sev"
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as ReportSeverity)}
                  className="h-9 w-full rounded-md border border-border bg-input px-2 font-mono text-xs text-foreground"
                >
                  <option value="low">Low</option>
                  <option value="medium">Medium</option>
                  <option value="high">High</option>
                  <option value="critical">Critical</option>
                </select>
              </div>
              <div className="space-y-1">
                <Label htmlFor="ind-ttl">TTL (hrs)</Label>
                <Input
                  id="ind-ttl"
                  type="number"
                  min={1}
                  max={2160}
                  value={ttlHours}
                  onChange={(e) => setTtlHours(e.target.value)}
                />
              </div>
            </div>

            <div className="space-y-1">
              <Label htmlFor="ind-ref">External Reference URL (Optional)</Label>
              <Input
                id="ind-ref"
                placeholder="https://feed.example/advisory/123"
                value={externalRef}
                onChange={(e) => setExternalRef(e.target.value)}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="ind-desc">Bounded Context (Max 500 chars)</Label>
              <Textarea
                id="ind-desc"
                maxLength={500}
                placeholder="First-hand observation notes (no sensitive PII or internal hostnames)..."
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>

            {formError && (
              <div className="rounded border border-destructive/40 bg-destructive/10 p-2.5 font-mono text-xs text-destructive">
                {formError}
              </div>
            )}
            {publishNotice && (
              <div className="rounded border border-success/40 bg-success/10 p-2.5 font-mono text-xs text-success">
                {publishNotice}
              </div>
            )}

            <Button type="submit" variant="cyber" className="w-full" disabled={submitting}>
              <Send className="h-4 w-4" />
              {submitting ? "Signing & Sending..." : "Sign & Broadcast Report"}
            </Button>
          </form>
        </Card>

        {/* Ranked Corroboration Feed */}
        <Card className="p-5 lg:col-span-8">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="font-mono text-base font-semibold">
                Local Corroboration &amp; Trust Ranking ({filtered.length})
              </h2>
              <p className="text-xs text-muted-foreground">
                Thresholds: Medium ≥ {thresholds.mediumCorroboration.toFixed(1)}, High ≥{" "}
                {thresholds.highCorroboration.toFixed(1)}
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-48">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search indicator..."
                  className="h-8 pl-8 text-xs"
                />
              </div>
              <select
                value={tierFilter}
                onChange={(e) => setTierFilter(e.target.value)}
                aria-label="Filter by corroboration tier"
                className="h-8 rounded-md border border-border bg-input px-2.5 font-mono text-xs text-foreground"
              >
                <option value="ALL">All Tiers</option>
                <option value="HIGH_CORROBORATION">High Corroboration</option>
                <option value="MEDIUM_CORROBORATION">Medium Corroboration</option>
                <option value="UNCONFIRMED">Unconfirmed</option>
                <option value="EXPIRED">Expired</option>
              </select>
            </div>
          </div>

          {filtered.length === 0 ? (
            <div className="rounded-lg border border-dashed border-border/70 py-14 text-center font-mono text-xs text-muted-foreground">
              No verified threat-intelligence reports match your filters yet.
            </div>
          ) : (
            <div className="space-y-3">
              {filtered.map((item) => {
                const isExpanded = expandedKey === item.indicatorKey;
                const primaryReportId = findPrimaryReportId(item.indicatorKey);
                const alreadyReportedBySelf = localPeerId
                  ? item.reporters.includes(localPeerId)
                  : false;

                return (
                  <div
                    key={item.indicatorKey}
                    className={`rounded-lg border p-4 transition-colors ${
                      item.downweighted
                        ? "border-destructive/40 bg-destructive/5"
                        : "border-border/70 bg-background/60"
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm font-bold text-foreground break-all">
                            {item.stixPattern}
                          </span>
                          <Badge
                            variant={
                              item.rankingTier === "HIGH_CORROBORATION"
                                ? "success"
                                : item.rankingTier === "MEDIUM_CORROBORATION"
                                  ? "info"
                                  : item.rankingTier === "EXPIRED"
                                    ? "secondary"
                                    : "warning"
                            }
                          >
                            Score {item.localCorroborationScore.toFixed(2)}
                          </Badge>
                          {item.downweighted && (
                            <Badge variant="destructive">FEEDBACK DOWNWEIGHTED</Badge>
                          )}
                          {item.flags.includes("feed_overlap") && (
                            <Badge variant="warning">FEED OVERLAP</Badge>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-muted-foreground">
                          <span>{item.statusText}</span>
                          <span>Sources: {item.independentSources}</span>
                          <span>Reports: {item.rawReportCount}</span>
                          <span>Opinions: {item.opinionCount}</span>
                          <span>Expires: {formatDateTime(item.earliestExpiresAt)}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5">
                        {primaryReportId && !alreadyReportedBySelf && (
                          <>
                            <Button
                              variant="success"
                              size="sm"
                              onClick={() =>
                                void onPublishOpinion({
                                  targetReportId: primaryReportId,
                                  targetIndicatorKey: item.indicatorKey,
                                  verdict: "agree",
                                  tlp: "GREEN",
                                })
                              }
                            >
                              <ThumbsUp className="h-3 w-3" />
                              Corroborate
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() =>
                                void onPublishOpinion({
                                  targetReportId: primaryReportId,
                                  targetIndicatorKey: item.indicatorKey,
                                  verdict: "disagree",
                                  tlp: "GREEN",
                                })
                              }
                            >
                              <ThumbsDown className="h-3 w-3" />
                            </Button>
                          </>
                        )}

                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setExpandedKey(isExpanded ? null : item.indicatorKey)}
                        >
                          {isExpanded ? (
                            <ChevronUp className="h-4 w-4" />
                          ) : (
                            <ChevronDown className="h-4 w-4" />
                          )}
                          Why?
                        </Button>
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="mt-3 space-y-3 border-t border-border/60 pt-3 font-mono text-xs">
                        <div>
                          <div className="mb-1.5 text-[10px] uppercase tracking-wider text-muted-foreground">
                            Deterministic Trust Ranking Breakdown
                          </div>
                          <ul className="space-y-1 text-[11px] text-foreground/90">
                            {item.explanation.map((line, i) => (
                              <li key={i} className="rounded bg-card/80 px-2.5 py-1.5">
                                {line}
                              </li>
                            ))}
                          </ul>
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                          <div className="text-[11px] text-muted-foreground">
                            Reporters: {item.reporters.join(", ")}
                          </div>
                          <div className="flex gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => handleCopyExport(item, "json")}
                            >
                              {copiedId === `${item.indicatorKey}-json` ? (
                                <Check className="h-3 w-3" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                              Copy JSON
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              onClick={() => handleCopyExport(item, "cef")}
                            >
                              {copiedId === `${item.indicatorKey}-cef` ? (
                                <Check className="h-3 w-3" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                              Copy CEF
                            </Button>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
