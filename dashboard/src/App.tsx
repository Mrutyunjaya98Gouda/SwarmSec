import { useCallback, useEffect, useState, useMemo } from "react";
import axios from "axios";
import {
  Radar,
  Shield,
  AlertTriangle,
  Server,
  Clock,
  Users,
  BarChart3,
  Activity,
  Loader2,
  Network,
  MessageSquare,
  History,
  TrendingUp,
  ChevronDown,
  ChevronUp,
  LogOut,
  Send,
  ThumbsUp,
  LayoutGrid,
  GitFork,
} from "lucide-react";
import clsx from "clsx";
import { twMerge } from "tailwind-merge";
import Registration from "./components/Registration";
import PublishModal from "./components/PublishModal";
import NetworkTopologyGraph, {
  type PeerStat,
  type TopologyApiData,
} from "./components/NetworkTopologyGraph";
import {
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
} from "recharts";

function cn(...inputs: (string | undefined | null | false)[]) {
  return twMerge(clsx(inputs));
}

function parseTimestamp(ts: string | number): Date | null {
  if (ts === null || ts === undefined || ts === "") return null;
  const d = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
  return Number.isNaN(d.getTime()) ? null : d;
}

interface FeedItem {
  pattern: string;
  local_corroboration_score: number;
  status: string;
  independent_sources: number;
  flags: string[];
  downweighted: boolean;
  reports_count: number;
  feedback_count: number;
  first_seen: string | number;
  last_seen: string | number;
  sources: string[];
  indicator_ids?: string[];
  identities: string[];
  timeline: { time: string | number; type: string; peer: string; score: number }[];
}

interface FeedResponse {
  ranked_indicators: FeedItem[];
  total_indicators: number;
  total_messages: number;
  advisory_disclaimer: string;
}

const API_URL = import.meta.env.VITE_API_URL || "/api";

export default function App() {
  const [data, setData] = useState<FeedResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState("");
  const [toast, setToast] = useState<string | null>(null);
  const [wsConnected, setWsConnected] = useState(false);
  const [searchTerm, setSearchTerm] = useState("");
  const [filterStatus, setFilterStatus] = useState("ALL");
  const [activeTab, setActiveTab] = useState<"dashboard" | "nodes">("dashboard");
  const [nodesViewMode, setNodesViewMode] = useState<"graph" | "cards">("graph");
  const [selectedIndicators, setSelectedIndicators] = useState<Set<string>>(new Set());
  const [peerAnalytics, setPeerAnalytics] = useState<Record<string, PeerStat>>({});
  const [topologyData, setTopologyData] = useState<TopologyApiData | null>(null);
  const [auth, setAuth] = useState<{org_id: string; credential_id: string; private_key_b64: string} | null>(() => {
    const cred = localStorage.getItem("swarmsec_auth");
    return cred ? JSON.parse(cred) : null;
  });
  const [publishModalOpen, setPublishModalOpen] = useState(false);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3500);
  }, []);

  const handleLogin = (loginData: {org_id: string; credential_id: string; private_key_b64: string}) => {
    localStorage.setItem("swarmsec_auth", JSON.stringify(loginData));
    setAuth(loginData);
  };

  const handleLogout = () => {
    localStorage.removeItem("swarmsec_auth");
    setAuth(null);
  };

  const fetchFeed = useCallback(async () => {
    try {
      const [feedResp, peerResp, topoResp] = await Promise.all([
        axios.get<FeedResponse>(`${API_URL}/feed`),
        axios.get<Record<string, PeerStat>>(`${API_URL}/analytics/peers`),
        axios.get<TopologyApiData>(`${API_URL}/analytics/topology`).catch(() => ({ data: null })),
      ]);
      setData(feedResp.data);
      setPeerAnalytics(peerResp.data);
      if (topoResp.data) {
        setTopologyData(topoResp.data);
      }
      setError("");
    } catch (err: any) {
      setError(err.message || "Failed to fetch P2P gossip feed");
    } finally {
      setLoading(false);
    }
  }, []);

  const handleManualSync = async () => {
    setSyncing(true);
    await fetchFeed();
    setTimeout(() => setSyncing(false), 600);
  };

  useEffect(() => {
    let ws: WebSocket;
    let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
    let cancelled = false;

    const refreshTopology = async () => {
      try {
        const [peerResp, topoResp] = await Promise.all([
          axios.get<Record<string, PeerStat>>(`${API_URL}/analytics/peers`),
          axios.get<TopologyApiData>(`${API_URL}/analytics/topology`),
        ]);
        if (!cancelled) {
          setPeerAnalytics(peerResp.data);
          setTopologyData(topoResp.data);
        }
      } catch {
        // Non-fatal: feed state already updated
      }
    };

    const connectWs = () => {
      const loc = window.location;
      const wsProtocol = loc.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = API_URL.startsWith("http")
        ? API_URL.replace("http://", "ws://").replace("https://", "wss://") + "/feed/stream"
        : `${wsProtocol}//${loc.host}${API_URL}/feed/stream`;
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        if (cancelled) return;
        setWsConnected(true);
        setError("");
        setLoading(false);
      };

      ws.onmessage = (event) => {
        if (cancelled) return;
        try {
          const feedData = JSON.parse(event.data);
          setData(feedData);
          setLoading(false);
          void refreshTopology();
        } catch (e) {
          console.error("Failed to parse websocket message", e);
        }
      };

      ws.onclose = () => {
        if (cancelled) return;
        setWsConnected(false);
        reconnectTimer = setTimeout(connectWs, 3000);
      };

      ws.onerror = () => {
        if (cancelled) return;
        setError("WebSocket connection failed. Reconnecting...");
      };
    };

    connectWs();

    // Initial HTTP fetch in an async IIFE to keep effect clean
    void (async () => {
      try {
        const [feedResp, peerResp, topoResp] = await Promise.all([
          axios.get<FeedResponse>(`${API_URL}/feed`),
          axios.get<Record<string, PeerStat>>(`${API_URL}/analytics/peers`),
          axios.get<TopologyApiData>(`${API_URL}/analytics/topology`).catch(() => ({ data: null })),
        ]);
        if (!cancelled) {
          setData(feedResp.data);
          setPeerAnalytics(peerResp.data);
          if (topoResp.data) setTopologyData(topoResp.data);
          setError("");
          setLoading(false);
        }
      } catch (err: any) {
        if (!cancelled) {
          setError(err.message || "Failed to fetch P2P gossip feed");
          setLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (ws) ws.close();
    };
  }, []);

  // HTTP polling fallback whenever WebSocket is disconnected
  useEffect(() => {
    if (wsConnected) return;

    const pollInterval = setInterval(() => {
      void fetchFeed();
    }, 15_000);

    return () => clearInterval(pollInterval);
  }, [wsConnected, fetchFeed]);

  // Compute active nodes dynamically from peers & sources
  const activeNodes = useMemo(() => {
    const nodeSet = new Set<string>(Object.keys(peerAnalytics));
    (data?.ranked_indicators || []).forEach((ind) => {
      (ind.identities || []).forEach((ident) => nodeSet.add(ident));
    });
    return Array.from(nodeSet);
  }, [data, peerAnalytics]);

  const highTrustCount =
    data?.ranked_indicators.filter((i) => i.local_corroboration_score >= 2.0)
      .length ?? 0;
  const flaggedCount =
    data?.ranked_indicators.filter((i) => i.downweighted).length ?? 0;

  const avgScore = data?.ranked_indicators.length
    ? (
        data.ranked_indicators.reduce(
          (acc, i) => acc + i.local_corroboration_score,
          0,
        ) / data.ranked_indicators.length
      ).toFixed(2)
    : "0.00";

  const totalFeedbackCount =
    data?.ranked_indicators.reduce((acc, i) => acc + i.feedback_count, 0) ?? 0;

  // Threat Hunting DSL Parser
  const parseQueryDSL = (item: FeedItem, query: string) => {
    if (!query) return true;

    let match = true;
    const lowerQuery = query.toLowerCase();

    if (lowerQuery.includes("score >=")) {
      const matchScore = lowerQuery.match(/score >= ([\d.]+)/);
      if (matchScore && matchScore[1]) {
        match = match && item.local_corroboration_score >= parseFloat(matchScore[1]);
      }
    }

    if (lowerQuery.includes("pattern:")) {
      const matchPattern = lowerQuery.match(/pattern: ?([a-z0-9.-]+)/);
      if (matchPattern && matchPattern[1]) {
        match = match && item.pattern.toLowerCase().includes(matchPattern[1]);
      }
    }

    if (!lowerQuery.includes("score") && !lowerQuery.includes("pattern:")) {
      match = match && item.pattern.toLowerCase().includes(lowerQuery);
    }

    return match;
  };

  const filteredIndicators = data?.ranked_indicators.filter((item) => {
    const matchesSearch = parseQueryDSL(item, searchTerm);
    const matchesStatus =
      filterStatus === "ALL" ||
      (filterStatus === "CONFIRMED" && item.status.startsWith("CONFIRMED")) ||
      (filterStatus === "UNCONFIRMED" && item.status.startsWith("UNCONFIRMED")) ||
      (filterStatus === "FLAGGED" && item.downweighted);
    return matchesSearch && matchesStatus;
  }) || [];

  const handleExportCEF = (itemsToExport: FeedItem[]) => {
    if (!itemsToExport.length) return;
    const cefLines = itemsToExport.map((ind) => {
      return `CEF:0|SwarmSec|P2P_Exchange|1.0|${ind.status}|SwarmSec Threat Intel|${ind.local_corroboration_score}|msg=${ind.pattern} src_count=${ind.independent_sources} downweighted=${ind.downweighted}`;
    });
    const cefText = cefLines.join("\n");
    navigator.clipboard.writeText(cefText).then(() => {
      showToast(`Copied ${cefLines.length} indicator(s) to clipboard in CEF format.`);
    });
  };

  const handleEndorseItems = async (itemsToEndorse: FeedItem[]) => {
    if (!auth || !itemsToEndorse.length) return;
    let submitted = 0;
    for (const ind of itemsToEndorse) {
      const targetId = ind.indicator_ids?.[0] || ind.sources?.[0];
      if (!targetId) continue;
      try {
        await axios.post(`${API_URL}/feedback`, {
          credential_id: auth.credential_id,
          private_key_b64: auth.private_key_b64,
          indicator_id: targetId,
          opinion: "agree",
        });
        submitted += 1;
      } catch (err) {
        console.error("Failed to endorse indicator", ind.pattern, err);
      }
    }
    setSelectedIndicators(new Set());
    await fetchFeed();
    showToast(`Signed and gossiped ${submitted} corroborating endorsement(s).`);
  };

  const toggleSelection = (pattern: string) => {
    const next = new Set(selectedIndicators);
    if (next.has(pattern)) next.delete(pattern);
    else next.add(pattern);
    setSelectedIndicators(next);
  };

  if (!auth) {
    return <Registration onLogin={handleLogin} apiUrl={API_URL} />;
  }

  return (
    <div className="min-h-screen bg-background font-sans text-foreground">
      {/* HEADER */}
      <header className="border-b border-border/50 bg-card/50 backdrop-blur-md sticky top-0 z-50">
        <div className="container mx-auto px-4 md:px-6 py-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div
              className="flex items-center gap-3 cursor-pointer"
              onClick={() => setActiveTab("dashboard")}
            >
              <div className="relative">
                <Network className="h-8 w-8 text-primary" />
                <div className="absolute -top-1 -right-1 h-3 w-3 bg-primary rounded-full animate-pulse" />
              </div>
              <div>
                <h1 className="text-xl font-bold font-mono tracking-tight">
                  SWARM<span className="text-primary">SEC</span>
                </h1>
                <p className="text-xs text-muted-foreground font-mono hidden sm:block">
                  Permissioned P2P CTI Exchange
                </p>
              </div>
            </div>

            <div className="flex items-center gap-4 md:gap-6">
              <div className="hidden sm:flex items-center gap-2 text-xs font-mono bg-card/80 border border-border/50 px-2 py-1 rounded-full">
                <div className={`h-2 w-2 rounded-full ${wsConnected ? 'bg-green-500 shadow-[0_0_8px_rgba(34,197,94,0.6)]' : 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.6)] animate-pulse'}`} />
                <span className="text-muted-foreground">{wsConnected ? 'LIVE' : 'OFFLINE'}</span>
              </div>
              <nav className="hidden md:flex items-center gap-6 text-sm">
                <button
                  onClick={() => setActiveTab("dashboard")}
                  className={cn(
                    "transition-colors flex items-center gap-2",
                    activeTab === "dashboard"
                      ? "nav-active font-semibold text-foreground"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <BarChart3 className="h-4 w-4" />
                  <span>Trust Ranking</span>
                </button>
                <button
                  onClick={() => setActiveTab("nodes")}
                  className={cn(
                    "transition-colors flex items-center gap-2",
                    activeTab === "nodes"
                      ? "nav-active font-semibold text-foreground"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <Users className="h-4 w-4" />
                  <span>Peer Network</span>
                </button>
                <a
                  href={`${API_URL}/docs`}
                  target="_blank"
                  rel="noreferrer"
                  className="transition-colors flex items-center gap-2 text-muted-foreground hover:text-primary font-mono text-xs"
                >
                  [API DOCS]
                </a>
              </nav>

              <div className="hidden sm:flex items-center gap-2 text-xs font-mono">
                <div
                  className={cn(
                    "h-2 w-2 rounded-full",
                    error ? "bg-destructive" : "bg-success animate-pulse",
                  )}
                />
                <span className="text-muted-foreground">
                  {error ? "Gossip Offline" : "Gossip Active"}
                </span>
              </div>

              <div className="hidden sm:flex items-center gap-4 border-l border-border/50 pl-6">
                <div className="text-xs font-mono text-muted-foreground">
                  Org: <span className="text-primary font-bold">{auth.org_id}</span>
                </div>
                <button onClick={handleLogout} className="p-1.5 text-muted-foreground hover:text-foreground hover:bg-white/5 rounded-md transition-colors" title="Logout">
                  <LogOut className="w-4 h-4" />
                </button>
              </div>

              <div className="flex items-center gap-3 border-l border-border/50 pl-6">
                <button
                  onClick={() => setPublishModalOpen(true)}
                  className="cyber-button px-4 py-2 rounded-md text-sm font-semibold flex items-center gap-2 bg-primary/20 text-primary border border-primary/50 hover:bg-primary/30"
                >
                  <Send className="w-4 h-4" />
                  <span className="hidden sm:inline">Publish Threat</span>
                </button>
                <button
                  onClick={handleManualSync}
                  disabled={syncing}
                  className="cyber-button px-4 py-2 rounded-md text-sm font-semibold flex items-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
                >
                  {syncing ? (
                    <Loader2 className="w-4 h-4 animate-spin" />
                  ) : (
                    <Radar className="w-4 h-4" />
                  )}
                  <span className="hidden sm:inline">Poll Network</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </header>

      {toast && (
        <div className="fixed top-20 right-6 z-[80] bg-card border border-primary/50 text-foreground font-mono text-xs px-4 py-3 rounded-lg shadow-xl">
          {toast}
        </div>
      )}

      {/* MAIN VIEW */}
      <main className="container mx-auto px-4 md:px-6 py-8 space-y-8">
        {activeTab === "dashboard" ? (
          <>
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
              <div>
                <h1 className="text-2xl font-bold font-mono flex items-center gap-3">
                  <Shield className="h-6 w-6 text-primary" />
                  Local Trust Ranking
                </h1>
                <p className="text-sm text-muted-foreground mt-1">
                  Explainable local corroboration scores computed deterministically by this node
                </p>
              </div>
            </div>

            {/* Advisory Warning */}
            <div className="flex items-start sm:items-center gap-3 p-4 border border-info/30 bg-info/10 rounded-lg text-sm font-mono shadow-[0_0_15px_rgba(59,130,246,0.1)]">
              <AlertTriangle className="h-5 w-5 text-info shrink-0 mt-0.5 sm:mt-0" />
              <span className="text-foreground/90">
                <strong className="text-info">ADVISORY ONLY:</strong>{" "}
                {data?.advisory_disclaimer ||
                  "SwarmSec computes local corroboration scores and trust rankings. This is NOT an automated block/allow decision; a human analyst must make that call."}
              </span>
            </div>

            {/* Stats Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <StatCard
                title="STIX 2.1 Indicators"
                value={data?.total_indicators ?? 0}
                subtitle="Gossiped"
                icon={Activity}
                colorClass="text-primary"
                borderClass="border-primary/30"
                bgClass="from-primary/10"
              />
              <StatCard
                title="High Corroboration"
                value={highTrustCount}
                subtitle="Confirmed"
                icon={Shield}
                colorClass="text-success"
                borderClass="border-success/30"
                bgClass="from-success/10"
              />
              <StatCard
                title="Down-Weighted Indicators"
                value={flaggedCount}
                subtitle="Correlated"
                icon={AlertTriangle}
                colorClass="text-destructive"
                borderClass="border-destructive/30"
                bgClass="from-destructive/10"
              />
              <StatCard
                title="Known Peers"
                value={activeNodes.length}
                subtitle="Identities"
                icon={Users}
                colorClass="text-info"
                borderClass="border-info/30"
                bgClass="from-info/10"
              />
            </div>

            {/* Layout Grid */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              {/* Left Column (Feed) */}
              <div className="lg:col-span-2 flex flex-col gap-6">
                <div className="p-6 border border-border/50 bg-card/50 backdrop-blur-sm rounded-xl min-h-[400px]">
                  <div className="flex items-center justify-between mb-6">
                    <h2 className="font-mono font-semibold flex items-center gap-2">
                      <Clock className="h-5 w-5 text-primary" />
                      Live P2P Threat Feed
                    </h2>
                    <div className="flex items-center gap-3">
                      <span className="text-xs text-muted-foreground font-mono">
                        {data?.total_messages ?? 0} total messages
                      </span>
                      <button
                        onClick={() => handleExportCEF(data?.ranked_indicators || [])}
                        className="px-3 py-1 bg-primary/20 text-primary text-xs font-mono rounded border border-primary/50 hover:bg-primary/30 transition"
                      >
                        Export All
                      </button>
                    </div>
                  </div>

                  <div className="flex flex-col sm:flex-row items-center gap-4 mb-6">
                    <div className="flex-1 w-full relative">
                      <input
                        type="text"
                        placeholder="Search or Threat Hunt (e.g., score >= 2 AND pattern: 198.51.100)"
                        className="w-full bg-background/50 border border-border/50 rounded-lg px-4 py-2 font-mono text-sm focus:outline-none focus:border-primary/50"
                        value={searchTerm}
                        onChange={(e) => setSearchTerm(e.target.value)}
                      />
                    </div>
                    <select
                      className="bg-background/50 border border-border/50 rounded-lg px-4 py-2 font-mono text-sm focus:outline-none focus:border-primary/50"
                      value={filterStatus}
                      onChange={(e) => setFilterStatus(e.target.value)}
                    >
                      <option value="ALL">All Statuses</option>
                      <option value="CONFIRMED">Confirmed Only</option>
                      <option value="UNCONFIRMED">Unconfirmed Only</option>
                      <option value="FLAGGED">Down-Weighted (Correlated Evidence)</option>
                    </select>
                  </div>

                  {loading && !data ? (
                    <div className="flex justify-center py-12">
                      <Loader2 className="h-8 w-8 text-primary animate-spin" />
                    </div>
                  ) : error ? (
                    <div className="text-destructive font-mono p-4 bg-destructive/10 rounded-lg border border-destructive/30">
                      {error} - Ensure the Node is running on {API_URL}
                    </div>
                  ) : filteredIndicators.length === 0 ? (
                    <div className="flex flex-col items-center justify-center py-16 text-center">
                      <Radar className="h-16 w-16 text-primary/20 mb-4" />
                      <p className="text-muted-foreground font-mono">
                        No STIX 2.1 indicators matched your filters.
                      </p>
                      <p className="text-xs text-muted-foreground/60 mt-2">
                        Adjust search or wait for gossip...
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      {filteredIndicators.map((item) => (
                        <IndicatorRow
                          key={item.pattern}
                          item={item}
                          selected={selectedIndicators.has(item.pattern)}
                          onSelect={() => toggleSelection(item.pattern)}
                          onEndorse={() => void handleEndorseItems([item])}
                          onInspectPeer={() => {
                            setNodesViewMode("graph");
                            setActiveTab("nodes");
                          }}
                        />
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Right Column (Quick Stats) */}
              <div className="p-6 border border-border/50 bg-card/50 backdrop-blur-sm rounded-xl h-fit sticky top-24">
                <h2 className="font-mono font-semibold flex items-center gap-2 mb-6">
                  <Activity className="h-5 w-5 text-primary" />
                  Node Analytics
                </h2>

                <div className="space-y-4">
                  <div className="flex items-center justify-between p-4 rounded-lg bg-background/50 border border-border/30">
                    <span className="text-sm text-muted-foreground font-medium">
                      Avg Corroboration
                    </span>
                    <span className="font-mono font-bold text-lg">
                      {avgScore}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-4 rounded-lg bg-background/50 border border-border/30">
                    <span className="text-sm text-muted-foreground font-medium">
                      Cross-Endorsements
                    </span>
                    <span className="font-mono font-bold text-success text-lg">
                      {totalFeedbackCount}
                    </span>
                  </div>
                  <div
                    className={cn(
                      "flex items-center justify-between p-4 rounded-lg border transition-colors",
                      flaggedCount > 0
                        ? "bg-destructive/10 border-destructive/30"
                        : "bg-background/50 border-border/30",
                    )}
                  >
                    <span className="text-sm font-medium text-muted-foreground">
                      Down-Weighting Filter
                    </span>
                    <span
                      className={cn(
                        "font-mono font-bold text-lg",
                        flaggedCount > 0
                          ? "text-destructive text-glow-red"
                          : "text-muted-foreground",
                      )}
                    >
                      {flaggedCount > 0 ? "ACTIVE" : "STANDBY"}
                    </span>
                  </div>
                </div>

                <div className="mt-6 pt-6 border-t border-border/50">
                  <button
                    onClick={() => {
                      setNodesViewMode("graph");
                      setActiveTab("nodes");
                    }}
                    className="w-full cyber-button bg-transparent py-2.5 rounded-md text-sm font-semibold transition-all flex items-center justify-center gap-2"
                  >
                    <Network className="h-4 w-4" />
                    View P2P Topology
                  </button>
                </div>
              </div>
            </div>
          </>
        ) : (
          /* NODES & TOPOLOGY TAB */
          <div className="space-y-6 animate-fade-in">
            <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
              <div>
                <h1 className="text-2xl font-bold font-mono flex items-center gap-3">
                  <Network className="h-6 w-6 text-primary" />
                  P2P Network Topology & Peer Organizations
                </h1>
                <p className="text-sm text-muted-foreground mt-1">
                  Cryptographically verified peer identities, STIX 2.1 sightings, and correlated-evidence endorsement flows
                </p>
              </div>
              <div className="inline-flex rounded-lg border border-border/60 bg-background/60 p-1 text-xs font-mono">
                <button
                  onClick={() => setNodesViewMode("graph")}
                  className={cn(
                    "px-3 py-1.5 rounded-md flex items-center gap-1.5 transition",
                    nodesViewMode === "graph"
                      ? "bg-primary text-primary-foreground font-semibold"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <GitFork className="w-3.5 h-3.5" />
                  Topology Graph View
                </button>
                <button
                  onClick={() => setNodesViewMode("cards")}
                  className={cn(
                    "px-3 py-1.5 rounded-md flex items-center gap-1.5 transition",
                    nodesViewMode === "cards"
                      ? "bg-primary text-primary-foreground font-semibold"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <LayoutGrid className="w-3.5 h-3.5" />
                  Peer Cards View
                </button>
              </div>
            </div>

            {nodesViewMode === "graph" ? (
              <NetworkTopologyGraph
                topology={topologyData}
                indicators={data?.ranked_indicators || []}
                peerAnalytics={peerAnalytics}
                localOrgId={auth.org_id}
                localCredentialId={auth.credential_id}
              />
            ) : (
              <div className="p-6 border border-border/50 bg-card/50 backdrop-blur-sm rounded-xl min-h-[400px]">
                {activeNodes.length === 0 ? (
                  <div className="flex flex-col items-center justify-center py-16 text-center">
                    <Users className="h-16 w-16 text-primary/20 mb-4" />
                    <p className="text-muted-foreground font-mono">
                      No cryptographic peers detected yet.
                    </p>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-4">
                    {activeNodes.map((node) => {
                      const stats = peerAnalytics[node] || { reputation_score: 50, reports: 0 };
                      return (
                        <div
                          key={node}
                          className="p-4 border border-border/40 bg-background/40 rounded-lg flex items-center gap-4 hover:border-primary/50 hover:bg-primary/5 transition-all group"
                        >
                          <div className="h-10 w-10 shrink-0 rounded bg-primary/10 flex items-center justify-center border border-primary/20 group-hover:scale-110 transition-transform">
                            <Server className="h-5 w-5 text-primary" />
                          </div>
                          <div className="min-w-0 flex-1">
                            <div
                              className="font-mono text-sm font-semibold truncate flex items-center justify-between"
                              title={node}
                            >
                              <span>{node.substring(0, 8)}...</span>
                              <span className={cn("text-xs", stats.reputation_score >= 80 ? "text-success" : stats.reputation_score <= 20 ? "text-destructive" : "text-primary")}>
                                {stats.reputation_score}/100
                              </span>
                            </div>
                            <div className="text-[10px] text-success flex items-center gap-1.5 mt-1 font-mono uppercase tracking-widest">
                              <div className="h-1.5 w-1.5 bg-success rounded-full animate-pulse" />{" "}
                              {stats.reports} Contributions
                            </div>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </main>

      {/* Floating Action Bar for Bulk Operations */}
      {selectedIndicators.size > 0 && (
        <div className="fixed bottom-6 left-1/2 -translate-x-1/2 bg-card/90 backdrop-blur-md border border-primary/50 px-6 py-4 rounded-xl shadow-[0_0_20px_rgba(59,130,246,0.2)] flex items-center gap-6 z-50 animate-fade-in">
          <div className="font-mono text-sm">
            <strong className="text-primary">{selectedIndicators.size}</strong> indicators selected
          </div>
          <div className="flex items-center gap-3">
            <button
              className="px-4 py-2 bg-background border border-border/50 text-foreground font-mono text-xs rounded hover:bg-primary/10 transition"
              onClick={() => handleExportCEF(data?.ranked_indicators.filter(i => selectedIndicators.has(i.pattern)) || [])}
            >
              Export Selected
            </button>
            <button
              className="px-4 py-2 bg-success/20 border border-success/50 text-success font-mono text-xs rounded hover:bg-success/30 transition"
              onClick={() =>
                void handleEndorseItems(
                  data?.ranked_indicators.filter((i) => selectedIndicators.has(i.pattern)) || [],
                )
              }
            >
              Endorse Selected
            </button>
            <button
              className="p-2 text-muted-foreground hover:text-foreground"
              onClick={() => setSelectedIndicators(new Set())}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      <PublishModal
        isOpen={publishModalOpen}
        onClose={() => setPublishModalOpen(false)}
        apiUrl={API_URL}
        auth={auth}
        onSuccess={handleManualSync}
      />
    </div>
  );
}

// ----------------------------------------------------
// COMPONENTS
// ----------------------------------------------------

function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  colorClass,
  borderClass,
  bgClass,
}: any) {
  return (
    <div
      className={cn(
        "p-5 rounded-xl border bg-gradient-to-br to-transparent transition-all group hover:-translate-y-1",
        borderClass,
        bgClass,
        "hover:border-opacity-100",
      )}
    >
      <div className="flex items-center justify-between mb-3">
        <Icon className={cn("h-5 w-5", colorClass)} />
        <span
          className={cn(
            "text-[10px] px-2 py-0.5 rounded border uppercase tracking-widest font-semibold bg-background/50",
            borderClass,
            colorClass,
          )}
        >
          {subtitle}
        </span>
      </div>
      <div className={cn("text-3xl font-bold font-mono text-glow", colorClass)}>
        {value}
      </div>
      <div className="text-xs text-muted-foreground mt-1 font-medium">
        {title}
      </div>
    </div>
  );
}

function IndicatorRow({
  item,
  selected,
  onSelect,
  onEndorse,
  onInspectPeer,
}: {
  item: FeedItem;
  selected: boolean;
  onSelect: () => void;
  onEndorse: () => void;
  onInspectPeer: () => void;
}) {
  const [expanded, setExpanded] = useState(false);
  const isHighTrust = item.local_corroboration_score >= 2.0;
  const isUnconfirmed = item.status.startsWith("UNCONFIRMED");

  const formatDate = (timestamp: string | number) => {
    const parsed = parseTimestamp(timestamp);
    if (!parsed) return "Unknown";
    return parsed.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  };

  return (
    <div
      className={cn(
        "flex flex-col p-4 rounded-lg transition-all border",
        item.downweighted
          ? "border-destructive/30 bg-destructive/10 hover:bg-destructive/20"
          : "border-border/40 bg-background/40 hover:bg-background/80 hover:border-border/80",
      )}
    >
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 w-full">
        <div className="flex items-start sm:items-center gap-4 w-full">
          <input
            type="checkbox"
            className="mt-1 sm:mt-0 w-4 h-4 rounded border-border/50 bg-background/50 accent-primary cursor-pointer shrink-0"
            checked={selected}
            onChange={(e) => {
              e.stopPropagation();
              onSelect();
            }}
          />
          <div
            className="flex flex-col items-center justify-center p-3 border border-border/30 rounded bg-background/50 min-w-[80px] shrink-0 cursor-pointer"
            onClick={() => setExpanded(!expanded)}
          >
            <span
              className={cn(
                "text-xl font-bold font-mono",
                isHighTrust && !item.downweighted
                  ? "text-success text-glow-green"
                  : item.downweighted
                    ? "text-destructive text-glow-red"
                    : "text-foreground",
              )}
            >
              {item.local_corroboration_score.toFixed(1)}
            </span>
            <span className="text-[9px] text-muted-foreground uppercase tracking-widest mt-1">
              Score
            </span>
          </div>

          <div
            className="flex-1 min-w-0 py-1 cursor-pointer"
            onClick={() => setExpanded(!expanded)}
          >
            <div className="font-mono text-sm md:text-base font-medium flex flex-wrap items-center gap-2 mb-2">
              <span className="break-all">{item.pattern}</span>
              {item.flags.map((flag, idx) => (
                <span
                  key={idx}
                  className={cn(
                    "text-[10px] px-2 py-0.5 rounded border uppercase tracking-widest flex items-center font-semibold whitespace-nowrap",
                    flag.includes("downweighted")
                      ? "bg-destructive/20 text-destructive border-destructive/30"
                      : "bg-warning/20 text-warning border-warning/30",
                  )}
                >
                  {flag.includes("downweighted") ? (
                    <AlertTriangle className="w-3 h-3 mr-1" />
                  ) : null}
                  {flag.replace(/_/g, " ")}
                </span>
              ))}
              {isHighTrust && !item.downweighted && (
                <span className="text-[10px] px-2 py-0.5 rounded bg-success/20 text-success border border-success/30 uppercase tracking-widest flex items-center font-semibold whitespace-nowrap">
                  <Shield className="w-3 h-3 mr-1" /> Corroborated
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-muted-foreground">
              <span
                className="flex items-center gap-1.5"
                title="Number of independent organizations that corroborated this"
              >
                <Users className="w-3.5 h-3.5" />
                <strong className="text-foreground">
                  {item.independent_sources}
                </strong>{" "}
                {item.independent_sources === 1 ? "org" : "orgs"}
              </span>
              <span
                className="flex items-center gap-1.5"
                title="Number of raw report messages"
              >
                <MessageSquare className="w-3.5 h-3.5" />
                <strong className="text-foreground">
                  {item.reports_count}
                </strong>{" "}
                {item.reports_count === 1 ? "report" : "reports"}
              </span>
              <span
                className="flex items-center gap-1.5"
                title="Number of feedback/endorsement messages"
              >
                <Activity className="w-3.5 h-3.5" />
                <strong className="text-foreground">
                  {item.feedback_count}
                </strong>{" "}
                feedback
              </span>
              <span className="flex items-center gap-1.5" title="Time first seen">
                <History className="w-3.5 h-3.5" />
                {formatDate(item.first_seen)}
              </span>
              <span
                className={cn(
                  "px-1.5 py-0.5 rounded bg-background/50 border border-border/50 uppercase tracking-wider text-[10px] font-bold",
                  isUnconfirmed ? "text-muted-foreground" : "text-foreground",
                )}
              >
                {item.status}
              </span>
            </div>

            {item.identities && item.identities.length > 0 && (
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <span className="text-[10px] text-muted-foreground uppercase tracking-widest mr-1">Reported by:</span>
                {item.identities.map((ident: string) => (
                  <span
                    key={ident}
                    className="text-[10px] font-mono px-2 py-0.5 bg-primary/10 text-primary border border-primary/20 rounded cursor-pointer hover:bg-primary/20 hover:border-primary/40 transition flex items-center gap-1.5"
                    onClick={(e) => {
                      e.stopPropagation();
                      onInspectPeer();
                    }}
                    title={`Inspect peer ${ident} in Topology Graph`}
                  >
                    <Server className="w-3 h-3" />
                    {ident.substring(0, 8)}...
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0 pl-2">
          <button
            onClick={(e) => {
              e.stopPropagation();
              onEndorse();
            }}
            className="px-2.5 py-1 text-[11px] font-mono rounded border border-success/40 bg-success/10 text-success hover:bg-success/20 transition flex items-center gap-1"
            title="Submit signed STIX Opinion endorsing this indicator"
          >
            <ThumbsUp className="w-3 h-3" />
            Endorse
          </button>
          <button
            onClick={() => setExpanded(!expanded)}
            className="opacity-60 hover:opacity-100 p-1"
          >
            {expanded ? <ChevronUp /> : <ChevronDown />}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="mt-4 pt-4 border-t border-border/30 animate-fade-in">
          <h4 className="text-xs font-mono font-semibold text-muted-foreground mb-4 uppercase tracking-widest flex items-center gap-2">
            <TrendingUp className="w-4 h-4" /> Score Progression Timeline
          </h4>
          <div className="h-48 w-full bg-background/30 rounded-lg p-2 border border-border/20">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart
                data={item.timeline?.map((t) => {
                  const d = parseTimestamp(t.time);
                  return {
                    ...t,
                    timeStr: d ? d.toLocaleTimeString() : String(t.time),
                  };
                })}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#333" opacity={0.5} />
                <XAxis
                  dataKey="timeStr"
                  tick={{ fill: '#888', fontSize: 10, fontFamily: 'monospace' }}
                  tickMargin={10}
                  axisLine={{ stroke: '#333' }}
                />
                <YAxis
                  tick={{ fill: '#888', fontSize: 10, fontFamily: 'monospace' }}
                  domain={[0, 'dataMax + 1']}
                  axisLine={{ stroke: '#333' }}
                />
                <Tooltip
                  contentStyle={{ backgroundColor: '#111', borderColor: '#333', fontFamily: 'monospace', fontSize: '12px' }}
                  labelStyle={{ color: '#888' }}
                  formatter={(value: any, _name: any, props: any) => {
                    return [
                      <div key="custom-tooltip">
                        <span className="text-primary font-bold">{value}</span>
                        <div className="text-[10px] text-muted-foreground mt-1 uppercase">
                          {props.payload.type} from {props.payload.peer.substring(0, 8)}...
                        </div>
                      </div>,
                      "Score"
                    ];
                  }}
                />
                <Line
                  type="stepAfter"
                  dataKey="score"
                  stroke="var(--color-primary, #3b82f6)"
                  strokeWidth={2}
                  dot={<CustomDot />}
                  activeDot={{ r: 6, fill: "var(--color-primary, #3b82f6)", stroke: "#fff", strokeWidth: 2 }}
                  isAnimationActive={true}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}
    </div>
  );
}

const CustomDot = (props: any) => {
  const { cx, cy, payload } = props;
  const isFeedback = payload.type === "feedback";

  if (isFeedback) {
    return (
      <circle cx={cx} cy={cy} r={4} fill="#eab308" stroke="#333" strokeWidth={1} />
    );
  }

  return (
    <circle cx={cx} cy={cy} r={3} fill="#3b82f6" stroke="#111" strokeWidth={1} />
  );
};
