import { shortPeerId } from "@shared/identity";
import { useMemo, useState } from "react";
import {
  Users,
  Link2,
  Activity,
  Search,
  LogOut,
  Square,
  RotateCw,
  Radio,
  ShieldAlert,
} from "lucide-react";
import type {
  ActivityEvent,
  ConnectionState,
  HostSessionInfo,
  PeerLink,
  SessionMode,
  StoredThreatRecord,
  TopologyMode,
} from "@shared/events";
import type { SessionPeer } from "@shared/protocol";
import { Badge, Button, Card, Input } from "@renderer/components/ui/primitives";
import { MeshGraph } from "./MeshGraph";
import { PeerDetailDrawer } from "./PeerDetailDrawer";
import { formatTime } from "@renderer/lib/utils";

interface NetworkConsoleProps {
  sessionMode: SessionMode;
  connectionState: ConnectionState;
  connectionDetail: string;
  topologyMode: TopologyMode;
  hostInfo: HostSessionInfo | null;
  localPeerId: string | null;
  peers: SessionPeer[];
  links: PeerLink[];
  recentlyJoined: Record<string, number>;
  events: ActivityEvent[];
  storedMessages: StoredThreatRecord[];
  onLeaveSession: () => Promise<void>;
  onStopHost: () => Promise<void>;
  onReconnect: () => Promise<void>;
  onStopSimulation: () => Promise<void>;
}

export function NetworkConsole({
  sessionMode,
  connectionState,
  connectionDetail,
  topologyMode,
  hostInfo,
  localPeerId,
  peers,
  links,
  recentlyJoined,
  events,
  storedMessages,
  onLeaveSession,
  onStopHost,
  onReconnect,
  onStopSimulation,
}: NetworkConsoleProps) {
  const [selectedPeerId, setSelectedPeerId] = useState<string | null>(null);
  const [peerSearch, setPeerSearch] = useState("");
  const [eventFilter, setEventFilter] = useState<"all" | "peers" | "links" | "intel">("all");

  const directCount = links.filter((l) => l.mode === "direct").length;
  const relayedCount = links.filter((l) => l.mode === "relayed").length;
  const selectedPeer = peers.find((p) => p.peerId === selectedPeerId) ?? null;

  const filteredEvents = useMemo(() => {
    const q = peerSearch.trim().toLowerCase();
    return events.filter((ev) => {
      if (eventFilter === "peers" && ev.kind !== "peer_joined" && ev.kind !== "peer_left") return false;
      if (eventFilter === "links" && ev.kind !== "link_established" && ev.kind !== "link_closed") return false;
      if (
        eventFilter === "intel" &&
        ev.kind !== "report_shared" &&
        ev.kind !== "report_received" &&
        ev.kind !== "opinion_received"
      )
        return false;
      if (q && !ev.message.toLowerCase().includes(q) && !(ev.peerId ?? "").toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [events, eventFilter, peerSearch]);

  const topologyLabel =
    topologyMode === "direct"
      ? "Direct WebRTC Mesh"
      : topologyMode === "hybrid"
        ? "Hybrid (Direct + Host Relay)"
        : topologyMode === "relay"
          ? "LAN Host Relay"
          : "Awaiting Links";

  const excludedCount = storedMessages.filter((m) => !m.counts).length;

  return (
    <div className="mx-auto max-w-[1440px] space-y-5 px-5 py-5">
      {/* Top Action Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 font-mono text-lg font-bold">
            <Radio className="h-5 w-5 text-primary-light" />
            Live Network Console
          </h2>
          <p className="font-mono text-xs text-muted-foreground">{connectionDetail}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-56">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={peerSearch}
              onChange={(e) => setPeerSearch(e.target.value)}
              placeholder="Filter peers or events..."
              className="h-8 pl-8 text-xs"
            />
          </div>

          {sessionMode === "simulation" ? (
            <Button variant="outline" size="sm" onClick={() => void onStopSimulation()}>
              Exit Offline Simulation
            </Button>
          ) : hostInfo ? (
            <Button variant="destructive" size="sm" onClick={() => void onStopHost()}>
              <Square className="h-3.5 w-3.5" />
              Stop Host
            </Button>
          ) : connectionState === "connected" || connectionState === "connecting" ? (
            <Button variant="outline" size="sm" onClick={() => void onLeaveSession()}>
              <LogOut className="h-3.5 w-3.5" />
              Leave Session
            </Button>
          ) : connectionState === "disconnected" || connectionState === "error" ? (
            <Button variant="cyber" size="sm" onClick={() => void onReconnect()}>
              <RotateCw className="h-3.5 w-3.5" />
              Reconnect
            </Button>
          ) : null}
        </div>
      </div>

      {/* Compact CyberEye Metric Strip */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Card className="relative overflow-hidden p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[11px] uppercase text-muted-foreground">Verified Peers</span>
            <Users className="h-4 w-4 text-success" />
          </div>
          <div className="mt-1.5 font-mono text-2xl font-bold text-foreground">{peers.length}</div>
          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">Authenticated Ed25519</div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-gradient-to-r from-transparent via-primary/40 to-transparent" />
        </Card>

        <Card className="relative overflow-hidden p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[11px] uppercase text-muted-foreground">Established Links</span>
            <Link2 className="h-4 w-4 text-info" />
          </div>
          <div className="mt-1.5 font-mono text-2xl font-bold text-foreground">{links.length}</div>
          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
            {directCount} Direct · {relayedCount} Relayed
          </div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-gradient-to-r from-transparent via-info/40 to-transparent" />
        </Card>

        <Card className="relative overflow-hidden p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[11px] uppercase text-muted-foreground">Topology Mode</span>
            <Activity className="h-4 w-4 text-primary-light" />
          </div>
          <div className="mt-2 font-mono text-sm font-bold text-foreground">{topologyLabel}</div>
          <div className="mt-1 font-mono text-[11px] text-muted-foreground">
            {sessionMode === "simulation" ? "Synthetic Offline Demo" : "WSS TLS 1.3 · Honest Links"}
          </div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-gradient-to-r from-transparent via-primary/40 to-transparent" />
        </Card>

        <Card className="relative overflow-hidden p-4">
          <div className="flex items-center justify-between">
            <span className="font-mono text-[11px] uppercase text-muted-foreground">Stored CTI Items</span>
            <ShieldAlert className="h-4 w-4 text-warning" />
          </div>
          <div className="mt-1.5 font-mono text-2xl font-bold text-foreground">
            {storedMessages.length - excludedCount}
          </div>
          <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
            {excludedCount > 0
              ? `${excludedCount} more from excluded senders`
              : "Verified local records"}
          </div>
          <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-gradient-to-r from-transparent via-warning/40 to-transparent" />
        </Card>
      </div>

      {/* Central Mesh + Side Inspector / Activity Feed */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="space-y-4 lg:col-span-8">
          <MeshGraph
            peers={peers}
            links={links}
            localPeerId={localPeerId}
            recentlyJoined={recentlyJoined}
            selectedPeerId={selectedPeerId}
            searchFilter={peerSearch}
            onSelectPeer={setSelectedPeerId}
          />

          {/* Connected Peers Strip */}
          <Card className="p-4">
            <div className="mb-3 flex items-center justify-between">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Authenticated Participants ({peers.length})
              </h3>
              <span className="font-mono text-[11px] text-muted-foreground">
                Click any peer to inspect details
              </span>
            </div>
            {peers.length === 0 ? (
              <p className="font-mono text-xs text-muted-foreground">No authenticated peers connected.</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {peers.map((p) => (
                  <button
                    key={p.peerId}
                    type="button"
                    onClick={() => setSelectedPeerId(p.peerId)}
                    className={`flex items-center gap-2 rounded-md border px-2.5 py-1.5 font-mono text-xs transition-colors ${
                      selectedPeerId === p.peerId
                        ? "border-primary bg-primary/20 text-foreground"
                        : "border-border/70 bg-background/60 text-foreground/90 hover:border-primary/40"
                    }`}
                  >
                    <span
                      className={`h-2 w-2 rounded-full ${
                        p.role === "host" ? "bg-primary-light" : "bg-success"
                      }`}
                    />
                    <span title={p.peerId}>{shortPeerId(p.peerId)}</span>
                    {p.role === "host" && <Badge variant="default">HOST</Badge>}
                    {p.peerId === localPeerId && <Badge variant="info">YOU</Badge>}
                  </button>
                ))}
              </div>
            )}
          </Card>
        </div>

        {/* Right Sidebar: Peer Details Drawer + Live Event Feed */}
        <div className="space-y-4 lg:col-span-4">
          <PeerDetailDrawer
            peer={selectedPeer}
            localPeerId={localPeerId}
            links={links}
            storedMessages={storedMessages}
            onClose={() => setSelectedPeerId(null)}
          />

          <Card className="flex h-[480px] flex-col p-4">
            <div className="mb-3 flex items-center justify-between gap-2 border-b border-border/60 pb-2.5">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-foreground">
                Live Activity Feed
              </h3>
              <div className="flex gap-1">
                {(["all", "peers", "links", "intel"] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setEventFilter(f)}
                    className={`rounded px-2 py-0.5 font-mono text-[10px] uppercase ${
                      eventFilter === f
                        ? "bg-primary/25 text-foreground"
                        : "text-muted-foreground hover:text-foreground"
                    }`}
                  >
                    {f}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex-1 space-y-2 overflow-y-auto pr-1 font-mono text-xs">
              {filteredEvents.length === 0 ? (
                <p className="py-8 text-center text-muted-foreground">No events recorded yet.</p>
              ) : (
                filteredEvents.map((ev) => (
                  <div
                    key={ev.id}
                    className="rounded border border-border/50 bg-background/60 p-2.5"
                  >
                    <div className="flex items-center justify-between text-[10px] text-muted-foreground">
                      <span className="uppercase">{ev.kind.replace(/_/g, " ")}</span>
                      <span>{formatTime(ev.timestamp)}</span>
                    </div>
                    <p className="mt-1 leading-snug text-foreground/95">{ev.message}</p>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
