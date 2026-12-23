import { shortPeerId } from "@shared/identity";
import {
  Network,
  Radio,
  ShieldAlert,
  Lock,
  Wifi,
  WifiOff,
  Loader2,
  AlertTriangle,
  FlaskConical,
  Building2,
} from "lucide-react";
import type { ConnectionState, SessionMode, TopologyMode } from "@shared/events";
import type { LocalRegistrarRecord } from "@shared/registrar";
import { Badge } from "@renderer/components/ui/primitives";
import { cn } from "@renderer/lib/utils";

export type ActiveTab = "start" | "console" | "intel" | "privacy";

interface HeaderProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  connectionState: ConnectionState;
  sessionMode: SessionMode;
  topologyMode: TopologyMode;
  peerCount: number;
  localPeerId: string | null;
  registrarRecord?: LocalRegistrarRecord | null;
  onOpenRegistrar?: () => void;
}

function getConnectionBadge(state: ConnectionState) {
  switch (state) {
    case "hosting":
      return { variant: "success" as const, label: "Hosting LAN", icon: Wifi };
    case "connected":
      return { variant: "success" as const, label: "Connected", icon: Wifi };
    case "connecting":
      return { variant: "info" as const, label: "Connecting", icon: Loader2, spin: true };
    case "reconnecting":
      return { variant: "warning" as const, label: "Reconnecting", icon: Loader2, spin: true };
    case "disconnected":
      return { variant: "warning" as const, label: "Disconnected", icon: WifiOff };
    case "error":
      return { variant: "destructive" as const, label: "Error", icon: AlertTriangle };
    default:
      return { variant: "secondary" as const, label: "Standby", icon: WifiOff };
  }
}

export function Header({
  activeTab,
  onSelectTab,
  connectionState,
  sessionMode,
  topologyMode,
  peerCount,
  localPeerId,
  registrarRecord,
  onOpenRegistrar,
}: HeaderProps) {
  const conn = getConnectionBadge(connectionState);
  const ConnIcon = conn.icon;

  const navItems: { id: ActiveTab; label: string; icon: typeof Network }[] = [
    { id: "start", label: "Start / Join", icon: Radio },
    { id: "console", label: "Network Console", icon: Network },
    { id: "intel", label: "Threat Intel", icon: ShieldAlert },
    { id: "privacy", label: "Privacy & Data", icon: Lock },
  ];

  return (
    <header data-connection-state={connectionState} className="sticky top-0 z-40 border-b border-border/70 bg-card/75 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-5 py-3">
        <div className="flex items-center gap-3">
          <div className="relative flex h-9 w-9 items-center justify-center rounded-lg border border-primary/40 bg-primary/15">
            <Network className="h-5 w-5 text-primary-light" />
            {(connectionState === "hosting" || connectionState === "connected") && (
              <span className="absolute -right-1 -top-1 h-2.5 w-2.5 rounded-full bg-success" />
            )}
          </div>
          <div>
            <h1 className="font-mono text-base font-bold tracking-tight text-foreground">
              SWARM<span className="text-primary-light">SEC</span>
            </h1>
            <p className="font-mono text-[11px] text-muted-foreground">
              Pseudonymous LAN CTI Mesh
            </p>
          </div>
        </div>

        <nav aria-label="Primary navigation" className="flex items-center gap-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={cn(
                  "flex items-center gap-2 rounded-md px-3 py-1.5 font-mono text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                  active
                    ? "border border-primary/40 bg-primary/15 font-semibold text-foreground"
                    : "border border-transparent text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                )}
              >
                <Icon className={cn("h-3.5 w-3.5", active && "text-primary-light")} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="flex flex-wrap items-center gap-2">
          {sessionMode === "simulation" ? (
            <Badge variant="warning">
              <FlaskConical className="h-3 w-3" />
              OFFLINE SIMULATION
            </Badge>
          ) : (
            <Badge variant="outline" className="text-muted-foreground">
              LAN WSS TLS 1.3 · {topologyMode.toUpperCase()}
            </Badge>
          )}

          <Badge variant={conn.variant}>
            <ConnIcon className={cn("h-3 w-3", conn.spin && "animate-spin")} />
            <span>{conn.label}</span>
            {peerCount > 0 && <span className="opacity-80">({peerCount})</span>}
          </Badge>

          {onOpenRegistrar && (
            <button
              type="button"
              onClick={onOpenRegistrar}
              className="focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded"
              title="Open Organization Registration & Registrar Settings"
            >
              {registrarRecord &&
              registrarRecord.resolvedStatus === "active" &&
              registrarRecord.keyMatchesLocalIdentity ? (
                <Badge variant="success">
                  <Building2 className="h-3 w-3" />
                  ORG VERIFIED (2-of-3)
                </Badge>
              ) : registrarRecord ? (
                <Badge variant="destructive">
                  <Building2 className="h-3 w-3" />
                  {!registrarRecord.keyMatchesLocalIdentity
                    ? "KEY ROTATED"
                    : registrarRecord.resolvedStatus.toUpperCase()}
                </Badge>
              ) : (
                <Badge variant="warning">
                  <Building2 className="h-3 w-3" />
                  UNREGISTERED
                </Badge>
              )}
            </button>
          )}

          {localPeerId && (
            <span
              className="hidden rounded border border-border/70 bg-background/70 px-2 py-1 font-mono text-[11px] text-muted-foreground xl:inline"
              title="Your local pseudonymous peer ID (derived from Ed25519 public key)"
            >
              {shortPeerId(localPeerId)}
            </span>
          )}
        </div>
      </div>
    </header>
  );
}
