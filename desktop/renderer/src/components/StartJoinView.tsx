import { useState } from "react";
import {
  Radio,
  LogIn,
  Copy,
  Check,
  RefreshCw,
  Ban,
  Square,
  Shield,
  AlertTriangle,
  FlaskConical,
  Wifi,
  RotateCw,
} from "lucide-react";
import type { ConnectionState, HostSessionInfo, SessionMode } from "@shared/events";
import { MAX_DIRECT_MESH_PEERS, MAX_SESSION_PEERS } from "@shared/protocol";
import { Badge, Button, Card, Input, Label } from "@renderer/components/ui/primitives";
import { formatDateTime } from "@renderer/lib/utils";

interface StartJoinViewProps {
  connectionState: ConnectionState;
  connectionDetail: string;
  sessionMode: SessionMode;
  hostInfo: HostSessionInfo | null;
  defaultPort: number;
  defaultInviteTtlMinutes: number;
  onStartHost: (port: number, inviteTtlMinutes: number) => Promise<void>;
  onRotateInvite: (inviteTtlMinutes: number) => Promise<void>;
  onRevokeInvite: () => Promise<void>;
  onStopHost: () => Promise<void>;
  onJoinSession: (hostAddress: string, inviteCode: string) => Promise<void>;
  onReconnect: () => Promise<void>;
  onStartSimulation: () => void;
  onStopSimulation: () => Promise<void>;
  onOpenConsole: () => void;
}

export function StartJoinView({
  connectionState,
  connectionDetail,
  sessionMode,
  hostInfo,
  defaultPort,
  defaultInviteTtlMinutes,
  onStartHost,
  onRotateInvite,
  onRevokeInvite,
  onStopHost,
  onJoinSession,
  onReconnect,
  onStartSimulation,
  onStopSimulation,
  onOpenConsole,
}: StartJoinViewProps) {
  const [port, setPort] = useState(String(defaultPort));
  const [ttl, setTtl] = useState(String(defaultInviteTtlMinutes));
  const [hostAddress, setHostAddress] = useState("");
  const [inviteInput, setInviteInput] = useState("");
  const [busy, setBusy] = useState<"host" | "join" | "reconnect" | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [inviteRevoked, setInviteRevoked] = useState(false);

  const primaryLanIp = hostInfo?.lanAddresses[0] ?? "127.0.0.1";
  const joinString = hostInfo ? `${primaryLanIp}:${hostInfo.port}` : "";

  const copyText = (text: string, key: string) => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    });
  };

  const handleHostSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const parsedPort = Number(port);
    const parsedTtl = Number(ttl);
    if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      setErrorMsg("Port must be an integer between 1024 and 65535.");
      return;
    }
    if (!Number.isInteger(parsedTtl) || parsedTtl < 1 || parsedTtl > 240) {
      setErrorMsg("Invite TTL must be between 1 and 240 minutes.");
      return;
    }
    setBusy("host");
    setInviteRevoked(false);
    try {
      await onStartHost(parsedPort, parsedTtl);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleJoinSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!hostAddress.trim()) {
      setErrorMsg("Enter the host LAN address and port (e.g. 192.168.1.42:9443).");
      return;
    }
    if (!inviteInput.trim()) {
      setErrorMsg("Enter the session invite code provided by the host laptop.");
      return;
    }
    setBusy("join");
    try {
      await onJoinSession(hostAddress.trim(), inviteInput.trim());
      onOpenConsole();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleReconnectClick = async () => {
    setErrorMsg(null);
    setBusy("reconnect");
    try {
      await onReconnect();
      onOpenConsole();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="mx-auto max-w-[1280px] space-y-6 px-5 py-6">
      {/* Intro & Status Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 font-mono text-xl font-bold text-foreground">
            <Radio className="h-5 w-5 text-primary-light" />
            LAN Session Control
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Host an authenticated LAN session on one laptop or join from another laptop on the same
            Wi-Fi/LAN.
          </p>
        </div>

        {(connectionState === "hosting" || connectionState === "connected") && (
          <Button variant="cyber" onClick={onOpenConsole}>
            Open Live Network Console
          </Button>
        )}
      </div>

      {/* Actionable error / reconnect banner */}
      {(errorMsg || connectionState === "error" || connectionState === "disconnected") && (
        <Card className="border-destructive/50 bg-destructive/10 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 text-sm">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
              <div>
                <p className="font-mono font-semibold text-destructive">
                  {errorMsg ? "Session Error" : `Status: ${connectionState.toUpperCase()}`}
                </p>
                <p className="mt-0.5 font-mono text-xs text-foreground/90">
                  {errorMsg ?? connectionDetail}
                </p>
              </div>
            </div>
            {connectionState === "disconnected" && sessionMode === "real" && !hostInfo && (
              <Button
                variant="outline"
                size="sm"
                onClick={() => void handleReconnectClick()}
                disabled={busy === "reconnect"}
              >
                <RotateCw className="h-3.5 w-3.5" />
                Reconnect
              </Button>
            )}
          </div>
        </Card>
      )}

      {/* Primary Two-Column Host / Join Grid */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* HOST CARD */}
        <Card className="flex flex-col justify-between p-6">
          <div className="space-y-5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className="rounded-md border border-primary/40 bg-primary/15 p-2">
                  <Wifi className="h-4 w-4 text-primary-light" />
                </div>
                <div>
                  <h3 className="font-mono text-base font-semibold">Host a Network</h3>
                  <p className="text-xs text-muted-foreground">
                    Binds to 0.0.0.0 so peers on your shared LAN can connect.
                  </p>
                </div>
              </div>
              {hostInfo && sessionMode === "real" && <Badge variant="success">ACTIVE HOST</Badge>}
            </div>

            {!hostInfo || sessionMode !== "real" ? (
              <form onSubmit={(e) => void handleHostSubmit(e)} className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div className="space-y-1.5">
                    <Label htmlFor="host-port">Listening TCP Port</Label>
                    <Input
                      id="host-port"
                      type="number"
                      min={1024}
                      max={65535}
                      value={port}
                      onChange={(e) => setPort(e.target.value)}
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="invite-ttl">Invite Expiry (min)</Label>
                    <Input
                      id="invite-ttl"
                      type="number"
                      min={1}
                      max={240}
                      value={ttl}
                      onChange={(e) => setTtl(e.target.value)}
                    />
                  </div>
                </div>

                <Button type="submit" variant="cyber" className="w-full" disabled={busy !== null}>
                  <Radio className="h-4 w-4" />
                  {busy === "host" ? "Starting LAN Host..." : "Start LAN Host Session"}
                </Button>
              </form>
            ) : (
              <div className="space-y-4">
                <div className="space-y-3 rounded-lg border border-primary/35 bg-background/80 p-4 font-mono text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground">HOST LAN ADDRESS</span>
                    <button
                      type="button"
                      onClick={() => copyText(joinString, "addr")}
                      className="inline-flex items-center gap-1 text-primary-light hover:underline"
                    >
                      {copiedKey === "addr" ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedKey === "addr" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <div className="text-sm font-bold text-foreground">{joinString}</div>
                  {hostInfo.lanAddresses.length > 1 && (
                    <div className="text-[11px] text-muted-foreground">
                      Other interfaces:{" "}
                      {hostInfo.lanAddresses
                        .slice(1)
                        .map((ip) => `${ip}:${hostInfo.port}`)
                        .join(", ")}
                    </div>
                  )}

                  <div className="mt-2 flex items-center justify-between border-t border-border/60 pt-3">
                    <span className="text-muted-foreground">INVITE TOKEN (SECRET + TLS PIN)</span>
                    <button
                      type="button"
                      onClick={() => copyText(hostInfo.inviteCode, "invite")}
                      className="inline-flex items-center gap-1 text-primary-light hover:underline"
                    >
                      {copiedKey === "invite" ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedKey === "invite" ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <div className="break-all text-xs font-bold tracking-wide text-success">
                    {inviteRevoked ? "REVOKED — Rotate to allow new joins" : hostInfo.inviteCode}
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    TLS 1.3 Pin (SHA-256):{" "}
                    <span className="text-foreground/85">{hostInfo.tlsFingerprint.slice(0, 23)}…</span>
                  </div>
                  <div className="text-[11px] text-muted-foreground">
                    Expires: {formatDateTime(hostInfo.inviteExpiresAt)}
                  </div>
                </div>

                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      copyText(
                        `Host: ${joinString}\nInvite: ${hostInfo.inviteCode}`,
                        "bundle"
                      )
                    }
                  >
                    {copiedKey === "bundle" ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    Copy Host + Invite
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setInviteRevoked(false);
                      void onRotateInvite(Number(ttl) || 30);
                    }}
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    Rotate Invite
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      setInviteRevoked(true);
                      void onRevokeInvite();
                    }}
                  >
                    <Ban className="h-3.5 w-3.5" />
                    Revoke Invite
                  </Button>
                  <Button variant="destructive" size="sm" onClick={() => void onStopHost()}>
                    <Square className="h-3.5 w-3.5" />
                    Stop Host
                  </Button>
                </div>
              </div>
            )}
          </div>

          <div className="mt-5 rounded-md border border-border/60 bg-background/50 p-3 text-xs text-muted-foreground">
            <p className="font-mono font-semibold text-foreground/90">
              Firewall &amp; LAN Requirements
            </p>
            <ul className="mt-1.5 list-disc space-y-1 pl-4">
              <li>
                Allow inbound TCP on port <code className="font-mono text-foreground">{port}</code>{" "}
                on the host laptop (Windows Defender / macOS Firewall / UFW).
              </li>
              <li>
                Direct WebRTC mesh supports up to{" "}
                <strong className="text-foreground">
                  {MAX_DIRECT_MESH_PEERS} total participants including the host
                </strong>{" "}
                (max 28 pairwise channels); sessions of 9–{MAX_SESSION_PEERS} total participants
                including the host (or UDP-blocked laptops) automatically use the encrypted Host{" "}
                <code className="font-mono text-foreground">wss://</code> Relay.
              </li>
              <li>
                LAN signaling &amp; relay use TLS 1.3 with invite-pinned certificates; still do not
                port-forward to the public internet without dedicated CA-signed{" "}
                <code className="font-mono text-foreground">wss://</code> + STUN/TURN.
              </li>
            </ul>
          </div>
        </Card>

        {/* JOIN CARD */}
        <Card className="flex flex-col justify-between p-6">
          <div className="space-y-5">
            <div className="flex items-center gap-2.5">
              <div className="rounded-md border border-info/40 bg-info/15 p-2">
                <LogIn className="h-4 w-4 text-info" />
              </div>
              <div>
                <h3 className="font-mono text-base font-semibold">Join a Network</h3>
                <p className="text-xs text-muted-foreground">
                  Connect to a host laptop on your Wi-Fi/LAN using its address and invite code.
                </p>
              </div>
            </div>

            <form onSubmit={(e) => void handleJoinSubmit(e)} className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="join-address">Host LAN Address (IP:Port)</Label>
                <Input
                  id="join-address"
                  placeholder="192.168.1.42:9443"
                  value={hostAddress}
                  onChange={(e) => setHostAddress(e.target.value)}
                  autoComplete="off"
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="join-invite">Pinned Invite Token</Label>
                <Input
                  id="join-invite"
                  placeholder="SWARM-XXXX-XXXX-XXXX-XXXX.<tls-pin>"
                  value={inviteInput}
                  onChange={(e) => setInviteInput(e.target.value)}
                  autoComplete="off"
                />
              </div>

              <Button type="submit" variant="cyber" className="w-full" disabled={busy !== null}>
                <LogIn className="h-4 w-4" />
                {busy === "join" ? "Authenticating with Host..." : "Authenticate & Join LAN Mesh"}
              </Button>
            </form>
          </div>

          <div className="mt-5 rounded-md border border-border/60 bg-background/50 p-3 text-xs text-muted-foreground">
            <div className="flex items-center gap-1.5 font-mono font-semibold text-foreground/90">
              <Shield className="h-3.5 w-3.5 text-success" />
              Cryptographic Join Handshake
            </div>
            <p className="mt-1.5 leading-relaxed">
              Joining verifies the host&apos;s X.509 certificate SHA-256 pin from the invite token
              over TLS 1.3 before sending credentials, then signs a host challenge with your local
              Ed25519 key. Only pseudonymous <code className="font-mono text-foreground">peer-*</code>{" "}
              IDs appear in the mesh.
            </p>
          </div>
        </Card>
      </div>

      {/* Explicitly Separated Offline Simulation Mode */}
      <Card className="border-warning/35 bg-warning/5 p-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <FlaskConical className="mt-0.5 h-5 w-5 shrink-0 text-warning" />
            <div>
              <h3 className="font-mono text-sm font-semibold text-warning">
                Offline Simulation Mode (Separate from Real LAN)
              </h3>
              <p className="mt-0.5 text-xs text-muted-foreground">
                For solo offline presentation practice only. Spawns explicitly labeled synthetic
                peers locally with zero network traffic. Never mixed into real LAN sessions.
              </p>
            </div>
          </div>
          {sessionMode === "simulation" ? (
            <Button variant="outline" size="sm" onClick={() => void onStopSimulation()}>
              Exit Simulation Mode
            </Button>
          ) : (
            <Button
              variant="outline"
              size="sm"
              className="border-warning/40 text-warning hover:bg-warning/15"
              onClick={() => {
                onStartSimulation();
                onOpenConsole();
              }}
              disabled={connectionState === "hosting" || connectionState === "connected"}
            >
              <FlaskConical className="h-3.5 w-3.5" />
              Launch Offline Simulation
            </Button>
          )}
        </div>
      </Card>
    </div>
  );
}
