import { useEffect, useMemo, useState } from "react";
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
  Globe,
  RotateCw,
  Lock,
  Settings,
  Building2,
} from "lucide-react";
import type {
  ConnectionState,
  ConnectionTransport,
  HostSessionInfo,
  JoinSessionParams,
  SessionMode,
  StartHostParams,
} from "@shared/events";
import type { LocalRegistrarRecord } from "@shared/registrar";
import {
  detectInviteKind,
  MAX_DIRECT_MESH_PEERS,
  MAX_SESSION_PEERS,
  parseInternetInviteToken,
} from "@shared/protocol";
import { Badge, Button, Card, Input, Label } from "@renderer/components/ui/primitives";
import { formatDateTime } from "@renderer/lib/utils";

interface StartJoinViewProps {
  connectionState: ConnectionState;
  connectionDetail: string;
  sessionMode: SessionMode;
  hostInfo: HostSessionInfo | null;
  defaultPort: number;
  defaultInviteTtlMinutes: number;
  defaultTransport?: ConnectionTransport;
  defaultRelayUrl?: string;
  registrarRecord?: LocalRegistrarRecord | null;
  requireRegistrarCredential?: boolean;
  onStartHost: (params: StartHostParams) => Promise<void>;
  onRotateInvite: (inviteTtlMinutes: number) => Promise<void>;
  onRevokeInvite: () => Promise<void>;
  onStopHost: () => Promise<void>;
  onJoinSession: (params: JoinSessionParams) => Promise<void>;
  onReconnect: () => Promise<void>;
  onStartSimulation: () => void;
  onStopSimulation: () => Promise<void>;
  onOpenConsole: () => void;
  onOpenSettings?: () => void;
}

export function StartJoinView({
  connectionState,
  connectionDetail,
  sessionMode,
  hostInfo,
  defaultPort,
  defaultInviteTtlMinutes,
  defaultTransport = "lan",
  defaultRelayUrl = "",
  registrarRecord = null,
  requireRegistrarCredential = false,
  onStartHost,
  onRotateInvite,
  onRevokeInvite,
  onStopHost,
  onJoinSession,
  onReconnect,
  onStartSimulation,
  onStopSimulation,
  onOpenConsole,
  onOpenSettings,
}: StartJoinViewProps) {
  const [transport, setTransport] = useState<ConnectionTransport>(
    hostInfo?.transport ?? defaultTransport
  );
  const [port, setPort] = useState(String(defaultPort));
  const [ttl, setTtl] = useState(String(defaultInviteTtlMinutes));
  const [relayUrlInput, setRelayUrlInput] = useState(defaultRelayUrl);
  const [joinRelayOverride, setJoinRelayOverride] = useState("");
  const [hostAddress, setHostAddress] = useState("");
  const [inviteInput, setInviteInput] = useState("");
  const [busy, setBusy] = useState<"host" | "join" | "reconnect" | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [inviteRevoked, setInviteRevoked] = useState(false);

  useEffect(() => {
    if (!relayUrlInput && defaultRelayUrl) {
      setRelayUrlInput(defaultRelayUrl);
    }
  }, [defaultRelayUrl, relayUrlInput]);

  const parsedInternetInvite = useMemo(() => {
    if (!inviteInput.trim()) return null;
    if (detectInviteKind(inviteInput) !== "internet") return null;
    return parseInternetInviteToken(inviteInput);
  }, [inviteInput]);

  const effectiveJoinRelayUrl =
    joinRelayOverride.trim() ||
    (parsedInternetInvite?.ok ? parsedInternetInvite.relayUrl : "") ||
    defaultRelayUrl.trim();

  const primaryLanIp = hostInfo?.lanAddresses[0] ?? "127.0.0.1";
  const joinString = hostInfo ? `${primaryLanIp}:${hostInfo.port}` : "";

  const copyText = (text: string, key: string) => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    });
  };

  const handleInviteChange = (nextValue: string) => {
    setInviteInput(nextValue);
    const detected = detectInviteKind(nextValue);
    if (detected === "internet" && transport !== "internet") {
      setTransport("internet");
    } else if (detected === "lan" && transport !== "lan") {
      setTransport("lan");
    }
  };

  const handleHostSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const parsedTtl = Number(ttl);
    if (!Number.isInteger(parsedTtl) || parsedTtl < 1 || parsedTtl > 240) {
      setErrorMsg("Invite TTL must be between 1 and 240 minutes.");
      return;
    }

    if (transport === "internet") {
      const targetRelay = relayUrlInput.trim() || defaultRelayUrl.trim();
      if (!targetRelay) {
        setErrorMsg(
          "Enter your encrypted wss:// Internet Relay Server URL (or configure one in Privacy & Settings)."
        );
        return;
      }
      if (/^ws:\/\//i.test(targetRelay) || /^http:\/\//i.test(targetRelay)) {
        setErrorMsg("Plaintext ws:// is disabled. Relay URL must use encrypted wss://.");
        return;
      }
      setBusy("host");
      setInviteRevoked(false);
      try {
        await onStartHost({
          transport: "internet",
          relayUrl: targetRelay,
          inviteTtlMinutes: parsedTtl,
        });
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(null);
      }
      return;
    }

    const parsedPort = Number(port);
    if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
      setErrorMsg("Port must be an integer between 1024 and 65535.");
      return;
    }
    setBusy("host");
    setInviteRevoked(false);
    try {
      await onStartHost({
        transport: "lan",
        port: parsedPort,
        inviteTtlMinutes: parsedTtl,
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleJoinSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);

    if (transport === "internet") {
      if (!inviteInput.trim()) {
        setErrorMsg("Paste the Internet invite token provided by the host.");
        return;
      }
      const parsed = parseInternetInviteToken(inviteInput);
      if (!parsed.ok) {
        setErrorMsg(parsed.error);
        return;
      }
      const targetRelay =
        joinRelayOverride.trim() || parsed.relayUrl || defaultRelayUrl.trim();
      if (!targetRelay) {
        setErrorMsg(
          "This invite does not include a relay URL. Enter a wss:// Relay Server URL below or in Settings."
        );
        return;
      }
      setBusy("join");
      try {
        await onJoinSession({
          transport: "internet",
          relayUrl: targetRelay,
          inviteCode: inviteInput.trim(),
        });
        onOpenConsole();
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      } finally {
        setBusy(null);
      }
      return;
    }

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
      await onJoinSession({
        transport: "lan",
        hostAddress: hostAddress.trim(),
        inviteCode: inviteInput.trim(),
      });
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

  const activeHostIsInternet = hostInfo?.transport === "internet";

  return (
    <div className="mx-auto max-w-[1280px] space-y-6 px-5 py-6">
      {/* Intro & Status Header */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="flex items-center gap-2.5 font-mono text-xl font-bold text-foreground">
            <Radio className="h-5 w-5 text-primary-light" />
            Network Session Control
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Host or join an authenticated SwarmSec CTI mesh across{" "}
            <strong className="text-foreground">different Wi-Fis over the Internet</strong>{" "}
            (Host-Blind E2EE) or directly on the{" "}
            <strong className="text-foreground">same Local LAN</strong>.
          </p>
        </div>

        {(connectionState === "hosting" || connectionState === "connected") && (
          <Button variant="cyber" onClick={onOpenConsole}>
            Open Live Network Console
          </Button>
        )}
      </div>

      {/* Registrar Identity Plane Status Strip */}
      {onOpenSettings && (
        <div
          className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-2.5 text-xs ${
            registrarRecord &&
            registrarRecord.resolvedStatus === "active" &&
            registrarRecord.keyMatchesLocalIdentity
              ? "border-success/35 bg-success/5"
              : requireRegistrarCredential
                ? "border-destructive/50 bg-destructive/10"
                : "border-border/70 bg-card/50"
          }`}
        >
          <div className="flex items-center gap-2 font-mono">
            <Building2 className="h-4 w-4 text-primary-light" />
            {registrarRecord &&
            registrarRecord.resolvedStatus === "active" &&
            registrarRecord.keyMatchesLocalIdentity ? (
              <span>
                <strong className="text-success">Registrar Verified (2-of-3 Ed25519)</strong> ·
                Credential {registrarRecord.credential.credential_id.slice(0, 8)}… · Log #
                {registrarRecord.logEntry.index}
              </span>
            ) : registrarRecord ? (
              <span className="text-destructive">
                Registrar credential status:{" "}
                {!registrarRecord.keyMatchesLocalIdentity
                  ? "identity rotated — re-registration required"
                  : registrarRecord.resolvedStatus.toUpperCase()}
              </span>
            ) : (
              <span className={requireRegistrarCredential ? "text-destructive" : "text-muted-foreground"}>
                {requireRegistrarCredential
                  ? "Strict Registrar mode is ON — register your organization before joining/hosting strict sessions."
                  : "Optional: Register your organization with the Python Registrar for 2-of-3 verified peer credentials."}
              </span>
            )}
          </div>
          <Button variant="outline" size="sm" onClick={onOpenSettings}>
            <Building2 className="h-3.5 w-3.5" />
            {registrarRecord ? "Manage Registration" : "Register Organization"}
          </Button>
        </div>
      )}

      {/* Transport Mode Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border/70 bg-card/60 p-3">
        <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label="Network transport mode">
          <button
            type="button"
            role="tab"
            aria-selected={transport === "internet"}
            onClick={() => {
              setErrorMsg(null);
              setTransport("internet");
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 font-mono text-xs font-semibold transition ${
              transport === "internet"
                ? "border border-primary/50 bg-primary/20 text-primary-light"
                : "border border-transparent text-muted-foreground hover:bg-background/60 hover:text-foreground"
            }`}
          >
            <Globe className="h-4 w-4" />
            Internet (Any WiFi)
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={transport === "lan"}
            onClick={() => {
              setErrorMsg(null);
              setTransport("lan");
            }}
            className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 font-mono text-xs font-semibold transition ${
              transport === "lan"
                ? "border border-primary/50 bg-primary/20 text-primary-light"
                : "border border-transparent text-muted-foreground hover:bg-background/60 hover:text-foreground"
            }`}
          >
            <Wifi className="h-4 w-4" />
            Local LAN (Same WiFi)
          </button>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] text-muted-foreground">
          {transport === "internet" ? (
            <>
              <Lock className="h-3.5 w-3.5 text-success" />
              <span>Host-Blind E2EE (X25519 + AES-256-GCM) · No VPN or port-forwarding</span>
            </>
          ) : (
            <>
              <Shield className="h-3.5 w-3.5 text-info" />
              <span>Invite-pinned TLS 1.3 · Zero external servers</span>
            </>
          )}
        </div>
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
                  {transport === "internet" ? (
                    <Globe className="h-4 w-4 text-primary-light" />
                  ) : (
                    <Wifi className="h-4 w-4 text-primary-light" />
                  )}
                </div>
                <div>
                  <h3 className="font-mono text-base font-semibold">Host a Network</h3>
                  <p className="text-xs text-muted-foreground">
                    {transport === "internet"
                      ? "Creates a Host-Blind E2EE room outbound over wss:// — peers on any Wi-Fi can join immediately."
                      : "Binds to 0.0.0.0 so peers on your shared LAN can connect."}
                  </p>
                </div>
              </div>
              {hostInfo && sessionMode === "real" && <Badge variant="success">ACTIVE HOST</Badge>}
            </div>

            {!hostInfo || sessionMode !== "real" ? (
              <form onSubmit={(e) => void handleHostSubmit(e)} className="space-y-4">
                {transport === "internet" ? (
                  <div className="space-y-3">
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <Label htmlFor="host-relay-url">Relay Server URL (wss://)</Label>
                        {onOpenSettings && (
                          <button
                            type="button"
                            onClick={onOpenSettings}
                            className="inline-flex items-center gap-1 font-mono text-[11px] text-primary-light hover:underline"
                          >
                            <Settings className="h-3 w-3" />
                            Configure defaults
                          </button>
                        )}
                      </div>
                      <Input
                        id="host-relay-url"
                        placeholder="wss://swarmsec.onrender.com"
                        value={relayUrlInput}
                        onChange={(e) => setRelayUrlInput(e.target.value)}
                        autoComplete="off"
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
                ) : (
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
                )}

                <Button type="submit" variant="cyber" className="w-full" disabled={busy !== null}>
                  <Radio className="h-4 w-4" />
                  {busy === "host"
                    ? transport === "internet"
                      ? "Creating E2EE Internet Room..."
                      : "Starting LAN Host..."
                    : transport === "internet"
                      ? "Start Internet Host Session"
                      : "Start LAN Host Session"}
                </Button>
              </form>
            ) : (
              <div className="space-y-4">
                <div className="space-y-3 rounded-lg border border-primary/35 bg-background/80 p-4 font-mono text-xs">
                  {activeHostIsInternet ? (
                    <>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-muted-foreground">TRANSPORT SECURITY</span>
                        <Badge variant="success">E2EE RELAY · HOST PINNED</Badge>
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        Relay:{" "}
                        <span className="text-foreground">{hostInfo.relayUrl ?? "configured"}</span>
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        Room ID: <span className="text-foreground">{hostInfo.roomId}</span>
                      </div>

                      <div className="mt-2 flex items-center justify-between border-t border-border/60 pt-3">
                        <span className="text-muted-foreground">
                          SINGLE-PASTE INTERNET INVITE TOKEN
                        </span>
                        <button
                          type="button"
                          onClick={() => copyText(hostInfo.inviteCode, "invite")}
                          className="inline-flex items-center gap-1 text-primary-light hover:underline"
                        >
                          {copiedKey === "invite" ? (
                            <Check className="h-3.5 w-3.5" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedKey === "invite" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <div className="break-all text-xs font-bold tracking-wide text-success">
                        {inviteRevoked ? "REVOKED — Rotate to allow new joins" : hostInfo.inviteCode}
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        Host Ed25519 Pin:{" "}
                        <span className="text-foreground/85">
                          {hostInfo.tlsFingerprint.slice(0, 23)}…
                        </span>
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        Expires: {formatDateTime(hostInfo.inviteExpiresAt)}
                      </div>
                    </>
                  ) : (
                    <>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-muted-foreground">HOST LAN ADDRESS</span>
                        <button
                          type="button"
                          onClick={() => copyText(joinString, "addr")}
                          className="inline-flex items-center gap-1 text-primary-light hover:underline"
                        >
                          {copiedKey === "addr" ? (
                            <Check className="h-3.5 w-3.5" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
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
                          {copiedKey === "invite" ? (
                            <Check className="h-3.5 w-3.5" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedKey === "invite" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <div className="break-all text-xs font-bold tracking-wide text-success">
                        {inviteRevoked ? "REVOKED — Rotate to allow new joins" : hostInfo.inviteCode}
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        TLS 1.3 Pin (SHA-256):{" "}
                        <span className="text-foreground/85">
                          {hostInfo.tlsFingerprint.slice(0, 23)}…
                        </span>
                      </div>
                      <div className="text-[11px] text-muted-foreground">
                        Expires: {formatDateTime(hostInfo.inviteExpiresAt)}
                      </div>
                    </>
                  )}
                </div>

                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      copyText(
                        activeHostIsInternet
                          ? hostInfo.inviteCode
                          : `Host: ${joinString}\nInvite: ${hostInfo.inviteCode}`,
                        "bundle"
                      )
                    }
                  >
                    {copiedKey === "bundle" ? (
                      <Check className="h-3.5 w-3.5" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {activeHostIsInternet ? "Copy Internet Invite" : "Copy Host + Invite"}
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
              {transport === "internet"
                ? "Host-Blind E2EE & NAT Traversal"
                : "Firewall & LAN Requirements"}
            </p>
            <ul className="mt-1.5 list-disc space-y-1 pl-4">
              {transport === "internet" ? (
                <>
                  <li>
                    Connects outbound via CA-verified{" "}
                    <code className="font-mono text-foreground">wss://</code> — no router
                    port-forwarding or VPN needed on any Wi-Fi.
                  </li>
                  <li>
                    The relay sees only opaque AES-256-GCM ciphertext; invite secrets, STIX 2.1
                    sightings, and SDP/ICE candidates are encrypted end-to-end.
                  </li>
                </>
              ) : (
                <li>
                  Allow inbound TCP on port{" "}
                  <code className="font-mono text-foreground">{port}</code> on the host laptop
                  (Windows Defender / macOS Firewall / UFW).
                </li>
              )}
              <li>
                Direct WebRTC mesh supports up to{" "}
                <strong className="text-foreground">
                  {MAX_DIRECT_MESH_PEERS} total participants including the host
                </strong>{" "}
                (max 28 pairwise channels); sessions of 9–{MAX_SESSION_PEERS} total participants
                including the host (or strict-NAT/UDP-blocked laptops) automatically use the
                encrypted <code className="font-mono text-foreground">wss://</code> Relay.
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
                  {transport === "internet"
                    ? "Paste a single Internet invite token to join from any Wi-Fi."
                    : "Connect to a host laptop on your Wi-Fi/LAN using its address and invite code."}
                </p>
              </div>
            </div>

            <form onSubmit={(e) => void handleJoinSubmit(e)} className="space-y-4">
              {transport === "lan" && (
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
              )}

              <div className="space-y-1.5">
                <Label htmlFor="join-invite">
                  {transport === "internet" ? "Internet Invite Token" : "Pinned Invite Token"}
                </Label>
                <Input
                  id="join-invite"
                  placeholder={
                    transport === "internet"
                      ? "SWARM-XXXX-XXXX-XXXX-XXXX.net.room-...<host-pin>"
                      : "SWARM-XXXX-XXXX-XXXX-XXXX.<tls-pin>"
                  }
                  value={inviteInput}
                  onChange={(e) => handleInviteChange(e.target.value)}
                  autoComplete="off"
                />
              </div>

              {transport === "internet" && parsedInternetInvite?.ok && (
                <div className="space-y-1.5 rounded-md border border-info/35 bg-info/5 p-3 font-mono text-[11px]">
                  <div className="font-semibold text-info">Parsed Internet Invite (Verify Before Joining)</div>
                  <div className="text-muted-foreground">
                    Room: <span className="text-foreground">{parsedInternetInvite.roomId}</span>
                  </div>
                  <div className="text-muted-foreground">
                    Pinned Host Key:{" "}
                    <span className="text-foreground">
                      {parsedInternetInvite.hostKeyFingerprintHex.slice(0, 24).toUpperCase()}…
                    </span>
                  </div>
                  <div className="text-muted-foreground">
                    Target Relay:{" "}
                    <span className="text-foreground">
                      {effectiveJoinRelayUrl || "Not specified — enter below"}
                    </span>
                  </div>
                </div>
              )}

              {transport === "internet" && (
                <div className="space-y-1.5">
                  <Label htmlFor="join-relay-override">
                    Relay Server Override (optional — auto-filled from invite)
                  </Label>
                  <Input
                    id="join-relay-override"
                    placeholder={effectiveJoinRelayUrl || "wss://swarmsec.onrender.com"}
                    value={joinRelayOverride}
                    onChange={(e) => setJoinRelayOverride(e.target.value)}
                    autoComplete="off"
                  />
                </div>
              )}

              <Button type="submit" variant="cyber" className="w-full" disabled={busy !== null}>
                <LogIn className="h-4 w-4" />
                {busy === "join"
                  ? "Authenticating with Host..."
                  : transport === "internet"
                    ? "Authenticate & Join Internet Mesh"
                    : "Authenticate & Join LAN Mesh"}
              </Button>
            </form>
          </div>

          <div className="mt-5 rounded-md border border-border/60 bg-background/50 p-3 text-xs text-muted-foreground">
            <div className="flex items-center gap-1.5 font-mono font-semibold text-foreground/90">
              <Shield className="h-3.5 w-3.5 text-success" />
              Cryptographic Join Handshake
            </div>
            <p className="mt-1.5 leading-relaxed">
              {transport === "internet"
                ? "Joining verifies the host's pinned Ed25519 key and X25519 handshake signature BEFORE encrypting and sending the invite secret. The relay cannot read or forge messages."
                : "Joining verifies the host's X.509 certificate SHA-256 pin from the invite token over TLS 1.3 before sending credentials, then signs a host challenge with your local Ed25519 key."}{" "}
              Only pseudonymous <code className="font-mono text-foreground">peer-*</code> IDs appear
              in the mesh.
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
                Offline Simulation Mode (Separate from Real Mesh)
              </h3>
              <p className="mt-0.5 text-xs text-muted-foreground">
                For solo offline presentation practice only. Spawns explicitly labeled synthetic
                peers locally with zero network traffic. Never mixed into real sessions.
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
