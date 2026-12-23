import { useState } from "react";
import {
  Lock,
  KeyRound,
  Database,
  Trash2,
  RefreshCw,
  ShieldAlert,
  Globe,
  Plus,
  X,
} from "lucide-react";
import type {
  AppSettings,
  ConnectionTransport,
  DatabaseStatus,
  IceServerConfig,
} from "@shared/events";
import type { LocalIdentitySummary } from "@shared/identity";
import type { LocalRegistrarRecord } from "@shared/registrar";
import { RegistrarCard } from "@renderer/components/RegistrarCard";
import { Badge, Button, Card, Input, Label } from "@renderer/components/ui/primitives";
import { formatDateTime } from "@renderer/lib/utils";

const DEFAULT_STUN_LIST: IceServerConfig[] = [
  { urls: "stun:stun.cloudflare.com:3478" },
  { urls: "stun:stun.l.google.com:19302" },
];

interface PrivacySettingsViewProps {
  identity: LocalIdentitySummary | null;
  settings: AppSettings;
  dbStatus: DatabaseStatus | null;
  registrarRecord?: LocalRegistrarRecord | null;
  onUpdateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  onRotateIdentity: () => Promise<void>;
  onWipeLocalData: (rotateKeys: boolean) => Promise<void>;
  onRegisterWithRegistrar?: (params: {
    registrarUrl: string;
    orgId: string;
    enrolmentSecret?: string;
    expectedFingerprints?: string[];
  }) => Promise<void>;
  onRefreshRegistrarStatus?: () => Promise<void>;
  onClearRegistrarCredential?: () => Promise<void>;
}

export function PrivacySettingsView({
  identity,
  settings,
  dbStatus,
  registrarRecord = null,
  onUpdateSettings,
  onRotateIdentity,
  onWipeLocalData,
  onRegisterWithRegistrar,
  onRefreshRegistrarStatus,
  onClearRegistrarCredential,
}: PrivacySettingsViewProps) {
  const [retentionDays, setRetentionDays] = useState(String(settings.retentionDays));
  const [medThresh, setMedThresh] = useState(String(settings.thresholds.mediumCorroboration));
  const [highThresh, setHighThresh] = useState(String(settings.thresholds.highCorroboration));
  const [ownAddresses, setOwnAddresses] = useState(settings.ownAddresses.join("\n"));
  const [defaultTransport, setDefaultTransport] = useState<ConnectionTransport>(
    settings.defaultTransport
  );
  const [internetRelayUrl, setInternetRelayUrl] = useState(settings.internetRelayUrl ?? "");
  const [enableStun, setEnableStun] = useState(settings.enableStun);
  const [iceServers, setIceServers] = useState<IceServerConfig[]>(
    settings.iceServers?.length ? settings.iceServers : DEFAULT_STUN_LIST
  );
  const [newIceUrl, setNewIceUrl] = useState("");
  const [newIceUser, setNewIceUser] = useState("");
  const [newIceCred, setNewIceCred] = useState("");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [confirmWipe, setConfirmWipe] = useState(false);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const rDays = Math.max(1, Math.min(365, Number(retentionDays) || 30));
    const med = Math.max(0.1, Number(medThresh) || 1.0);
    const high = Math.max(med + 0.1, Number(highThresh) || 2.0);
    await onUpdateSettings({
      retentionDays: rDays,
      thresholds: { mediumCorroboration: med, highCorroboration: high },
      ownAddresses: ownAddresses.split(/[\s,]+/).filter((address) => address !== ""),
    });
    setStatusMsg("Settings persisted to local SQLite database.");
  };

  const handleSaveNetwork = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const trimmedRelay = internetRelayUrl.trim();
    if (trimmedRelay && !/^wss:\/\//i.test(trimmedRelay)) {
      setErrorMsg("Internet Relay Server URL must start with encrypted wss://.");
      return;
    }
    try {
      await onUpdateSettings({
        defaultTransport,
        internetRelayUrl: trimmedRelay,
        enableStun,
        iceServers,
      });
      setStatusMsg("Internet relay and NAT traversal settings saved.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddIceServer = () => {
    setErrorMsg(null);
    const trimmed = newIceUrl.trim();
    if (!/^(stuns?|turns?):[^\s]{3,256}$/i.test(trimmed)) {
      setErrorMsg("ICE URL must start with stun:, stuns:, turn:, or turns:.");
      return;
    }
    const entry: IceServerConfig = {
      urls: trimmed,
      ...(newIceUser.trim() ? { username: newIceUser.trim() } : {}),
      ...(newIceCred.trim() ? { credential: newIceCred.trim() } : {}),
    };
    setIceServers((prev) => [...prev, entry]);
    setNewIceUrl("");
    setNewIceUser("");
    setNewIceCred("");
  };

  return (
    <div className="mx-auto max-w-[1100px] space-y-6 px-5 py-6">
      <div>
        <h2 className="flex items-center gap-2 font-mono text-xl font-bold">
          <Lock className="h-5 w-5 text-primary-light" />
          Identity, Persistence &amp; Privacy Controls
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">
          All keys and threat-intelligence records remain strictly local on this laptop. Zero
          external telemetry or third-party reporting.
        </p>
      </div>

      {statusMsg && (
        <div className="rounded-md border border-success/40 bg-success/10 p-3 font-mono text-xs text-success">
          {statusMsg}
        </div>
      )}

      {errorMsg && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 font-mono text-xs text-destructive">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
        {/* Identity Card */}
        <Card className="space-y-4 p-5">
          <div className="flex items-center justify-between">
            <h3 className="flex items-center gap-2 font-mono text-sm font-semibold">
              <KeyRound className="h-4 w-4 text-primary-light" />
              Local Pseudonymous Identity
            </h3>
            {identity && (
              <Badge variant={identity.storageMode === "safeStorage" ? "success" : "destructive"}>
                {identity.storageMode === "safeStorage"
                  ? "OS Keychain Encrypted (safeStorage)"
                  : "UNENCRYPTED TEST KEYSTORE"}
              </Badge>
            )}
          </div>

          {identity && (
            <div className="space-y-2.5 font-mono text-xs">
              <div className="rounded bg-background/60 p-2.5">
                <div className="text-[10px] uppercase text-muted-foreground">Pseudonymous Peer ID</div>
                <div className="mt-0.5 break-all text-sm font-bold text-foreground">{identity.peerId}</div>
              </div>
              <div className="rounded bg-background/60 p-2.5">
                <div className="text-[10px] uppercase text-muted-foreground">Ed25519 Fingerprint</div>
                <div className="mt-0.5 break-all text-[11px]">{identity.fingerprint}</div>
              </div>
              <div className="text-[11px] text-muted-foreground">
                Generated: {formatDateTime(identity.createdAt)}
              </div>
            </div>
          )}

          <p className="text-xs text-muted-foreground">
            Pseudonymity avoids exposing personal names in the mesh, but does <strong>not</strong>{" "}
            guarantee anonymity against LAN traffic observers or a compromised device.
          </p>

          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              void onRotateIdentity().then(() =>
                setStatusMsg("Generated fresh Ed25519 pseudonymous identity.")
              );
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Rotate Pseudonymous Keypair
          </Button>
        </Card>

        {/* Local SQLite & Threshold Settings */}
        <Card className="space-y-4 p-5">
          <h3 className="flex items-center gap-2 font-mono text-sm font-semibold">
            <Database className="h-4 w-4 text-info" />
            Local SQLite Store &amp; Thresholds
          </h3>

          {dbStatus && (
            <div className="space-y-1.5 rounded bg-background/60 p-3 font-mono text-[11px]">
              <div className="break-all text-foreground/90">Path: {dbStatus.dbPath}</div>
              <div className="text-muted-foreground">
                Schema v{dbStatus.schemaVersion} · {dbStatus.reportCount} indicators ·{" "}
                {dbStatus.sightingCount} sightings · {dbStatus.opinionCount} opinions
              </div>
              {dbStatus.recoveredFromCorruption && (
                <div className="text-warning">
                  Note: Recovered automatically from a previously corrupted local database file.
                </div>
              )}
            </div>
          )}

          <form onSubmit={(e) => void handleSave(e)} className="space-y-3">
            <div className="grid grid-cols-3 gap-3">
              <div className="space-y-1">
                <Label htmlFor="ret-days">Retention (Days)</Label>
                <Input
                  id="ret-days"
                  type="number"
                  min={1}
                  max={365}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="med-t">Medium Score</Label>
                <Input
                  id="med-t"
                  type="number"
                  step="0.1"
                  value={medThresh}
                  onChange={(e) => setMedThresh(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="high-t">High Score</Label>
                <Input
                  id="high-t"
                  type="number"
                  step="0.1"
                  value={highThresh}
                  onChange={(e) => setHighThresh(e.target.value)}
                />
              </div>
            </div>
            <div className="space-y-1">
              <Label htmlFor="own">Our own addresses, networks and domains</Label>
              <textarea
                id="own"
                rows={3}
                placeholder={"198.51.100.0/24\nshop.example"}
                value={ownAddresses}
                onChange={(e) => setOwnAddresses(e.target.value)}
                className="w-full rounded-md border border-border bg-input px-2.5 py-1.5 font-mono text-xs text-foreground"
              />
              <p className="text-[11px] text-muted-foreground">
                Reports about them get a warning. The list stays on this computer.
              </p>
            </div>
            <Button type="submit" variant="cyber" size="sm">
              Save Local Preferences
            </Button>
          </form>
        </Card>
      </div>

      {/* Internet Relay & NAT Traversal Settings */}
      <Card className="space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 font-mono text-sm font-semibold">
            <Globe className="h-4 w-4 text-primary-light" />
            Internet Relay &amp; NAT Traversal (Cross-WiFi)
          </h3>
          <Badge variant="info">HOST-BLIND E2EE</Badge>
        </div>

        <form onSubmit={(e) => void handleSaveNetwork(e)} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="default-relay-url">Default Internet Relay URL (wss://)</Label>
              <Input
                id="default-relay-url"
                placeholder="wss://relay.example.org"
                value={internetRelayUrl}
                onChange={(e) => setInternetRelayUrl(e.target.value)}
                autoComplete="off"
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="default-transport-select">Default Start/Join Mode</Label>
              <select
                id="default-transport-select"
                value={defaultTransport}
                onChange={(e) => setDefaultTransport(e.target.value as ConnectionTransport)}
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 font-mono text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <option value="internet">Internet (Any WiFi · Host-Blind E2EE Relay)</option>
                <option value="lan">Local LAN (Same WiFi · Zero External Servers)</option>
              </select>
            </div>
          </div>

          <div className="rounded-md border border-border/70 bg-background/60 p-3">
            <label className="flex cursor-pointer items-start gap-2.5 text-xs">
              <input
                type="checkbox"
                checked={enableStun}
                onChange={(e) => setEnableStun(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-primary"
              />
              <span>
                <strong className="font-mono text-foreground">
                  Enable STUN/TURN direct P2P upgrade in Internet mode
                </strong>
                <span className="mt-0.5 block text-muted-foreground">
                  Attempts direct WebRTC DTLS connections across NAT. Note: STUN exposes your
                  public IP to the STUN server and authenticated peers in your session. Turn OFF to
                  route exclusively through the Host-Blind E2EE relay and hide your public IP from
                  peers. Local LAN mode always uses zero external STUN servers.
                </span>
              </span>
            </label>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <Label>Configured STUN / TURN ICE Servers</Label>
              <button
                type="button"
                onClick={() => setIceServers(DEFAULT_STUN_LIST.map((s) => ({ ...s })))}
                className="font-mono text-[11px] text-primary-light hover:underline"
              >
                Reset STUN Defaults
              </button>
            </div>

            <div className="space-y-1.5">
              {iceServers.map((srv, idx) => (
                <div
                  key={`${Array.isArray(srv.urls) ? srv.urls.join(",") : srv.urls}-${idx}`}
                  className="flex items-center justify-between rounded bg-background/60 px-3 py-1.5 font-mono text-xs"
                >
                  <span className="truncate text-foreground/90">
                    {Array.isArray(srv.urls) ? srv.urls.join(", ") : srv.urls}
                    {srv.username ? ` (user: ${srv.username})` : ""}
                  </span>
                  <button
                    type="button"
                    aria-label="Remove ICE server"
                    onClick={() => setIceServers((prev) => prev.filter((_, i) => i !== idx))}
                    className="text-muted-foreground hover:text-destructive"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
              <Input
                placeholder="stun: or turn: URL"
                value={newIceUrl}
                onChange={(e) => setNewIceUrl(e.target.value)}
                className="sm:col-span-2"
              />
              <Input
                placeholder="TURN user (opt)"
                value={newIceUser}
                onChange={(e) => setNewIceUser(e.target.value)}
              />
              <div className="flex gap-1.5">
                <Input
                  type="password"
                  placeholder="TURN pass"
                  value={newIceCred}
                  onChange={(e) => setNewIceCred(e.target.value)}
                />
                <Button type="button" variant="outline" size="sm" onClick={handleAddIceServer}>
                  <Plus className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </div>

          <Button type="submit" variant="cyber" size="sm">
            Save Internet &amp; NAT Settings
          </Button>
        </form>
      </Card>

      {onRegisterWithRegistrar && onRefreshRegistrarStatus && onClearRegistrarCredential && (
        <RegistrarCard
          registrarUrl={settings.registrarUrl ?? ""}
          requireRegistrarCredential={Boolean(settings.requireRegistrarCredential)}
          registrarRecord={registrarRecord}
          onRegisterWithRegistrar={onRegisterWithRegistrar}
          onRefreshRegistrarStatus={onRefreshRegistrarStatus}
          onClearRegistrarCredential={onClearRegistrarCredential}
          onToggleRequireCredential={(required) =>
            onUpdateSettings({ requireRegistrarCredential: required })
          }
        />
      )}

      {/* Wipe Local Data */}
      <Card className="border-destructive/40 bg-destructive/5 p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-destructive" />
            <div>
              <h3 className="font-mono text-sm font-semibold text-destructive">
                Leave Session &amp; Delete Local Data
              </h3>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Disconnects any active LAN session and permanently deletes all locally stored
                reports, opinions, and sequence counters from SQLite.
              </p>
            </div>
          </div>

          {!confirmWipe ? (
            <Button variant="destructive" size="sm" onClick={() => setConfirmWipe(true)}>
              <Trash2 className="h-3.5 w-3.5" />
              Wipe Local Data
            </Button>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="destructive"
                size="sm"
                onClick={() => {
                  void onWipeLocalData(false).then(() => {
                    setConfirmWipe(false);
                    setStatusMsg("Disconnected and deleted all local threat records.");
                  });
                }}
              >
                Confirm Wipe (Keep Identity)
              </Button>
              <Button
                variant="destructive"
                size="sm"
                onClick={() => {
                  void onWipeLocalData(true).then(() => {
                    setConfirmWipe(false);
                    setStatusMsg("Disconnected, wiped all records, and rotated Ed25519 identity.");
                  });
                }}
              >
                Wipe + Rotate Keys
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setConfirmWipe(false)}>
                Cancel
              </Button>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
