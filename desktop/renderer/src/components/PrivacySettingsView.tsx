import { useState } from "react";
import { Lock, KeyRound, Database, Trash2, RefreshCw, ShieldAlert } from "lucide-react";
import type { AppSettings, DatabaseStatus } from "@shared/events";
import type { LocalIdentitySummary } from "@shared/identity";
import { Badge, Button, Card, Input, Label } from "@renderer/components/ui/primitives";
import { formatDateTime } from "@renderer/lib/utils";

interface PrivacySettingsViewProps {
  identity: LocalIdentitySummary | null;
  settings: AppSettings;
  dbStatus: DatabaseStatus | null;
  onUpdateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  onRotateIdentity: () => Promise<void>;
  onWipeLocalData: (rotateKeys: boolean) => Promise<void>;
}

export function PrivacySettingsView({
  identity,
  settings,
  dbStatus,
  onUpdateSettings,
  onRotateIdentity,
  onWipeLocalData,
}: PrivacySettingsViewProps) {
  const [retentionDays, setRetentionDays] = useState(String(settings.retentionDays));
  const [medThresh, setMedThresh] = useState(String(settings.thresholds.mediumCorroboration));
  const [highThresh, setHighThresh] = useState(String(settings.thresholds.highCorroboration));
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [confirmWipe, setConfirmWipe] = useState(false);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const rDays = Math.max(1, Math.min(365, Number(retentionDays) || 30));
    const med = Math.max(0.1, Number(medThresh) || 1.0);
    const high = Math.max(med + 0.1, Number(highThresh) || 2.0);
    await onUpdateSettings({
      retentionDays: rDays,
      thresholds: { mediumCorroboration: med, highCorroboration: high },
    });
    setStatusMsg("Settings persisted to local SQLite database.");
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
                <div className="mt-0.5 text-sm font-bold text-foreground">{identity.peerId}</div>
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
            <Button type="submit" variant="cyber" size="sm">
              Save Local Preferences
            </Button>
          </form>
        </Card>
      </div>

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
