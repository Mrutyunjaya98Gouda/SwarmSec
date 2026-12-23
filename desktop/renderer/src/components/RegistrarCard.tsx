import { useEffect, useState } from "react";
import { Building2, CheckCircle2, AlertTriangle, RefreshCw, Trash2, ShieldCheck } from "lucide-react";
import { registrarFingerprint, type LocalRegistrarRecord } from "@shared/registrar";
import { Badge, Button, Card, Input, Label } from "@renderer/components/ui/primitives";
import { formatDateTime } from "@renderer/lib/utils";

interface RegistrarCardProps {
  registrarUrl: string;
  requireRegistrarCredential: boolean;
  registrarRecord: LocalRegistrarRecord | null;
  onRegisterWithRegistrar: (params: {
    registrarUrl: string;
    orgId: string;
    enrolmentSecret?: string;
    expectedFingerprints?: string[];
  }) => Promise<void>;
  onRefreshRegistrarStatus: () => Promise<void>;
  onClearRegistrarCredential: () => Promise<void>;
  onToggleRequireCredential: (required: boolean) => Promise<void>;
}

export function RegistrarCard({
  registrarUrl,
  requireRegistrarCredential,
  registrarRecord,
  onRegisterWithRegistrar,
  onRefreshRegistrarStatus,
  onClearRegistrarCredential,
  onToggleRequireCredential,
}: RegistrarCardProps) {
  const [urlInput, setUrlInput] = useState(
    registrarRecord?.registrarUrl || registrarUrl || "http://127.0.0.1:8000"
  );
  const [orgId, setOrgId] = useState("org-a");
  const [enrolmentSecret, setEnrolmentSecret] = useState("");
  const [fingerprints, setFingerprints] = useState("");
  const [busy, setBusy] = useState<"register" | "refresh" | "clear" | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  useEffect(() => {
    if (registrarRecord?.registrarUrl) {
      setUrlInput(registrarRecord.registrarUrl);
    } else if (registrarUrl) {
      setUrlInput(registrarUrl);
    }
  }, [registrarRecord?.registrarUrl, registrarUrl]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setNoticeMsg(null);
    if (!urlInput.trim()) {
      setErrorMsg("Enter a Registrar Server URL (https://... or http://127.0.0.1:8000).");
      return;
    }
    if (!orgId.trim()) {
      setErrorMsg("Enter an allowed Organization ID (e.g. org-a).");
      return;
    }
    setBusy("register");
    try {
      await onRegisterWithRegistrar({
        registrarUrl: urlInput.trim(),
        orgId: orgId.trim(),
        enrolmentSecret: enrolmentSecret.trim() || undefined,
        expectedFingerprints: fingerprints.trim() ? fingerprints.trim().split(/[\s,]+/) : undefined,
      });
      setEnrolmentSecret("");
      setNoticeMsg(
        "Organization verified. 2-of-3 Ed25519 credential & Merkle proof verified and saved locally."
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleRefresh = async () => {
    setErrorMsg(null);
    setNoticeMsg(null);
    setBusy("refresh");
    try {
      await onRefreshRegistrarStatus();
      setNoticeMsg("Refreshed credential status from Registrar.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const handleClear = async () => {
    setErrorMsg(null);
    setNoticeMsg(null);
    setBusy("clear");
    try {
      await onClearRegistrarCredential();
      setNoticeMsg("Cleared local Registrar credential.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(null);
    }
  };

  const isHealthyActive =
    registrarRecord &&
    registrarRecord.resolvedStatus === "active" &&
    registrarRecord.keyMatchesLocalIdentity;

  return (
    <Card className="space-y-4 p-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Building2 className="h-4 w-4 text-primary-light" />
          <h3 className="font-mono text-sm font-semibold">
            Organization Registration &amp; 2-of-3 Credential
          </h3>
        </div>
        {isHealthyActive ? (
          <Badge variant="success">ORG VERIFIED (2-of-3)</Badge>
        ) : registrarRecord ? (
          <Badge variant="destructive">
            {!registrarRecord.keyMatchesLocalIdentity
              ? "IDENTITY ROTATED — RE-REGISTER"
              : registrarRecord.resolvedStatus.toUpperCase()}
          </Badge>
        ) : (
          <Badge variant="warning">UNREGISTERED</Badge>
        )}
      </div>

      <p className="text-xs text-muted-foreground">
        Register your pseudonymous Ed25519 key with the centralized SwarmSec Registrar. Your{" "}
        <strong className="text-foreground">Organization ID</strong> is verified only by the
        Registrar and is <strong className="text-foreground">never shared</strong> with peers or
        the relay.
      </p>

      {errorMsg && (
        <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 font-mono text-xs text-destructive">
          {errorMsg}
        </div>
      )}

      {noticeMsg && (
        <div className="rounded-md border border-success/40 bg-success/10 p-3 font-mono text-xs text-success">
          {noticeMsg}
        </div>
      )}

      {registrarRecord && !registrarRecord.keyMatchesLocalIdentity && (
        <div className="flex items-start gap-2 rounded-md border border-warning/50 bg-warning/10 p-3 font-mono text-xs text-warning">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            Your local Ed25519 keypair was rotated after this credential was issued. Register again
            below to bind a credential to your active identity.
          </span>
        </div>
      )}

      {registrarRecord && (
        <div className="space-y-2 rounded-md border border-border/70 bg-background/60 p-3 font-mono text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-muted-foreground">
              Credential ID:{" "}
              <span className="font-semibold text-foreground">
                {registrarRecord.credential.credential_id}
              </span>
            </span>
            <div className="flex flex-wrap gap-1.5">
              <Badge variant="success">
                <ShieldCheck className="h-3 w-3" />2-of-3 Ed25519
              </Badge>
              {registrarRecord.merkleVerified && (
                <Badge variant="info">
                  <CheckCircle2 className="h-3 w-3" />Log #{registrarRecord.logEntry.index} · Merkle Verified
                </Badge>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-1 text-[11px] text-muted-foreground sm:grid-cols-2">
            <div>Registrar: {registrarRecord.registrarUrl}</div>
            <div>Status: {registrarRecord.resolvedStatus.toUpperCase()}</div>
            <div>Issued: {formatDateTime(registrarRecord.credential.issued_at)}</div>
            <div>Expires: {formatDateTime(registrarRecord.credential.expires_at)}</div>
          </div>

          {registrarRecord.merkleProof && (
            <div className="truncate text-[11px] text-muted-foreground">
              Merkle Root: {registrarRecord.merkleProof.merkle_root}
            </div>
          )}

          <div className="text-[11px] text-muted-foreground">
            Registrar keys:
            {registrarRecord.registrarPubkeysRawB64.map((key) => (
              <div key={key} className="truncate">
                {registrarFingerprint(key)}
              </div>
            ))}
          </div>

          <div className="flex flex-wrap gap-2 pt-1">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy !== null}
              onClick={() => void handleRefresh()}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              {busy === "refresh" ? "Checking..." : "Check Revocation Status"}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={busy !== null}
              onClick={() => void handleClear()}
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear Credential
            </Button>
          </div>
        </div>
      )}

      <form onSubmit={(e) => void handleRegister(e)} className="space-y-3">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="space-y-1.5 md:col-span-2">
            <Label htmlFor="registrar-url-input">Registrar Server URL</Label>
            <Input
              id="registrar-url-input"
              placeholder="https://registrar.example.org (or http://127.0.0.1:8000)"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              autoComplete="off"
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="registrar-org-id">Organization ID</Label>
            <Input
              id="registrar-org-id"
              placeholder="org-a"
              value={orgId}
              onChange={(e) => setOrgId(e.target.value)}
              autoComplete="off"
            />
          </div>
          <div className="space-y-1.5 md:col-span-3">
            <Label htmlFor="registrar-enrolment-secret">Enrolment secret</Label>
            <Input
              id="registrar-enrolment-secret"
              type="password"
              placeholder="From your registrar operator. Not needed for a local demo registrar."
              value={enrolmentSecret}
              onChange={(e) => setEnrolmentSecret(e.target.value)}
              autoComplete="off"
            />
            <p className="text-xs text-muted-foreground">
              Registering again replaces and revokes your organization&apos;s earlier credential.
              Other members then no longer count your earlier reports.
            </p>
          </div>
          <div className="space-y-1.5 md:col-span-3">
            <Label htmlFor="registrar-fingerprints">Registrar key fingerprints</Label>
            <Input
              id="registrar-fingerprints"
              placeholder="The three fingerprints from your registrar operator, separated by commas"
              value={fingerprints}
              onChange={(e) => setFingerprints(e.target.value)}
              autoComplete="off"
            />
            <p className="text-xs text-muted-foreground">
              Without them, the app trusts the keys that this address shows first. Later it accepts
              no others.
            </p>
          </div>
        </div>

        <Button type="submit" variant="cyber" size="sm" disabled={busy !== null}>
          <Building2 className="h-3.5 w-3.5" />
          {busy === "register" ? "Registering & Verifying Proof..." : "Register & Verify Pseudonym"}
        </Button>
      </form>

      <div className="rounded-md border border-border/70 bg-background/60 p-3">
        <label className="flex cursor-pointer items-start gap-2.5 text-xs">
          <input
            type="checkbox"
            checked={requireRegistrarCredential}
            onChange={(e) => void onToggleRequireCredential(e.target.checked)}
            className="mt-0.5 h-4 w-4 accent-primary"
          />
          <span>
            <strong className="font-mono text-foreground">
              Require Verified Registrar Credential (Strict Mode)
            </strong>
            <span className="mt-0.5 block text-muted-foreground">
              When enabled, Hosts reject unregistered or revoked joiners, and received threat
              reports from unregistered or revoked senders are excluded from local corroboration
              scores.
            </span>
          </span>
        </label>
      </div>
    </Card>
  );
}
