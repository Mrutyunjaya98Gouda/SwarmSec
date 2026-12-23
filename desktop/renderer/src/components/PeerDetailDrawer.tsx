import { X, ShieldCheck, Clock, Link2, Radio, Building2 } from "lucide-react";
import type { PeerLink, StoredThreatRecord } from "@shared/events";
import { formatPublicKeyFingerprint } from "@shared/identity";
import type { SessionPeer } from "@shared/protocol";
import { Badge, Button, Card } from "@renderer/components/ui/primitives";
import { formatDateTime } from "@renderer/lib/utils";

interface PeerDetailDrawerProps {
  peer: SessionPeer | null;
  localPeerId: string | null;
  links: PeerLink[];
  storedMessages: StoredThreatRecord[];
  onClose: () => void;
}

export function PeerDetailDrawer({
  peer,
  localPeerId,
  links,
  storedMessages,
  onClose,
}: PeerDetailDrawerProps) {
  if (!peer) return null;

  const peerLinks = links.filter(
    (l) => l.sourcePeerId === peer.peerId || l.targetPeerId === peer.peerId
  );
  const directLinks = peerLinks.filter((l) => l.mode === "direct");
  const relayedLinks = peerLinks.filter((l) => l.mode === "relayed");

  const peerReports = storedMessages.filter(
    (m) =>
      m.signatureValid &&
      (m.message.payload.type === "indicator" || m.message.payload.type === "sighting") &&
      m.message.envelope.credential_id === peer.peerId
  );
  const peerOpinions = storedMessages.filter(
    (m) =>
      m.signatureValid &&
      m.message.payload.type === "opinion" &&
      m.message.envelope.credential_id === peer.peerId
  );

  const fingerprint = formatPublicKeyFingerprint(peer.publicKeyB64);

  return (
    <Card className="space-y-4 border-primary/40 p-4">
      <div className="flex items-start justify-between gap-2 border-b border-border/60 pb-3">
        <div>
          <div className="flex items-center gap-2">
            <Badge variant={peer.role === "host" ? "default" : "success"}>
              {peer.role === "host" ? "SESSION HOST" : "VERIFIED PEER"}
            </Badge>
            {peer.peerId === localPeerId && <Badge variant="info">LOCAL DEVICE</Badge>}
          </div>
          <h3 className="mt-2 break-all font-mono text-sm font-bold text-foreground">{peer.peerId}</h3>
        </div>
        <Button variant="ghost" size="icon" onClick={onClose} aria-label="Close peer details">
          <X className="h-4 w-4" />
        </Button>
      </div>

      <div className="space-y-2.5 font-mono text-xs">
        <div className="flex items-center justify-between rounded bg-background/60 px-2.5 py-2">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <ShieldCheck className="h-3.5 w-3.5 text-success" />
            Auth Status
          </span>
          <span className="text-success">Ed25519 Verified</span>
        </div>

        <div className="flex items-center justify-between rounded bg-background/60 px-2.5 py-2">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <Building2 className="h-3.5 w-3.5 text-info" />
            Registrar Credential
          </span>
          {peer.registrarStatus === "verified" ? (
            <span className="text-success">
              2-of-3 Verified
              {peer.registrarCredential
                ? ` (${peer.registrarCredential.credential_id.slice(0, 8)}…)`
                : ""}
            </span>
          ) : peer.registrarStatus === "revoked" || peer.registrarStatus === "expired" || peer.registrarStatus === "invalid" ? (
            <span className="text-destructive">{peer.registrarStatus.toUpperCase()}</span>
          ) : (
            <span className="text-muted-foreground">Unregistered (Invite-Only)</span>
          )}
        </div>

        <div className="flex items-center justify-between rounded bg-background/60 px-2.5 py-2">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <Link2 className="h-3.5 w-3.5 text-info" />
            Transport Links
          </span>
          <span>
            {directLinks.length > 0 && `${directLinks.length} Direct`}
            {directLinks.length > 0 && relayedLinks.length > 0 && " · "}
            {relayedLinks.length > 0 && `${relayedLinks.length} Relayed`}
            {peerLinks.length === 0 && (peer.peerId === localPeerId ? "Local origin" : "Signaling only")}
          </span>
        </div>

        <div className="flex items-center justify-between rounded bg-background/60 px-2.5 py-2">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <Clock className="h-3.5 w-3.5" />
            Joined
          </span>
          <span>{formatDateTime(peer.joinedAt)}</span>
        </div>

        <div className="flex items-center justify-between rounded bg-background/60 px-2.5 py-2">
          <span className="flex items-center gap-1.5 text-muted-foreground">
            <Radio className="h-3.5 w-3.5 text-success" />
            Last Heartbeat
          </span>
          <span>{formatDateTime(peer.lastSeenAt)}</span>
        </div>

        <div className="rounded bg-background/60 px-2.5 py-2">
          <div className="text-[10px] uppercase text-muted-foreground">Ed25519 Key Fingerprint</div>
          <div className="mt-1 break-all text-[11px] text-foreground/90">{fingerprint}</div>
        </div>

        <div className="grid grid-cols-2 gap-2 pt-1">
          <div className="rounded border border-border/60 bg-background/50 p-2.5 text-center">
            <div className="text-lg font-bold text-foreground">{peerReports.length}</div>
            <div className="text-[10px] uppercase text-muted-foreground">Signed Reports</div>
          </div>
          <div className="rounded border border-border/60 bg-background/50 p-2.5 text-center">
            <div className="text-lg font-bold text-foreground">{peerOpinions.length}</div>
            <div className="text-[10px] uppercase text-muted-foreground">Opinions Given</div>
          </div>
        </div>

        <p className="pt-1 font-sans text-[11px] text-muted-foreground">
          Pseudonymous view: IP addresses, hostnames, and personal identifiers are intentionally
          omitted from mesh details.
        </p>
      </div>
    </Card>
  );
}
