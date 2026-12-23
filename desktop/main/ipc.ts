/**
 * Narrow, Zod-validated IPC handler registry for Electron Main Process.
 */

import { ipcMain, type BrowserWindow, type WebFrameMain } from "electron";
import { z } from "zod";
import type { ConnectionState, ConnectionTransport, LinkMode } from "../shared/events";
import {
  detectInviteKind,
  parseInternetInviteToken,
  SignalingMessageSchema,
  type PeerRole,
  type SessionPeer,
  type SignalingMessage,
} from "../shared/protocol";
import { normalizeRelayWssUrl } from "../shared/relayProtocol";
import {
  normalizeRegistrarUrl,
  registrarFingerprint,
  type JoinerCredentialCheckResult,
  type LocalRegistrarRecord,
  type PeerRegistrarStatus,
  type RegistrarCredential,
} from "../shared/registrar";
import {
  formatAsStixPattern,
  IndicatorTypeSchema,
  normalizeIndicator,
  OpinionVerdictSchema,
  ReportCategorySchema,
  ReportSeveritySchema,
  SignedThreatMessageSchema,
  TlpLabelSchema,
  tlpLabelToMarkingRef,
  type SignedThreatMessage,
  type StixIndicator,
  type StixOpinion,
  type StixSighting,
} from "../shared/reports";
import type { SwarmSecDatabase } from "./database";
import { listRecords, receiveMessage } from "./inbox";
import type { IdentityKeyStore } from "./keyStore";
import { LanSignalingClient } from "./lanClient";
import { createLogger } from "./logger";
import { createSignedMessage, type NewObject } from "./messages";
import { RegistrarClient } from "./registrarClient";
import { isCredentialExpired, spkiDerB64ToRaw32B64 } from "./registrarCrypto";
import { InternetRelayClient } from "./relayClient";
import { InternetRelayHost } from "./relayHost";
import { LanSignalingServer } from "./signalingServer";

const logger = createLogger("IPC");

/** A revocation takes effect here within this time. The Python node uses the same. */
const REGISTRAR_SYNC_INTERVAL_MS = 60_000;
const PRUNE_INTERVAL_MS = 60 * 60_000;

const ICE_URL_REGEX = /^(stuns?|turns?):[^\s]{3,256}$/i;

const IceServerSchema = z.object({
  urls: z.union([
    z.string().regex(ICE_URL_REGEX, "ICE URL must start with stun:, stuns:, turn:, or turns:"),
    z
      .array(
        z.string().regex(ICE_URL_REGEX, "ICE URL must start with stun:, stuns:, turn:, or turns:")
      )
      .min(1)
      .max(6),
  ]),
  username: z.string().max(128).optional(),
  credential: z.string().max(256).optional(),
});

const StartHostSchema = z.object({
  transport: z.enum(["internet", "lan"]).optional(),
  port: z.number().int().min(1024).max(65535).optional(),
  relayUrl: z.string().max(256).optional(),
  inviteTtlMinutes: z.number().int().min(1).max(240),
});

const RotateInviteSchema = z.object({
  inviteTtlMinutes: z.number().int().min(1).max(240),
});

const JoinSessionSchema = z.object({
  transport: z.enum(["internet", "lan"]).optional(),
  hostAddress: z.string().max(256).optional(),
  relayUrl: z.string().max(256).optional(),
  inviteCode: z.string().min(4).max(512),
});

const CreateReportSchema = z.object({
  indicatorType: IndicatorTypeSchema,
  indicatorValue: z.string().min(1).max(512),
  category: ReportCategorySchema,
  severity: ReportSeveritySchema,
  tlp: TlpLabelSchema,
  ttlHours: z.number().min(1).max(24 * 90),
  description: z.string().max(500).optional(),
  externalRef: z.string().max(256).optional(),
});

const CreateSightingSchema = z.object({
  sightingOfRef: z.string().regex(/^indicator--[0-9a-zA-Z_-]{4,80}$/),
  count: z.number().int().min(1).max(1_000_000).optional(),
  tlp: TlpLabelSchema,
  description: z.string().max(500).optional(),
  externalRef: z.string().max(256).optional(),
});

const CreateOpinionSchema = z.object({
  targetObjectId: z.string().min(8).max(100),
  verdict: OpinionVerdictSchema,
  tlp: TlpLabelSchema,
  explanation: z.string().max(300).optional(),
});

const VerifyAndStoreSchema = z.object({
  message: SignedThreatMessageSchema,
  transportMode: z.enum(["direct", "relayed", "simulation"]),
});

const SettingsPatchSchema = z.object({
  defaultPort: z.number().int().min(1024).max(65535).optional(),
  inviteTtlMinutes: z.number().int().min(1).max(240).optional(),
  retentionDays: z.number().int().min(1).max(365).optional(),
  thresholds: z
    .object({
      mediumCorroboration: z.number().min(0.1).max(10),
      highCorroboration: z.number().min(0.5).max(20),
    })
    .optional(),
  defaultTransport: z.enum(["internet", "lan"]).optional(),
  internetRelayUrl: z
    .string()
    .max(256)
    .refine((val) => {
      if (!val.trim()) return true;
      try {
        normalizeRelayWssUrl(val);
        return true;
      } catch {
        return false;
      }
    }, "Relay URL must be a valid encrypted wss:// URL")
    .optional(),
  enableStun: z.boolean().optional(),
  iceServers: z.array(IceServerSchema).max(12).optional(),
  registrarUrl: z
    .string()
    .max(256)
    .refine((val) => {
      if (!val.trim()) return true;
      try {
        normalizeRegistrarUrl(val);
        return true;
      } catch {
        return false;
      }
    }, "Registrar URL must use https:// (or http://localhost / http://127.0.0.1 for local dev)")
    .optional(),
  requireRegistrarCredential: z.boolean().optional(),
  ownAddresses: z.array(z.string().min(1).max(255)).max(500).optional(),
});

const RegisterOrgSchema = z.object({
  registrarUrl: z.string().min(4).max(256),
  orgId: z.string().min(1).max(128),
  enrolmentSecret: z.string().max(256).optional(),
  expectedFingerprints: z
    .array(z.string().regex(/^[0-9a-f]{64}$/i, "A key fingerprint has 64 hexadecimal digits"))
    .length(3, "A registrar has three key fingerprints")
    .optional(),
});

const WipeSchema = z.object({
  rotateKeys: z.boolean().optional(),
});

export interface SessionRuntime {
  server: LanSignalingServer;
  client: LanSignalingClient | null;
  relayHost: InternetRelayHost | null;
  relayClient: InternetRelayClient | null;
  registrarClient: RegistrarClient;
  shutdown(): Promise<void>;
}

export function registerIpcHandlers(deps: {
  getWindow: () => BrowserWindow | null;
  isTrustedSender: (frame: WebFrameMain | null) => boolean;
  keyStore: IdentityKeyStore | null;
  keystoreError?: string;
  database: SwarmSecDatabase;
}): SessionRuntime {
  const { getWindow, keyStore, keystoreError, database } = deps;

  const handle = (channel: string, listener: (event: unknown, raw?: unknown) => unknown) =>
    ipcMain.handle(channel, (event, raw?: unknown) => {
      if (!deps.isTrustedSender(event.senderFrame)) {
        logger.error("Refused a call from a page that is not the app", { channel });
        throw new Error("Refused.");
      }
      return listener(event, raw);
    });

  const requireKeyStore = (): IdentityKeyStore => {
    if (!keyStore) {
      throw new Error(
        keystoreError ??
          "SwarmSec keystore is locked because OS keychain encryption (safeStorage) is unavailable."
      );
    }
    return keyStore;
  };

  const pushToRenderer = (channel: string, payload: unknown) => {
    const win = getWindow();
    if (win && !win.isDestroyed()) {
      win.webContents.send(channel, payload);
    }
  };

  const emitState = (state: ConnectionState, detail?: string, role?: PeerRole) => {
    pushToRenderer("swarmsec:session-state", { state, detail, role });
  };

  const registrarClient = new RegistrarClient(database.registrarLogs);

  const getActiveLocalRegistrarRecord = (): LocalRegistrarRecord | null => {
    const stored = database.getRegistrarRecord();
    if (!stored || !keyStore) return stored;
    let keyMatches = false;
    try {
      const localRaw = spkiDerB64ToRaw32B64(keyStore.getSummary().publicKeyB64);
      keyMatches = stored.credential.pseudonym_public_key === localRaw;
    } catch {
      keyMatches = false;
    }
    const expired = stored.resolvedStatus === "active" && isCredentialExpired(stored.credential);
    return {
      ...stored,
      resolvedStatus: expired ? "expired" : stored.resolvedStatus,
      keyMatchesLocalIdentity: keyMatches,
    };
  };

  const getLocalActiveCredential = (): RegistrarCredential | undefined => {
    const rec = getActiveLocalRegistrarRecord();
    if (!rec || !rec.keyMatchesLocalIdentity || rec.resolvedStatus !== "active") {
      return undefined;
    }
    return rec.credential;
  };

  const effectiveRegistrarUrl = () =>
    database.getSettings().registrarUrl.trim() || getActiveLocalRegistrarRecord()?.registrarUrl || "";

  const inboxContext = () => ({
    database,
    registrar: registrarClient,
    registrarUrl: effectiveRegistrarUrl(),
  });

  const verifyJoinerCredential = async (
    credential: RegistrarCredential | undefined,
    peerSpkiPubB64: string
  ): Promise<JoinerCredentialCheckResult> => {
    const settings = database.getSettings();

    if (!credential) {
      if (settings.requireRegistrarCredential) {
        return {
          ok: false,
          status: "unregistered",
          errorCode: "MISSING_CREDENTIAL",
          errorMessage:
            "Session requires a Registrar-issued 2-of-3 Ed25519 credential. Register in Privacy & Data first.",
        };
      }
      return { ok: true, status: "unregistered" };
    }

    const check = await registrarClient.verifyPeerCredential(
      credential,
      peerSpkiPubB64,
      effectiveRegistrarUrl()
    );

    if (check.status === "verified") {
      return { ok: true, status: "verified" };
    }

    if (settings.requireRegistrarCredential) {
      const errorCode =
        check.status === "revoked"
          ? "REVOKED_CREDENTIAL"
          : check.status === "expired"
            ? "EXPIRED_CREDENTIAL"
            : "INVALID_CREDENTIAL";
      return {
        ok: false,
        status: check.status,
        errorCode,
        errorMessage: check.reason ?? "Registrar credential verification failed.",
      };
    }

    return { ok: true, status: check.status };
  };

  const server = new LanSignalingServer({
    onSignalingMessage: (msg) => pushToRenderer("swarmsec:signaling", msg),
    verifyJoinerCredential,
  });

  const client = keyStore
    ? new LanSignalingClient(keyStore, {
        onSignalingMessage: (msg) => pushToRenderer("swarmsec:signaling", msg),
        onStateChange: (state, detail) => emitState(state, detail, "peer"),
        getLocalRegistrarCredential: getLocalActiveCredential,
      })
    : null;

  const relayHost = keyStore
    ? new InternetRelayHost(keyStore, {
        onSignalingMessage: (msg) => pushToRenderer("swarmsec:signaling", msg),
        onStateChange: (state, detail) => emitState(state, detail, "host"),
        verifyJoinerCredential,
      })
    : null;

  const relayClient = keyStore
    ? new InternetRelayClient(keyStore, {
        onSignalingMessage: (msg) => pushToRenderer("swarmsec:signaling", msg),
        onStateChange: (state, detail) => emitState(state, detail, "peer"),
        getLocalRegistrarCredential: getLocalActiveCredential,
      })
    : null;

  let activeClientTransport: ConnectionTransport | null = null;

  const stopAllTransports = async (reason: string) => {
    if (client) await client.disconnect();
    if (relayClient) await relayClient.disconnect();
    await server.stop(reason);
    if (relayHost) await relayHost.stop(reason);
    activeClientTransport = null;
  };

  handle("swarmsec:get-keystore-status", () => {
    if (!keyStore) {
      return {
        available: false,
        storageMode: null,
        error: keystoreError ?? "OS keychain encryption unavailable.",
      };
    }
    return {
      available: true,
      storageMode: keyStore.getSummary().storageMode,
    };
  });

  handle("swarmsec:get-identity", () => requireKeyStore().getSummary());
  handle("swarmsec:rotate-identity", () => {
    const next = requireKeyStore().rotate();
    const existingReg = database.getRegistrarRecord();
    if (existingReg) {
      database.saveRegistrarRecord({
        ...existingReg,
        keyMatchesLocalIdentity: false,
      });
    }
    return next;
  });
  handle("swarmsec:get-registrar-status", () => getActiveLocalRegistrarRecord());
  handle("swarmsec:register-with-registrar", async (_evt, raw) => {
    const ks = requireKeyStore();
    const params = RegisterOrgSchema.parse(raw);
    const record = await registrarClient.registerOrganization({
      registrarUrl: params.registrarUrl,
      orgId: params.orgId,
      enrolmentSecret: params.enrolmentSecret,
      expectedFingerprints: params.expectedFingerprints,
      localSpkiPublicKeyB64: ks.getSummary().publicKeyB64,
    });
    database.saveRegistrarRecord(record);
    database.updateSettings({ registrarUrl: record.registrarUrl });
    return record;
  });
  handle("swarmsec:refresh-registrar-status", async () => {
    const ks = requireKeyStore();
    const existing = database.getRegistrarRecord();
    if (!existing) return null;
    const updated = await registrarClient.refreshLocalRecord(
      existing,
      ks.getSummary().publicKeyB64
    );
    database.saveRegistrarRecord(updated);
    return updated;
  });
  handle("swarmsec:clear-registrar-credential", () => {
    database.clearRegistrarRecord();
    registrarClient.reset();
  });
  handle("swarmsec:get-settings", () => database.getSettings());
  handle("swarmsec:update-settings", (_evt, raw) => {
    const patch = SettingsPatchSchema.parse(raw);
    return database.updateSettings(patch);
  });
  handle("swarmsec:get-db-status", () => database.getStatus());
  handle("swarmsec:list-messages", () => listRecords(inboxContext()));

  handle("swarmsec:wipe-data", async (_evt, raw) => {
    const opts = WipeSchema.parse(raw ?? {});
    await stopAllTransports("Local data wipe requested");
    emitState("idle", "Session closed and local data wiped");
    if (opts.rotateKeys && keyStore) {
      keyStore.rotate();
    }
    registrarClient.reset();
    return database.wipeAllData();
  });

  handle("swarmsec:start-host", async (_evt, raw) => {
    const ks = requireKeyStore();
    const opts = StartHostSchema.parse(raw);
    const settings = database.getSettings();
    const transport: ConnectionTransport = opts.transport ?? "lan";

    await stopAllTransports("Starting host session");

    const hostRegCred = getLocalActiveCredential();
    const hostRegStatus: PeerRegistrarStatus = hostRegCred ? "verified" : "unregistered";

    if (transport === "internet") {
      const targetRelay = opts.relayUrl?.trim() || settings.internetRelayUrl.trim();
      if (!targetRelay) {
        throw new Error(
          "No Internet Relay Server URL configured. Enter a wss:// relay URL or switch to Local LAN mode."
        );
      }
      const info = await relayHost!.start({
        relayUrl: targetRelay,
        inviteTtlMinutes: opts.inviteTtlMinutes,
        embedRelayUrlInInvite: true,
        hostRegistrarCredential: hostRegCred,
        hostRegistrarStatus: hostRegStatus,
      });
      emitState("hosting", `Host-Blind E2EE room active via ${info.relayUrl}`, "host");
      return info;
    }

    const identity = ks.getSummary();
    const info = await server.start({
      port: opts.port ?? settings.defaultPort,
      inviteTtlMinutes: opts.inviteTtlMinutes,
      hostPeerId: identity.peerId,
      hostPublicKeyB64: identity.publicKeyB64,
      hostRegistrarCredential: hostRegCred,
      hostRegistrarStatus: hostRegStatus,
    });
    emitState("hosting", `Encrypted WSS host listening on port ${info.port}`, "host");
    return info;
  });

  handle("swarmsec:rotate-invite", (_evt, raw) => {
    requireKeyStore();
    const opts = RotateInviteSchema.parse(raw);
    if (relayHost?.isRunning()) {
      return relayHost.rotateInvite(opts.inviteTtlMinutes);
    }
    return server.rotateInvite(opts.inviteTtlMinutes);
  });

  handle("swarmsec:revoke-invite", () => {
    requireKeyStore();
    if (relayHost?.isRunning()) {
      relayHost.revokeInvite();
    } else {
      server.revokeInvite();
    }
    return { revoked: true as const };
  });

  handle("swarmsec:stop-host", async () => {
    await server.stop("Host stopped the session");
    if (relayHost) await relayHost.stop("Host stopped the session");
    emitState("disconnected", "Host session stopped");
  });

  handle("swarmsec:join-session", async (_evt, raw) => {
    requireKeyStore();
    const params = JoinSessionSchema.parse(raw);
    const settings = database.getSettings();
    const detected = detectInviteKind(params.inviteCode);
    const transport: ConnectionTransport =
      params.transport ?? (detected === "internet" ? "internet" : "lan");

    await stopAllTransports("Switching to joiner mode");

    if (transport === "internet") {
      const parsedInvite = parseInternetInviteToken(params.inviteCode);
      const resolvedRelay =
        params.relayUrl?.trim() ||
        (parsedInvite.ok ? parsedInvite.relayUrl : undefined) ||
        settings.internetRelayUrl.trim() ||
        undefined;
      activeClientTransport = "internet";
      return relayClient!.connect(params.inviteCode, resolvedRelay);
    }

    if (!params.hostAddress?.trim()) {
      throw new Error("Host LAN IP:Port is required for Local LAN mode.");
    }
    activeClientTransport = "lan";
    return client!.connect(params.hostAddress, params.inviteCode);
  });

  handle("swarmsec:leave-session", async () => {
    if (client) await client.disconnect();
    if (relayClient) await relayClient.disconnect();
    activeClientTransport = null;
    emitState("disconnected", "Left session");
  });

  handle("swarmsec:reconnect-session", async () => {
    requireKeyStore();
    if (activeClientTransport === "internet") {
      return relayClient!.reconnect();
    }
    return client!.reconnect();
  });

  handle("swarmsec:send-signaling", (_evt, raw) => {
    const msg = SignalingMessageSchema.parse(raw) as SignalingMessage;
    if (relayHost?.isRunning()) {
      relayHost.sendFromHost(msg);
    } else if (server.isRunning()) {
      server.sendFromHost(msg);
    } else if (relayClient?.isConnected()) {
      relayClient.send(msg);
    } else if (client?.isConnected()) {
      client.send(msg);
    }
  });

  const signAndStore = (object: NewObject, nowIso: string): SignedThreatMessage => {
    const ks = requireKeyStore();
    const localCred = getLocalActiveCredential();
    const signed = createSignedMessage(ks, object, {
      sequenceNumber: database.nextSequenceNumber(ks.getSummary().peerId),
      timestamp: nowIso,
      registrarCredentialId: localCred?.credential_id,
    });
    database.saveMessage(signed, "local");
    return signed;
  };

  handle("swarmsec:create-report", (_evt, raw) => {
    const input = CreateReportSchema.parse(raw);
    const normalized = normalizeIndicator(input.indicatorType, input.indicatorValue);
    if (!normalized.ok) {
      throw new Error(normalized.error);
    }
    const now = new Date();
    const nowIso = now.toISOString();
    const validUntil = new Date(now.getTime() + input.ttlHours * 3600_000).toISOString();
    const trimmedRef = input.externalRef?.trim();

    const payload: Omit<StixIndicator, "id"> = {
      spec_version: "2.1",
      type: "indicator",
      created: nowIso,
      modified: nowIso,
      // No name: it would be the same in every report of this indicator, and the ranking
      // takes reports with the same text for copies of each other.
      ...(input.description?.trim() ? { description: input.description.trim() } : {}),
      indicator_types: [input.category],
      labels: [`severity:${input.severity}`],
      pattern: formatAsStixPattern(input.indicatorType, normalized.value),
      pattern_type: "stix",
      valid_from: nowIso,
      valid_until: validUntil,
      object_marking_refs: [tlpLabelToMarkingRef(input.tlp)],
      external_references: trimmedRef
        ? [{ source_name: "analyst-reference", url: trimmedRef }]
        : [],
    };

    return signAndStore(payload, nowIso);
  });

  handle("swarmsec:create-sighting", (_evt, raw) => {
    const input = CreateSightingSchema.parse(raw);
    const nowIso = new Date().toISOString();
    const trimmedRef = input.externalRef?.trim();

    const payload: Omit<StixSighting, "id"> = {
      spec_version: "2.1",
      type: "sighting",
      created: nowIso,
      modified: nowIso,
      sighting_of_ref: input.sightingOfRef,
      first_seen: nowIso,
      last_seen: nowIso,
      count: input.count ?? 1,
      ...(input.description?.trim() ? { description: input.description.trim() } : {}),
      object_marking_refs: [tlpLabelToMarkingRef(input.tlp)],
      external_references: trimmedRef
        ? [{ source_name: "sighting-reference", url: trimmedRef }]
        : [],
    };

    return signAndStore(payload, nowIso);
  });

  handle("swarmsec:create-opinion", (_evt, raw) => {
    const input = CreateOpinionSchema.parse(raw);
    const nowIso = new Date().toISOString();

    const payload: Omit<StixOpinion, "id"> = {
      spec_version: "2.1",
      type: "opinion",
      created: nowIso,
      modified: nowIso,
      opinion: input.verdict,
      ...(input.explanation?.trim() ? { explanation: input.explanation.trim() } : {}),
      object_refs: [input.targetObjectId],
      object_marking_refs: [tlpLabelToMarkingRef(input.tlp)],
    };

    return signAndStore(payload, nowIso);
  });

  handle("swarmsec:verify-and-store", async (_evt, raw) => {
    const { message, transportMode } = VerifyAndStoreSchema.parse(raw) as {
      message: SignedThreatMessage;
      transportMode: LinkMode | "simulation";
    };

    return receiveMessage(message, transportMode, inboxContext());
  });

  const syncRegistrar = async () => {
    const url = effectiveRegistrarUrl();
    if (!url) return;
    try {
      // An app that registered before it kept a log knows the keys from then.
      const record = database.getRegistrarRecord();
      const knownKeys =
        record?.registrarUrl === normalizeRegistrarUrl(url) && !registrarClient.view(url)
          ? record.registrarPubkeysRawB64.map(registrarFingerprint)
          : undefined;
      if (await registrarClient.sync(url, knownKeys)) {
        pushToRenderer("swarmsec:store-changed", null);
      }
    } catch (error) {
      logger.warn("Could not read the registrar's log", {
        error: error instanceof Error ? error.message : String(error),
      });
    }
  };
  /** A member whose credential was revoked or has expired must not go on reading. */
  const removeInvalidMembers = () => {
    if (!database.getSettings().requireRegistrarCredential) return;
    const mayStay = (peer: SessionPeer) => {
      const url = effectiveRegistrarUrl();
      const status = registrarClient.knownStatus(peer.registrarCredential?.credential_id, peer.publicKeyB64, url);
      return status === "verified" || status === "unchecked";
    };
    server.removeMembers(mayStay);
    relayHost?.removeMembers(mayStay);
  };
  const registrarTimer = setInterval(
    () => void syncRegistrar().then(removeInvalidMembers),
    REGISTRAR_SYNC_INTERVAL_MS
  );
  const pruneTimer = setInterval(() => {
    if (database.pruneExpired() > 0) pushToRenderer("swarmsec:store-changed", null);
  }, PRUNE_INTERVAL_MS);
  void syncRegistrar();

  return {
    server,
    client,
    relayHost,
    relayClient,
    registrarClient,
    shutdown: async () => {
      clearInterval(registrarTimer);
      clearInterval(pruneTimer);
      await stopAllTransports("Application closing");
    },
  };
}
