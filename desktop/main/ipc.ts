/**
 * Narrow, Zod-validated IPC handler registry for Electron Main Process.
 */

import crypto from "node:crypto";
import { ipcMain, type BrowserWindow } from "electron";
import { z } from "zod";
import type { ConnectionState, ConnectionTransport, LinkMode } from "../shared/events";
import { derivePeerId } from "../shared/identity";
import {
  detectInviteKind,
  parseInternetInviteToken,
  SignalingMessageSchema,
  type PeerRole,
  type SignalingMessage,
} from "../shared/protocol";
import { normalizeRelayWssUrl } from "../shared/relayProtocol";
import {
  normalizeRegistrarUrl,
  type JoinerCredentialCheckResult,
  type LocalRegistrarRecord,
  type PeerRegistrarStatus,
  type RegistrarCredential,
} from "../shared/registrar";
import {
  computePayloadHash,
  formatAsStixPattern,
  IndicatorTypeSchema,
  normalizeIndicator,
  OpinionVerdictSchema,
  REPORT_SCHEMA_VERSION,
  ReportCategorySchema,
  ReportSeveritySchema,
  SignedThreatMessageSchema,
  TlpLabelSchema,
  tlpLabelToMarkingRef,
  validateSignedMessageStructure,
  type SignedThreatMessage,
  type StixIndicator,
  type StixOpinion,
  type StixSighting,
} from "../shared/reports";
import { isFromTheFuture } from "../shared/trust";
import type { SwarmSecDatabase } from "./database";
import { verifyCanonicalSignature, type IdentityKeyStore } from "./keyStore";
import { LanSignalingClient } from "./lanClient";
import { createLogger } from "./logger";
import { RegistrarClient } from "./registrarClient";
import { isCredentialExpired, spkiDerB64ToRaw32B64 } from "./registrarCrypto";
import { InternetRelayClient } from "./relayClient";
import { InternetRelayHost } from "./relayHost";
import { LanSignalingServer } from "./signalingServer";

const logger = createLogger("IPC");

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
  transportMode: z.enum(["direct", "relayed", "local", "simulation"]),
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
});

const RegisterOrgSchema = z.object({
  registrarUrl: z.string().min(4).max(256),
  orgId: z.string().min(1).max(128),
  enrolmentSecret: z.string().max(256).optional(),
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
  keyStore: IdentityKeyStore | null;
  keystoreError?: string;
  database: SwarmSecDatabase;
}): SessionRuntime {
  const { getWindow, keyStore, keystoreError, database } = deps;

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

  const registrarClient = new RegistrarClient();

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

  const verifyJoinerCredential = async (
    credential: RegistrarCredential | undefined,
    peerSpkiPubB64: string
  ): Promise<JoinerCredentialCheckResult> => {
    const settings = database.getSettings();
    const localRec = getActiveLocalRegistrarRecord();
    const effectiveRegistrarUrl = settings.registrarUrl.trim() || localRec?.registrarUrl || "";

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

    const check = await registrarClient.verifyPeerCredential(credential, peerSpkiPubB64, {
      registrarUrl: effectiveRegistrarUrl || undefined,
      fallbackPubkeys: localRec?.registrarPubkeysRawB64,
      checkRemoteStatus: Boolean(effectiveRegistrarUrl),
    });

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

  ipcMain.handle("swarmsec:get-keystore-status", () => {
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

  ipcMain.handle("swarmsec:get-identity", () => requireKeyStore().getSummary());
  ipcMain.handle("swarmsec:rotate-identity", () => {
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
  ipcMain.handle("swarmsec:get-registrar-status", () => getActiveLocalRegistrarRecord());
  ipcMain.handle("swarmsec:register-with-registrar", async (_evt, raw) => {
    const ks = requireKeyStore();
    const params = RegisterOrgSchema.parse(raw);
    const record = await registrarClient.registerOrganization({
      registrarUrl: params.registrarUrl,
      orgId: params.orgId,
      enrolmentSecret: params.enrolmentSecret,
      localSpkiPublicKeyB64: ks.getSummary().publicKeyB64,
    });
    database.saveRegistrarRecord(record);
    database.updateSettings({ registrarUrl: record.registrarUrl });
    return record;
  });
  ipcMain.handle("swarmsec:refresh-registrar-status", async () => {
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
  ipcMain.handle("swarmsec:clear-registrar-credential", () => {
    database.clearRegistrarRecord();
    registrarClient.clearCaches();
  });
  ipcMain.handle("swarmsec:get-settings", () => database.getSettings());
  ipcMain.handle("swarmsec:update-settings", (_evt, raw) => {
    const patch = SettingsPatchSchema.parse(raw);
    return database.updateSettings(patch);
  });
  ipcMain.handle("swarmsec:get-db-status", () => database.getStatus());
  ipcMain.handle("swarmsec:list-messages", () => database.listMessages());

  ipcMain.handle("swarmsec:wipe-data", async (_evt, raw) => {
    const opts = WipeSchema.parse(raw ?? {});
    await stopAllTransports("Local data wipe requested");
    emitState("idle", "Session closed and local data wiped");
    if (opts.rotateKeys && keyStore) {
      keyStore.rotate();
    }
    registrarClient.clearCaches();
    return database.wipeAllData();
  });

  ipcMain.handle("swarmsec:start-host", async (_evt, raw) => {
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

  ipcMain.handle("swarmsec:rotate-invite", (_evt, raw) => {
    requireKeyStore();
    const opts = RotateInviteSchema.parse(raw);
    if (relayHost?.isRunning()) {
      return relayHost.rotateInvite(opts.inviteTtlMinutes);
    }
    return server.rotateInvite(opts.inviteTtlMinutes);
  });

  ipcMain.handle("swarmsec:revoke-invite", () => {
    requireKeyStore();
    if (relayHost?.isRunning()) {
      relayHost.revokeInvite();
    } else {
      server.revokeInvite();
    }
    return { revoked: true as const };
  });

  ipcMain.handle("swarmsec:stop-host", async () => {
    await server.stop("Host stopped the session");
    if (relayHost) await relayHost.stop("Host stopped the session");
    emitState("disconnected", "Host session stopped");
  });

  ipcMain.handle("swarmsec:join-session", async (_evt, raw) => {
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

  ipcMain.handle("swarmsec:leave-session", async () => {
    if (client) await client.disconnect();
    if (relayClient) await relayClient.disconnect();
    activeClientTransport = null;
    emitState("disconnected", "Left session");
  });

  ipcMain.handle("swarmsec:reconnect-session", async () => {
    requireKeyStore();
    if (activeClientTransport === "internet") {
      return relayClient!.reconnect();
    }
    return client!.reconnect();
  });

  ipcMain.handle("swarmsec:send-signaling", (_evt, raw) => {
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

  const signAndStore = (
    payload: StixIndicator | StixSighting | StixOpinion,
    nowIso: string
  ): SignedThreatMessage => {
    const ks = requireKeyStore();
    const identity = ks.getSummary();
    const localCred = getLocalActiveCredential();
    const envelope = {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: identity.peerId,
      sender_public_key_b64: identity.publicKeyB64,
      sequence_number: database.nextSequenceNumber(identity.peerId),
      timestamp: nowIso,
      message_id: `msg-${crypto.randomUUID()}`,
      payload_hash: computePayloadHash(payload),
      ...(localCred ? { registrar_credential_id: localCred.credential_id } : {}),
    };
    const signature = ks.signCanonical(envelope);
    const signed: SignedThreatMessage = { envelope, signature, payload };
    database.saveMessage(signed, true, "local", localCred ? "verified" : "unregistered");
    return signed;
  };

  ipcMain.handle("swarmsec:create-report", (_evt, raw) => {
    const input = CreateReportSchema.parse(raw);
    const normalized = normalizeIndicator(input.indicatorType, input.indicatorValue);
    if (!normalized.ok) {
      throw new Error(normalized.error);
    }
    const now = new Date();
    const nowIso = now.toISOString();
    const validUntil = new Date(now.getTime() + input.ttlHours * 3600_000).toISOString();
    const trimmedRef = input.externalRef?.trim();

    const payload: StixIndicator = {
      spec_version: "2.1",
      type: "indicator",
      id: `indicator--${crypto.randomUUID()}`,
      created: nowIso,
      modified: nowIso,
      name: `${input.category.toUpperCase()} (${input.severity}): ${normalized.value}`,
      ...(input.description?.trim() ? { description: input.description.trim() } : {}),
      indicator_types: [input.category],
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

  ipcMain.handle("swarmsec:create-sighting", (_evt, raw) => {
    const input = CreateSightingSchema.parse(raw);
    const nowIso = new Date().toISOString();
    const trimmedRef = input.externalRef?.trim();

    const payload: StixSighting = {
      spec_version: "2.1",
      type: "sighting",
      id: `sighting--${crypto.randomUUID()}`,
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

  ipcMain.handle("swarmsec:create-opinion", (_evt, raw) => {
    const input = CreateOpinionSchema.parse(raw);
    const nowIso = new Date().toISOString();

    const payload: StixOpinion = {
      spec_version: "2.1",
      type: "opinion",
      id: `opinion--${crypto.randomUUID()}`,
      created: nowIso,
      modified: nowIso,
      opinion: input.verdict,
      ...(input.explanation?.trim() ? { explanation: input.explanation.trim() } : {}),
      object_refs: [input.targetObjectId],
      object_marking_refs: [tlpLabelToMarkingRef(input.tlp)],
    };

    return signAndStore(payload, nowIso);
  });

  ipcMain.handle("swarmsec:verify-and-store", async (_evt, raw) => {
    const { message, transportMode } = VerifyAndStoreSchema.parse(raw) as {
      message: SignedThreatMessage;
      transportMode: LinkMode | "local" | "simulation";
    };

    const structureCheck = validateSignedMessageStructure(message);
    let signatureValid = false;
    if (structureCheck.ok) {
      const derived = derivePeerId(message.envelope.sender_public_key_b64);
      if (derived === message.envelope.credential_id) {
        signatureValid = verifyCanonicalSignature(
          message.envelope.sender_public_key_b64,
          message.envelope,
          message.signature
        );
      }
    } else {
      logger.warn("Rejected malformed STIX threat message", { reason: structureCheck.reason });
    }
    if (signatureValid && isFromTheFuture(message.envelope.timestamp)) {
      logger.warn("Rejected threat message dated in the future");
      signatureValid = false;
    }

    const settings = database.getSettings();
    const localReg = getActiveLocalRegistrarRecord();
    const effectiveRegistrarUrl = settings.registrarUrl.trim() || localReg?.registrarUrl || "";

    let registrarStatus: PeerRegistrarStatus = "unregistered";
    if (signatureValid && message.envelope.registrar_credential_id) {
      if (effectiveRegistrarUrl) {
        registrarStatus = await registrarClient.verifyCredentialById(
          message.envelope.registrar_credential_id,
          message.envelope.sender_public_key_b64,
          effectiveRegistrarUrl
        );
      } else {
        registrarStatus = "unregistered";
      }
    }

    if (settings.requireRegistrarCredential && registrarStatus !== "verified") {
      signatureValid = false;
    }

    return database.saveMessage(message, signatureValid, transportMode, registrarStatus);
  });

  return {
    server,
    client,
    relayHost,
    relayClient,
    registrarClient,
    shutdown: async () => {
      await stopAllTransports("Application closing");
    },
  };
}
