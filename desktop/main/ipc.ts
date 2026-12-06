/**
 * Narrow, Zod-validated IPC handler registry for Electron Main Process.
 */

import crypto from "node:crypto";
import { ipcMain, type BrowserWindow } from "electron";
import { z } from "zod";
import type { ConnectionState, LinkMode } from "../shared/events";
import { derivePeerId } from "../shared/identity";
import { SignalingMessageSchema, type PeerRole, type SignalingMessage } from "../shared/protocol";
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
import type { SwarmSecDatabase } from "./database";
import { verifyCanonicalSignature, type IdentityKeyStore } from "./keyStore";
import { LanSignalingClient } from "./lanClient";
import { createLogger } from "./logger";
import { LanSignalingServer } from "./signalingServer";

const logger = createLogger("IPC");

const StartHostSchema = z.object({
  port: z.number().int().min(1024).max(65535),
  inviteTtlMinutes: z.number().int().min(1).max(240),
});

const RotateInviteSchema = z.object({
  inviteTtlMinutes: z.number().int().min(1).max(240),
});

const JoinSessionSchema = z.object({
  hostAddress: z.string().min(1).max(256),
  inviteCode: z.string().min(4).max(160),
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
});

const WipeSchema = z.object({
  rotateKeys: z.boolean().optional(),
});

export interface SessionRuntime {
  server: LanSignalingServer;
  client: LanSignalingClient | null;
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

  const server = new LanSignalingServer({
    onSignalingMessage: (msg) => pushToRenderer("swarmsec:signaling", msg),
  });

  const client = keyStore
    ? new LanSignalingClient(keyStore, {
        onSignalingMessage: (msg) => pushToRenderer("swarmsec:signaling", msg),
        onStateChange: (state, detail) => emitState(state, detail, "peer"),
      })
    : null;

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
  ipcMain.handle("swarmsec:rotate-identity", () => requireKeyStore().rotate());
  ipcMain.handle("swarmsec:get-settings", () => database.getSettings());
  ipcMain.handle("swarmsec:update-settings", (_evt, raw) => {
    const patch = SettingsPatchSchema.parse(raw);
    return database.updateSettings(patch);
  });
  ipcMain.handle("swarmsec:get-db-status", () => database.getStatus());
  ipcMain.handle("swarmsec:list-messages", () => database.listMessages());

  ipcMain.handle("swarmsec:wipe-data", async (_evt, raw) => {
    const opts = WipeSchema.parse(raw ?? {});
    if (client) await client.disconnect();
    await server.stop("Local data wipe requested");
    emitState("idle", "Session closed and local data wiped");
    if (opts.rotateKeys && keyStore) {
      keyStore.rotate();
    }
    return database.wipeAllData();
  });

  ipcMain.handle("swarmsec:start-host", async (_evt, raw) => {
    const ks = requireKeyStore();
    const opts = StartHostSchema.parse(raw);
    if (client) await client.disconnect();
    const identity = ks.getSummary();
    const info = await server.start({
      port: opts.port,
      inviteTtlMinutes: opts.inviteTtlMinutes,
      hostPeerId: identity.peerId,
      hostPublicKeyB64: identity.publicKeyB64,
    });
    emitState("hosting", `Encrypted WSS host listening on port ${info.port}`, "host");
    return info;
  });

  ipcMain.handle("swarmsec:rotate-invite", (_evt, raw) => {
    requireKeyStore();
    const opts = RotateInviteSchema.parse(raw);
    return server.rotateInvite(opts.inviteTtlMinutes);
  });

  ipcMain.handle("swarmsec:revoke-invite", () => {
    requireKeyStore();
    server.revokeInvite();
    return { revoked: true as const };
  });

  ipcMain.handle("swarmsec:stop-host", async () => {
    await server.stop("Host stopped the session");
    emitState("disconnected", "Host session stopped");
  });

  ipcMain.handle("swarmsec:join-session", async (_evt, raw) => {
    requireKeyStore();
    const params = JoinSessionSchema.parse(raw);
    await server.stop("Switching to joiner mode");
    return client!.connect(params.hostAddress, params.inviteCode);
  });

  ipcMain.handle("swarmsec:leave-session", async () => {
    if (client) await client.disconnect();
    emitState("disconnected", "Left LAN session");
  });

  ipcMain.handle("swarmsec:reconnect-session", async () => {
    requireKeyStore();
    return client!.reconnect();
  });

  ipcMain.handle("swarmsec:send-signaling", (_evt, raw) => {
    const msg = SignalingMessageSchema.parse(raw) as SignalingMessage;
    if (server.isRunning()) {
      server.sendFromHost(msg);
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
    const envelope = {
      schema_version: REPORT_SCHEMA_VERSION,
      credential_id: identity.peerId,
      sender_public_key_b64: identity.publicKeyB64,
      sequence_number: database.nextSequenceNumber(identity.peerId),
      timestamp: nowIso,
      message_id: `msg-${crypto.randomUUID()}`,
      payload_hash: computePayloadHash(payload),
    };
    const signature = ks.signCanonical(envelope);
    const signed: SignedThreatMessage = { envelope, signature, payload };
    database.saveMessage(signed, true, "local");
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

  ipcMain.handle("swarmsec:verify-and-store", (_evt, raw) => {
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

    return database.saveMessage(message, signatureValid, transportMode);
  });

  return {
    server,
    client,
    shutdown: async () => {
      if (client) await client.disconnect();
      await server.stop("Application closing");
    },
  };
}
