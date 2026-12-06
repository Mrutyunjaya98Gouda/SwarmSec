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
  TlpMarkingSchema,
  validateSignedMessageStructure,
  type SignedThreatMessage,
  type ThreatOpinionPayload,
  type ThreatReportPayload,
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
  inviteCode: z.string().min(4).max(128),
});

const CreateReportSchema = z.object({
  indicatorType: IndicatorTypeSchema,
  indicatorValue: z.string().min(1).max(512),
  category: ReportCategorySchema,
  severity: ReportSeveritySchema,
  tlp: TlpMarkingSchema,
  ttlHours: z.number().min(1).max(24 * 90),
  description: z.string().max(500).optional(),
  evidenceSummary: z.string().max(400).optional(),
  externalRef: z.string().max(256).optional(),
});

const CreateOpinionSchema = z.object({
  targetReportId: z.string().min(8).max(64),
  targetIndicatorKey: z.string().min(1).max(600),
  verdict: OpinionVerdictSchema,
  tlp: TlpMarkingSchema,
  rationale: z.string().max(300).optional(),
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
  client: LanSignalingClient;
  shutdown(): Promise<void>;
}

export function registerIpcHandlers(deps: {
  getWindow: () => BrowserWindow | null;
  keyStore: IdentityKeyStore;
  database: SwarmSecDatabase;
}): SessionRuntime {
  const { getWindow, keyStore, database } = deps;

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

  const client = new LanSignalingClient(keyStore, {
    onSignalingMessage: (msg) => pushToRenderer("swarmsec:signaling", msg),
    onStateChange: (state, detail) => emitState(state, detail, "peer"),
  });

  ipcMain.handle("swarmsec:get-identity", () => keyStore.getSummary());
  ipcMain.handle("swarmsec:rotate-identity", () => keyStore.rotate());
  ipcMain.handle("swarmsec:get-settings", () => database.getSettings());
  ipcMain.handle("swarmsec:update-settings", (_evt, raw) => {
    const patch = SettingsPatchSchema.parse(raw);
    return database.updateSettings(patch);
  });
  ipcMain.handle("swarmsec:get-db-status", () => database.getStatus());
  ipcMain.handle("swarmsec:list-messages", () => database.listMessages());

  ipcMain.handle("swarmsec:wipe-data", async (_evt, raw) => {
    const opts = WipeSchema.parse(raw ?? {});
    await client.disconnect();
    await server.stop("Local data wipe requested");
    emitState("idle", "Session closed and local data wiped");
    if (opts.rotateKeys) {
      keyStore.rotate();
    }
    return database.wipeAllData();
  });

  ipcMain.handle("swarmsec:start-host", async (_evt, raw) => {
    const opts = StartHostSchema.parse(raw);
    await client.disconnect();
    const identity = keyStore.getSummary();
    const info = await server.start({
      port: opts.port,
      inviteTtlMinutes: opts.inviteTtlMinutes,
      hostPeerId: identity.peerId,
      hostPublicKeyB64: identity.publicKeyB64,
    });
    emitState("hosting", `Listening on port ${info.port}`, "host");
    return info;
  });

  ipcMain.handle("swarmsec:rotate-invite", (_evt, raw) => {
    const opts = RotateInviteSchema.parse(raw);
    return server.rotateInvite(opts.inviteTtlMinutes);
  });

  ipcMain.handle("swarmsec:revoke-invite", () => {
    server.revokeInvite();
    return { revoked: true as const };
  });

  ipcMain.handle("swarmsec:stop-host", async () => {
    await server.stop("Host stopped the session");
    emitState("disconnected", "Host session stopped");
  });

  ipcMain.handle("swarmsec:join-session", async (_evt, raw) => {
    const params = JoinSessionSchema.parse(raw);
    await server.stop("Switching to joiner mode");
    return client.connect(params.hostAddress, params.inviteCode);
  });

  ipcMain.handle("swarmsec:leave-session", async () => {
    await client.disconnect();
    emitState("disconnected", "Left LAN session");
  });

  ipcMain.handle("swarmsec:reconnect-session", async () => {
    return client.reconnect();
  });

  ipcMain.handle("swarmsec:send-signaling", (_evt, raw) => {
    const msg = SignalingMessageSchema.parse(raw) as SignalingMessage;
    if (server.isRunning()) {
      server.sendFromHost(msg);
    } else if (client.isConnected()) {
      client.send(msg);
    }
  });

  ipcMain.handle("swarmsec:create-report", (_evt, raw) => {
    const input = CreateReportSchema.parse(raw);
    const normalized = normalizeIndicator(input.indicatorType, input.indicatorValue);
    if (!normalized.ok) {
      throw new Error(normalized.error);
    }
    const now = new Date();
    const expires = new Date(now.getTime() + input.ttlHours * 3600_000);
    const identity = keyStore.getSummary();

    const payload: ThreatReportPayload = {
      kind: "indicator",
      schemaVersion: REPORT_SCHEMA_VERSION,
      reportId: `report-${crypto.randomUUID()}`,
      indicatorType: input.indicatorType,
      indicatorValue: normalized.value,
      stixPattern: formatAsStixPattern(input.indicatorType, normalized.value),
      category: input.category,
      severity: input.severity,
      tlp: input.tlp,
      timestamp: now.toISOString(),
      expiresAt: expires.toISOString(),
      ...(input.description?.trim() ? { description: input.description.trim() } : {}),
      ...(input.evidenceSummary?.trim() ? { evidenceSummary: input.evidenceSummary.trim() } : {}),
      ...(input.externalRef?.trim() ? { externalRef: input.externalRef.trim() } : {}),
    };

    const envelope = {
      schemaVersion: REPORT_SCHEMA_VERSION,
      messageId: `msg-${crypto.randomUUID()}`,
      senderPeerId: identity.peerId,
      senderPublicKeyB64: identity.publicKeyB64,
      sequenceNumber: database.nextSequenceNumber(identity.peerId),
      timestamp: now.toISOString(),
      payloadHash: computePayloadHash(payload),
    };

    const signature = keyStore.signCanonical(envelope);
    const signed: SignedThreatMessage = { envelope, signature, payload };
    database.saveMessage(signed, true, "local");
    return signed;
  });

  ipcMain.handle("swarmsec:create-opinion", (_evt, raw) => {
    const input = CreateOpinionSchema.parse(raw);
    const now = new Date();
    const identity = keyStore.getSummary();

    const payload: ThreatOpinionPayload = {
      kind: "opinion",
      schemaVersion: REPORT_SCHEMA_VERSION,
      opinionId: `opinion-${crypto.randomUUID()}`,
      targetReportId: input.targetReportId,
      targetIndicatorKey: input.targetIndicatorKey,
      verdict: input.verdict,
      tlp: input.tlp,
      timestamp: now.toISOString(),
      ...(input.rationale?.trim() ? { rationale: input.rationale.trim() } : {}),
    };

    const envelope = {
      schemaVersion: REPORT_SCHEMA_VERSION,
      messageId: `msg-${crypto.randomUUID()}`,
      senderPeerId: identity.peerId,
      senderPublicKeyB64: identity.publicKeyB64,
      sequenceNumber: database.nextSequenceNumber(identity.peerId),
      timestamp: now.toISOString(),
      payloadHash: computePayloadHash(payload),
    };

    const signature = keyStore.signCanonical(envelope);
    const signed: SignedThreatMessage = { envelope, signature, payload };
    database.saveMessage(signed, true, "local");
    return signed;
  });

  ipcMain.handle("swarmsec:verify-and-store", (_evt, raw) => {
    const { message, transportMode } = VerifyAndStoreSchema.parse(raw) as {
      message: SignedThreatMessage;
      transportMode: LinkMode | "local" | "simulation";
    };

    const structureCheck = validateSignedMessageStructure(message);
    let signatureValid = false;
    if (structureCheck.ok) {
      const derived = derivePeerId(message.envelope.senderPublicKeyB64);
      if (derived === message.envelope.senderPeerId) {
        signatureValid = verifyCanonicalSignature(
          message.envelope.senderPublicKeyB64,
          message.envelope,
          message.signature
        );
      }
    } else {
      logger.warn("Rejected malformed threat message", { reason: structureCheck.reason });
    }

    return database.saveMessage(message, signatureValid, transportMode);
  });

  return {
    server,
    client,
    shutdown: async () => {
      await client.disconnect();
      await server.stop("Application closing");
    },
  };
}
