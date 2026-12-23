/**
 * Typed transport adapter interface, connection lifecycle state, and IPC bridge contract.
 *
 * Networking details are isolated behind TransportAdapter so UI components only
 * consume verified, typed state transitions.
 */

import type { KeystoreStatus, LocalIdentitySummary } from "./identity";
import type { PeerRole, SessionPeer, SignalingMessage } from "./protocol";
import type { LocalRegistrarRecord, PeerRegistrarStatus } from "./registrar";
import type {
  CreateOpinionInput,
  CreateReportInput,
  CreateSightingInput,
  SignedThreatMessage,
} from "./reports";
import type { TrustThresholds } from "./trust";

export type ConnectionState =
  | "idle"
  | "hosting"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "disconnected"
  | "error";

export type TopologyMode = "none" | "direct" | "hybrid" | "relay";
export type LinkMode = "direct" | "relayed";
export type SessionMode = "real" | "simulation";
export type ConnectionTransport = "internet" | "lan";

export interface IceServerConfig {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export interface PeerLink {
  id: string;
  sourcePeerId: string;
  targetPeerId: string;
  mode: LinkMode;
  establishedAt: string;
}

export interface ActivityEvent {
  id: string;
  timestamp: string;
  kind:
    | "session_started"
    | "session_stopped"
    | "peer_joined"
    | "peer_left"
    | "link_established"
    | "link_closed"
    | "report_shared"
    | "report_received"
    | "opinion_received"
    | "connection_changed"
    | "warning"
    | "error";
  message: string;
  peerId?: string;
}

export interface HostSessionInfo {
  transport: ConnectionTransport;
  sessionId: string;
  port: number;
  lanAddresses: string[];
  roomId?: string;
  relayUrl?: string;
  inviteCode: string;
  inviteExpiresAt: string;
  hostPeerId: string;
  tlsFingerprint: string;
  transportSecurity: "wss-tls-pinned" | "wss-relay-e2ee";
}

export interface StartHostParams {
  transport?: ConnectionTransport;
  port?: number;
  relayUrl?: string;
  inviteTtlMinutes: number;
}

export interface JoinSessionParams {
  transport?: ConnectionTransport;
  hostAddress?: string;
  relayUrl?: string;
  inviteCode: string;
}

export interface AppSettings {
  defaultPort: number;
  inviteTtlMinutes: number;
  retentionDays: number;
  thresholds: TrustThresholds;
  defaultTransport: ConnectionTransport;
  internetRelayUrl: string;
  enableStun: boolean;
  iceServers: IceServerConfig[];
  registrarUrl: string;
  requireRegistrarCredential: boolean;
  /** Addresses, networks and domains of the user's organization. Reports about them get a warning. */
  ownAddresses: string[];
}

export interface StoredThreatRecord {
  message: SignedThreatMessage;
  /** False if the sender's registrar status excludes the message from the ranking. */
  counts: boolean;
  receivedAt: string;
  transportMode: LinkMode | "local" | "simulation";
  registrarStatus?: PeerRegistrarStatus;
}

export type ReceivedMessageResult = { stored: true } | { stored: false; reason: string };

export interface DatabaseStatus {
  dbPath: string;
  schemaVersion: number;
  reportCount: number;
  sightingCount: number;
  opinionCount: number;
  recoveredFromCorruption: boolean;
}

export type TransportEvent =
  | { type: "connection_state_changed"; state: ConnectionState; detail?: string }
  | { type: "peer_discovered"; peer: SessionPeer }
  | { type: "peer_connected"; peer: SessionPeer }
  | { type: "peer_disconnected"; peerId: string; reason: string }
  | { type: "link_established"; link: PeerLink }
  | { type: "link_closed"; linkId: string }
  | { type: "threat_message_received"; message: SignedThreatMessage; mode: LinkMode };

export interface TransportAdapter {
  readonly mode: SessionMode;
  onEvent(listener: (event: TransportEvent) => void): () => void;
  sendThreatMessage(message: SignedThreatMessage): Promise<{ sentDirect: number; sentRelayed: number }>;
  disconnect(): Promise<void>;
}

/**
 * Narrow, typed Preload Bridge API exposed via contextBridge.exposeInMainWorld("swarmsec").
 * Private keys and raw sockets NEVER cross this boundary.
 */
export interface SwarmSecBridgeAPI {
  getKeystoreStatus(): Promise<KeystoreStatus>;
  getIdentity(): Promise<LocalIdentitySummary>;
  rotateIdentity(): Promise<LocalIdentitySummary>;
  getSettings(): Promise<AppSettings>;
  updateSettings(patch: Partial<AppSettings>): Promise<AppSettings>;
  getDatabaseStatus(): Promise<DatabaseStatus>;
  listStoredMessages(): Promise<StoredThreatRecord[]>;
  wipeLocalData(options: { rotateKeys?: boolean }): Promise<DatabaseStatus>;

  // Host & Join session controls (Internet Relay + Local LAN)
  startHost(options: StartHostParams): Promise<HostSessionInfo>;
  rotateInvite(options: { inviteTtlMinutes: number }): Promise<{ inviteCode: string; inviteExpiresAt: string }>;
  revokeInvite(): Promise<{ revoked: true }>;
  stopHost(): Promise<void>;
  joinSession(params: JoinSessionParams): Promise<{ sessionId: string; hostPeerId: string; peers: SessionPeer[]; maxDirectMeshPeers: number }>;
  leaveSession(): Promise<void>;
  reconnectSession(): Promise<{ sessionId: string; hostPeerId: string; peers: SessionPeer[]; maxDirectMeshPeers: number }>;

  // Signaling pass-through for renderer WebRTC RTCPeerConnection negotiation
  sendSignaling(message: SignalingMessage): Promise<void>;
  onSignalingMessage(listener: (message: SignalingMessage) => void): () => void;
  onSessionState(listener: (payload: { state: ConnectionState; detail?: string; role?: PeerRole }) => void): () => void;

  // Cryptographic signing & verification (private key stays strictly in Main Process)
  createSignedReport(input: CreateReportInput): Promise<SignedThreatMessage>;
  createSignedSighting(input: CreateSightingInput): Promise<SignedThreatMessage>;
  createSignedOpinion(input: CreateOpinionInput): Promise<SignedThreatMessage>;
  verifyAndStoreMessage(
    message: SignedThreatMessage,
    transportMode: LinkMode | "local" | "simulation"
  ): Promise<ReceivedMessageResult>;
  /** Called when the registrar changed which stored messages count. */
  onStoreChanged(listener: () => void): () => void;

  // Centralized Python Registrar integration (2-of-3 Ed25519 credentials & revocation checks)
  getRegistrarStatus(): Promise<LocalRegistrarRecord | null>;
  registerWithRegistrar(params: {
    registrarUrl: string;
    orgId: string;
    enrolmentSecret?: string;
    expectedFingerprints?: string[];
  }): Promise<LocalRegistrarRecord>;
  refreshRegistrarStatus(): Promise<LocalRegistrarRecord | null>;
  clearRegistrarCredential(): Promise<void>;
}
