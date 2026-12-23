/**
 * Hybrid LAN Transport Adapter (Direct WebRTC RTCDataChannel + Honest Host WS Relay).
 *
 * Architecture:
 * - Signaling (peer discovery + WebRTC SDP/ICE) flows over the Host's authenticated WebSocket.
 * - For up to MAX_DIRECT_MESH_PEERS (8), peers establish direct DTLS-encrypted
 *   WebRTC data channels using LAN host ICE candidates (iceServers: []).
 * - A "direct" link is emitted ONLY when `dataChannel.readyState === "open"`.
 * - If WebRTC cannot open within DIRECT_CONNECT_TIMEOUT_MS (or peer count exceeds 8),
 *   the adapter falls back honestly to Host-Relayed WebSocket transport and emits
 *   a "relayed" link connected through the Host node — never depicting a relay as direct.
 */

import type {
  LinkMode,
  PeerLink,
  SwarmSecBridgeAPI,
  TransportAdapter,
  TransportEvent,
} from "@shared/events";
import {
  DirectChannelMessageSchema,
  type DirectChannelMessage,
  MAX_DIRECT_MESH_PEERS,
  PROTOCOL_VERSION,
  type SessionPeer,
  type SignalingMessage,
} from "@shared/protocol";
import { REPORT_SCHEMA_VERSION, type SignedThreatMessage } from "@shared/reports";
import { HistorySync } from "./historySync";
import { canonicalLinkId } from "./meshState";

const DIRECT_CONNECT_TIMEOUT_MS = 4_500;

const logHistoryError = (error: unknown) => console.warn("History exchange failed", error);

type WithoutVersion<T> = T extends unknown ? Omit<T, "v"> : never;

interface PeerRtcEntry {
  pc: RTCPeerConnection;
  dc: RTCDataChannel | null;
  fallbackTimer: ReturnType<typeof setTimeout> | null;
  directOpen: boolean;
}

export class HybridLanTransportAdapter implements TransportAdapter {
  public readonly mode = "real" as const;

  private readonly bridge: SwarmSecBridgeAPI;
  private readonly localPeerId: string;
  private readonly directConnectTimeoutMs: number;
  private readonly getIceServers: () => RTCIceServer[];
  private hostPeerId: string | null = null;
  private knownPeers = new Map<string, SessionPeer>();
  private rtcPeers = new Map<string, PeerRtcEntry>();
  private relayedPeers = new Set<string>();
  private listeners = new Set<(event: TransportEvent) => void>();
  private readonly history: HistorySync;
  private unsubSignaling: (() => void) | null = null;
  private unsubState: (() => void) | null = null;

  constructor(
    bridge: SwarmSecBridgeAPI,
    localPeerId: string,
    options: {
      directConnectTimeoutMs?: number;
      getIceServers?: () => RTCIceServer[];
    } = {}
  ) {
    this.bridge = bridge;
    this.localPeerId = localPeerId;
    this.directConnectTimeoutMs = options.directConnectTimeoutMs ?? DIRECT_CONNECT_TIMEOUT_MS;
    this.getIceServers = options.getIceServers ?? (() => []);

    this.history = new HistorySync({
      load: async () => {
        const stored = await this.bridge.listStoredMessages();
        // Other peers refuse messages in an older format.
        return stored
          .map((record) => record.message)
          .filter((message) => message.envelope.schema_version === REPORT_SCHEMA_VERSION);
      },
      onError: logHistoryError,
      send: async (peerId, message) => {
        await this.sendTo(peerId, message);
      },
    });

    this.unsubSignaling = this.bridge.onSignalingMessage((msg) => {
      void this.handleSignaling(msg);
    });
    this.unsubState = this.bridge.onSessionState(({ state, detail }) => {
      if (state === "disconnected" || state === "idle" || state === "reconnecting") {
        this.teardownAllLinks();
      }
      this.emit({ type: "connection_state_changed", state, detail });
    });
  }

  public onEvent(listener: (event: TransportEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(event: TransportEvent): void {
    for (const listener of this.listeners) {
      listener(event);
    }
  }

  private async handleSignaling(msg: SignalingMessage): Promise<void> {
    switch (msg.type) {
      case "auth_ok": {
        this.teardownAllLinks();
        this.hostPeerId = msg.hostPeerId;
        for (const peer of msg.peers) {
          this.knownPeers.set(peer.peerId, peer);
          this.emit({ type: "peer_connected", peer });
        }
        // Negotiate direct WebRTC links with every other peer
        for (const peer of msg.peers) {
          if (peer.peerId !== this.localPeerId) {
            this.initiatePeerConnection(peer.peerId);
          }
        }
        break;
      }

      case "peer_joined": {
        this.knownPeers.set(msg.peer.peerId, msg.peer);
        this.emit({ type: "peer_connected", peer: msg.peer });
        if (msg.peer.peerId !== this.localPeerId) {
          this.initiatePeerConnection(msg.peer.peerId);
        }
        break;
      }

      case "peer_left": {
        this.knownPeers.delete(msg.peerId);
        this.closePeerConnection(msg.peerId);
        this.emit({
          type: "peer_disconnected",
          peerId: msg.peerId,
          reason: msg.reason,
        });
        break;
      }

      case "rtc_offer": {
        if (msg.toPeerId !== this.localPeerId) return;
        await this.handleRemoteOffer(msg.fromPeerId, msg.sdp);
        break;
      }

      case "rtc_answer": {
        if (msg.toPeerId !== this.localPeerId) return;
        const entry = this.rtcPeers.get(msg.fromPeerId);
        if (entry && entry.pc.signalingState === "have-local-offer") {
          try {
            await entry.pc.setRemoteDescription({ type: "answer", sdp: msg.sdp });
          } catch {
            this.activateRelayFallback(msg.fromPeerId);
          }
        }
        break;
      }

      case "rtc_ice": {
        if (msg.toPeerId !== this.localPeerId) return;
        const entry = this.rtcPeers.get(msg.fromPeerId);
        if (entry && msg.candidate) {
          try {
            await entry.pc.addIceCandidate({
              candidate: msg.candidate,
              sdpMid: msg.sdpMid ?? null,
              sdpMLineIndex: msg.sdpMLineIndex ?? null,
            });
          } catch {
            // ignore late or unsupported candidate
          }
        }
        break;
      }

      case "relay_threat_message": {
        this.emit({
          type: "threat_message_received",
          message: msg.message,
          mode: "relayed",
        });
        break;
      }

      case "history_ids":
      case "history_batch": {
        if (msg.toPeerId === this.localPeerId) this.handleHistory(msg.fromPeerId, msg, "relayed");
        break;
      }

      case "host_shutdown": {
        this.teardownAllLinks();
        this.emit({
          type: "connection_state_changed",
          state: "disconnected",
          detail: msg.reason || "Host closed the session",
        });
        break;
      }
    }
  }

  private initiatePeerConnection(remotePeerId: string): void {
    // Respect full-mesh cap: above 8 peers, use honest host relay
    if (this.knownPeers.size > MAX_DIRECT_MESH_PEERS || typeof RTCPeerConnection === "undefined") {
      this.activateRelayFallback(remotePeerId);
      return;
    }

    if (this.rtcPeers.has(remotePeerId)) return;

    // Deterministic initiator (lexicographically smaller peerId creates offer)
    const isInitiator = this.localPeerId < remotePeerId;
    const entry = this.createRtcEntry(remotePeerId);

    entry.fallbackTimer = setTimeout(() => {
      if (!entry.directOpen) {
        this.activateRelayFallback(remotePeerId);
      }
    }, this.directConnectTimeoutMs);

    if (isInitiator) {
      const dc = entry.pc.createDataChannel("swarmsec-data", { ordered: true });
      this.bindDataChannel(remotePeerId, entry, dc);
      void entry.pc
        .createOffer()
        .then((offer) => entry.pc.setLocalDescription(offer))
        .then(() => {
          const sdp = entry.pc.localDescription?.sdp;
          if (sdp) {
            return this.bridge.sendSignaling({
              v: PROTOCOL_VERSION,
              type: "rtc_offer",
              fromPeerId: this.localPeerId,
              toPeerId: remotePeerId,
              sdp,
            });
          }
        })
        .catch(() => this.activateRelayFallback(remotePeerId));
    }
  }

  private async handleRemoteOffer(remotePeerId: string, sdp: string): Promise<void> {
    if (typeof RTCPeerConnection === "undefined") {
      this.activateRelayFallback(remotePeerId);
      return;
    }
    const entry = this.rtcPeers.get(remotePeerId) ?? this.createRtcEntry(remotePeerId);
    try {
      await entry.pc.setRemoteDescription({ type: "offer", sdp });
      const answer = await entry.pc.createAnswer();
      await entry.pc.setLocalDescription(answer);
      const answerSdp = entry.pc.localDescription?.sdp;
      if (answerSdp) {
        await this.bridge.sendSignaling({
          v: PROTOCOL_VERSION,
          type: "rtc_answer",
          fromPeerId: this.localPeerId,
          toPeerId: remotePeerId,
          sdp: answerSdp,
        });
      }
    } catch {
      this.activateRelayFallback(remotePeerId);
    }
  }

  private createRtcEntry(remotePeerId: string): PeerRtcEntry {
    // Pure LAN mode supplies iceServers: []; Internet mode supplies configured STUN/TURN servers
    const iceServers = this.getIceServers();
    const pc = new RTCPeerConnection({ iceServers });
    const entry: PeerRtcEntry = {
      pc,
      dc: null,
      fallbackTimer: null,
      directOpen: false,
    };
    this.rtcPeers.set(remotePeerId, entry);

    pc.onicecandidate = (evt) => {
      if (evt.candidate?.candidate) {
        void this.bridge.sendSignaling({
          v: PROTOCOL_VERSION,
          type: "rtc_ice",
          fromPeerId: this.localPeerId,
          toPeerId: remotePeerId,
          candidate: evt.candidate.candidate,
          sdpMid: evt.candidate.sdpMid,
          sdpMLineIndex: evt.candidate.sdpMLineIndex,
        });
      }
    };

    pc.ondatachannel = (evt) => {
      this.bindDataChannel(remotePeerId, entry, evt.channel);
    };

    pc.onconnectionstatechange = () => {
      if (pc.connectionState === "failed" || pc.connectionState === "disconnected") {
        if (entry.directOpen) {
          entry.directOpen = false;
          this.emit({
            type: "link_closed",
            linkId: canonicalLinkId(this.localPeerId, remotePeerId, "direct"),
          });
        }
        if (this.knownPeers.has(remotePeerId)) {
          this.activateRelayFallback(remotePeerId);
        }
      }
    };

    return entry;
  }

  private bindDataChannel(
    remotePeerId: string,
    entry: PeerRtcEntry,
    dc: RTCDataChannel
  ): void {
    entry.dc = dc;

    dc.onopen = () => {
      if (entry.fallbackTimer) {
        clearTimeout(entry.fallbackTimer);
        entry.fallbackTimer = null;
      }
      entry.directOpen = true;
      this.relayedPeers.delete(remotePeerId);

      const link: PeerLink = {
        id: canonicalLinkId(this.localPeerId, remotePeerId, "direct"),
        sourcePeerId: this.localPeerId,
        targetPeerId: remotePeerId,
        mode: "direct",
        establishedAt: new Date().toISOString(),
      };
      this.emit({ type: "link_established", link });
      this.history.connected(remotePeerId);
    };

    dc.onclose = () => {
      if (entry.directOpen) {
        entry.directOpen = false;
        this.emit({
          type: "link_closed",
          linkId: canonicalLinkId(this.localPeerId, remotePeerId, "direct"),
        });
      }
    };

    dc.onmessage = (evt) => {
      try {
        const raw = typeof evt.data === "string" ? JSON.parse(evt.data) : null;
        const parsed = DirectChannelMessageSchema.safeParse(raw);
        if (!parsed.success) return;
        if (parsed.data.type === "threat_message") {
          this.emit({
            type: "threat_message_received",
            message: parsed.data.message,
            mode: "direct",
          });
        } else if (parsed.data.type === "history_ids" || parsed.data.type === "history_batch") {
          this.handleHistory(remotePeerId, parsed.data, "direct");
        }
      } catch {
        // ignore malformed data channel payload
      }
    };
  }

  private activateRelayFallback(remotePeerId: string): void {
    if (!this.knownPeers.has(remotePeerId) || !this.hostPeerId) return;
    this.relayedPeers.add(remotePeerId);
    this.history.connected(remotePeerId);

    // Honestly depict relayed connections as flowing to/from the Host node
    const sourcePeerId =
      this.localPeerId === this.hostPeerId ? this.hostPeerId : this.localPeerId;
    const targetPeerId =
      this.localPeerId === this.hostPeerId ? remotePeerId : this.hostPeerId;

    if (sourcePeerId === targetPeerId) return;

    const link: PeerLink = {
      id: canonicalLinkId(sourcePeerId, targetPeerId, "relayed"),
      sourcePeerId,
      targetPeerId,
      mode: "relayed",
      establishedAt: new Date().toISOString(),
    };
    this.emit({ type: "link_established", link });
  }

  private handleHistory(
    peerId: string,
    msg: Extract<DirectChannelMessage, { type: "history_ids" | "history_batch" }>,
    mode: LinkMode
  ): void {
    if (msg.type === "history_ids") {
      // The other side may decide earlier than we do that the host has to pass on the messages.
      if (this.knownPeers.has(peerId)) this.history.connected(peerId);
      this.history.onIds(peerId, msg).catch(logHistoryError);
      return;
    }
    for (const message of msg.messages) {
      this.emit({ type: "threat_message_received", message, mode });
    }
    this.history.onBatch(peerId, msg.done);
  }

  /** Sends over the direct link if there is one, and through the host otherwise. */
  private async sendTo(
    peerId: string,
    message: WithoutVersion<Exclude<DirectChannelMessage, { type: "dc_ping" | "dc_pong" }>>
  ): Promise<LinkMode> {
    const entry = this.rtcPeers.get(peerId);
    if (entry?.directOpen && entry.dc?.readyState === "open") {
      entry.dc.send(JSON.stringify({ v: PROTOCOL_VERSION, ...message }));
      return "direct";
    }
    const route = { v: PROTOCOL_VERSION, fromPeerId: this.localPeerId, toPeerId: peerId } as const;
    await this.bridge.sendSignaling(
      message.type === "threat_message"
        ? { ...route, type: "relay_threat_message", message: message.message }
        : { ...route, ...message }
    );
    return "relayed";
  }

  private closePeerConnection(remotePeerId: string): void {
    const entry = this.rtcPeers.get(remotePeerId);
    if (entry) {
      if (entry.fallbackTimer) clearTimeout(entry.fallbackTimer);
      try {
        entry.dc?.close();
        entry.pc.close();
      } catch {
        // ignore
      }
      this.rtcPeers.delete(remotePeerId);
    }
    this.relayedPeers.delete(remotePeerId);
    this.history.disconnected(remotePeerId);
  }

  private teardownAllLinks(): void {
    for (const peerId of [...this.rtcPeers.keys(), ...this.relayedPeers]) {
      this.closePeerConnection(peerId);
    }
    this.relayedPeers.clear();
    this.knownPeers.clear();
  }

  public async sendThreatMessage(
    message: SignedThreatMessage
  ): Promise<{ sentDirect: number; sentRelayed: number }> {
    let sentDirect = 0;
    let sentRelayed = 0;
    for (const remotePeerId of this.knownPeers.keys()) {
      if (remotePeerId === this.localPeerId) continue;
      const mode = await this.sendTo(remotePeerId, { type: "threat_message", message });
      if (mode === "direct") sentDirect += 1;
      else sentRelayed += 1;
    }

    return { sentDirect, sentRelayed };
  }

  public async disconnect(): Promise<void> {
    this.teardownAllLinks();
    this.unsubSignaling?.();
    this.unsubState?.();
    this.listeners.clear();
  }
}
