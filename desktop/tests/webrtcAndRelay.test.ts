import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { TransportEvent } from "@shared/events";
import { derivePeerId } from "@shared/identity";
import { MAX_DIRECT_MESH_PEERS, PROTOCOL_VERSION, type SignalingMessage } from "@shared/protocol";
import {
  formatAsStixPattern,
  TLP_GREEN_MARKING_ID,
  type SignedThreatMessage,
  type StixIndicator,
} from "@shared/reports";
import { HybridLanTransportAdapter } from "@renderer/lib/transportAdapter";
import { IdentityKeyStore } from "../main/keyStore";
import { LanSignalingClient } from "../main/lanClient";
import { createSignedMessage } from "../main/messages";
import { LanSignalingServer } from "../main/signalingServer";

/**
 * Deterministic in-process RTCPeerConnection + RTCDataChannel simulator wired over real
 * encrypted `wss://` SDP/ICE signaling. Strictly lets tests switch between:
 *  - `openDirectChannels = true`: genuine bidirectional DataChannel `onopen` + `onmessage`
 *  - `openDirectChannels = false`: simulates UDP/firewall WebRTC failure triggering relay fallback
 */
class FakeDataChannel {
  readyState: RTCDataChannelState = "connecting";
  onopen: ((ev: Event) => void) | null = null;
  onclose: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  peerChannel: FakeDataChannel | null = null;

  send(data: string): void {
    if (this.readyState !== "open" || !this.peerChannel) return;
    queueMicrotask(() => {
      this.peerChannel?.onmessage?.({ data } as MessageEvent);
    });
  }

  close(): void {
    this.readyState = "closed";
    this.onclose?.(new Event("close"));
  }
}

function makeFakeRtcClass(openDirectChannels: boolean) {
  const pendingOffers = new Map<string, FakePeerConnection>();

  class FakePeerConnection {
    signalingState: RTCSignalingState = "stable";
    connectionState: RTCPeerConnectionState = "new";
    localDescription: RTCSessionDescription | null = null;
    remoteDescription: RTCSessionDescription | null = null;
    onicecandidate: ((ev: RTCPeerConnectionIceEvent) => void) | null = null;
    ondatachannel: ((ev: RTCDataChannelEvent) => void) | null = null;
    onconnectionstatechange: ((ev: Event) => void) | null = null;
    private createdDc: FakeDataChannel | null = null;
    private readonly token = `rtc-${Math.random().toString(36).slice(2, 10)}`;

    createDataChannel(): RTCDataChannel {
      const dc = new FakeDataChannel();
      this.createdDc = dc;
      return dc as unknown as RTCDataChannel;
    }

    async createOffer(): Promise<RTCSessionDescriptionInit> {
      pendingOffers.set(this.token, this);
      return { type: "offer", sdp: `v=0\no=- ${this.token} 1 IN IP4 127.0.0.1\n` };
    }

    async setLocalDescription(desc: RTCSessionDescriptionInit): Promise<void> {
      this.localDescription = desc as RTCSessionDescription;
      this.signalingState = desc.type === "offer" ? "have-local-offer" : "stable";
      if (desc.type === "offer") {
        queueMicrotask(() => {
          this.onicecandidate?.({
            candidate: {
              candidate: "candidate:1 1 UDP 2122260223 192.168.1.10 51000 typ host",
              sdpMid: "0",
              sdpMLineIndex: 0,
            } as RTCIceCandidate,
          } as RTCPeerConnectionIceEvent);
        });
      }
    }

    async setRemoteDescription(desc: RTCSessionDescriptionInit): Promise<void> {
      this.remoteDescription = desc as RTCSessionDescription;
      if (desc.type === "offer") {
        const match = desc.sdp?.match(/o=- (rtc-[^\s]+)/);
        const offerer = match ? pendingOffers.get(match[1]) : undefined;
        if (offerer && openDirectChannels) {
          const answerDc = new FakeDataChannel();
          const offerDc = offerer.createdDc ?? new FakeDataChannel();
          offerDc.peerChannel = answerDc;
          answerDc.peerChannel = offerDc;
          queueMicrotask(() => {
            this.ondatachannel?.({ channel: answerDc as unknown as RTCDataChannel } as RTCDataChannelEvent);
            offerDc.readyState = "open";
            answerDc.readyState = "open";
            offerer.connectionState = "connected";
            this.connectionState = "connected";
            offerDc.onopen?.(new Event("open"));
            answerDc.onopen?.(new Event("open"));
          });
        }
      }
    }

    async createAnswer(): Promise<RTCSessionDescriptionInit> {
      return { type: "answer", sdp: "v=0\no=- ans 1 IN IP4 127.0.0.1\n" };
    }

    async addIceCandidate(): Promise<void> {
      // accepted cleanly
    }

    close(): void {
      this.connectionState = "closed";
      this.createdDc?.close();
    }
  }

  return FakePeerConnection as unknown as typeof RTCPeerConnection;
}

describe("HybridLanTransportAdapter: Direct WebRTC & Encrypted WSS Relay Fallback", () => {
  const originalRtc = globalThis.RTCPeerConnection;
  const tempDirs: string[] = [];
  const servers: LanSignalingServer[] = [];
  const clients: LanSignalingClient[] = [];

  const mkStore = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-rtc-"));
    tempDirs.push(dir);
    return new IdentityKeyStore(dir, { allowInsecurePlaintext: true });
  };

  afterEach(async () => {
    globalThis.RTCPeerConnection = originalRtc;
    for (const c of clients) await c.disconnect();
    clients.length = 0;
    for (const s of servers) await s.stop("cleanup");
    servers.length = 0;
    for (const d of tempDirs) fs.rmSync(d, { recursive: true, force: true });
    tempDirs.length = 0;
  });

  const makeSignedIndicator = (ks: IdentityKeyStore, ip: string): SignedThreatMessage => {
    const now = new Date().toISOString();
    const payload: Omit<StixIndicator, "id"> = {
      spec_version: "2.1",
      type: "indicator",
      created: now,
      modified: now,
      pattern: formatAsStixPattern("ipv4", ip),
      pattern_type: "stix",
      valid_from: now,
      object_marking_refs: [TLP_GREEN_MARKING_ID],
      external_references: [],
    };
    return createSignedMessage(ks, payload, { sequenceNumber: 1, timestamp: now });
  };

  function makeMiniBridge(
    onMsgListeners: Set<(m: SignalingMessage) => void>,
    sendSignalingFn: (m: SignalingMessage) => void,
    stored: SignedThreatMessage[] = []
  ) {
    return {
      listStoredMessages: async () => stored.map((message) => ({ message })),
      onSignalingMessage: (cb: (m: SignalingMessage) => void) => {
        onMsgListeners.add(cb);
        return () => onMsgListeners.delete(cb);
      },
      onSessionState: () => () => {},
      sendSignaling: async (m: SignalingMessage) => sendSignalingFn(m),
    };
  }

  it("establishes a DIRECT WebRTC link only on DataChannel open and sends direct STIX reports", async () => {
    globalThis.RTCPeerConnection = makeFakeRtcClass(true);

    const hostKeys = mkStore();
    const joinerKeys = mkStore();
    const hostListeners = new Set<(m: SignalingMessage) => void>();
    const joinerListeners = new Set<(m: SignalingMessage) => void>();

    const server = new LanSignalingServer({
      onSignalingMessage: (m) => hostListeners.forEach((cb) => cb(m)),
    });
    servers.push(server);

    const earlier = makeSignedIndicator(hostKeys, "203.0.113.43");
    const hostBridge = makeMiniBridge(hostListeners, (m) => server.sendFromHost(m), [earlier]);
    const hostAdapter = new HybridLanTransportAdapter(
      hostBridge as never,
      hostKeys.getSummary().peerId,
      { directConnectTimeoutMs: 250 }
    );
    const hostEvents: TransportEvent[] = [];
    hostAdapter.onEvent((e) => hostEvents.push(e));

    const info = await server.start({
      port: 0,
      inviteTtlMinutes: 30,
      hostPeerId: hostKeys.getSummary().peerId,
      hostPublicKeyB64: hostKeys.getSummary().publicKeyB64,
      bindHost: "127.0.0.1",
    });

    const client = new LanSignalingClient(joinerKeys, {
      onSignalingMessage: (m) => joinerListeners.forEach((cb) => cb(m)),
      onStateChange: () => {},
    });
    clients.push(client);
    const joinerBridge = makeMiniBridge(joinerListeners, (m) => client.send(m));
    const joinerAdapter = new HybridLanTransportAdapter(
      joinerBridge as never,
      joinerKeys.getSummary().peerId,
      { directConnectTimeoutMs: 250 }
    );
    const joinerEvents: TransportEvent[] = [];
    joinerAdapter.onEvent((e) => joinerEvents.push(e));

    await client.connect(`127.0.0.1:${info.port}`, info.inviteCode);
    await new Promise((r) => setTimeout(r, 120));

    expect(
      hostEvents.some((e) => e.type === "link_established" && e.link.mode === "direct")
    ).toBe(true);
    expect(
      joinerEvents.some((e) => e.type === "link_established" && e.link.mode === "direct")
    ).toBe(true);

    // What the host knew before the joiner came arrives over the same link.
    expect(joinerEvents.filter((e) => e.type === "threat_message_received")).toEqual([
      { type: "threat_message_received", message: earlier, mode: "direct" },
    ]);

    const report = makeSignedIndicator(hostKeys, "203.0.113.44");
    const delivery = await hostAdapter.sendThreatMessage(report);
    expect(delivery).toEqual({ sentDirect: 1, sentRelayed: 0 });

    await new Promise((r) => setTimeout(r, 60));
    expect(
      joinerEvents.some(
        (e) =>
          e.type === "threat_message_received" &&
          e.mode === "direct" &&
          e.message.envelope.message_id === report.envelope.message_id
      )
    ).toBe(true);

    await hostAdapter.disconnect();
    await joinerAdapter.disconnect();
  });

  it("falls back honestly to encrypted WSS RELAYED mode when WebRTC fails OR participant count exceeds 8 (including host)", async () => {
    // 1. Simulate UDP firewall blocking DataChannel handshake -> triggers fallback timer
    globalThis.RTCPeerConnection = makeFakeRtcClass(false);

    const hostKeys = mkStore();
    const joinerKeys = mkStore();
    const hostListeners = new Set<(m: SignalingMessage) => void>();
    const joinerListeners = new Set<(m: SignalingMessage) => void>();

    const server = new LanSignalingServer({
      onSignalingMessage: (m) => hostListeners.forEach((cb) => cb(m)),
    });
    servers.push(server);

    const earlier = makeSignedIndicator(hostKeys, "203.0.113.87");
    const hostAdapter = new HybridLanTransportAdapter(
      makeMiniBridge(hostListeners, (m) => server.sendFromHost(m), [earlier]) as never,
      hostKeys.getSummary().peerId,
      { directConnectTimeoutMs: 120 }
    );
    const hostEvents: TransportEvent[] = [];
    hostAdapter.onEvent((e) => hostEvents.push(e));

    const info = await server.start({
      port: 0,
      inviteTtlMinutes: 30,
      hostPeerId: hostKeys.getSummary().peerId,
      hostPublicKeyB64: hostKeys.getSummary().publicKeyB64,
      bindHost: "127.0.0.1",
    });

    const client = new LanSignalingClient(joinerKeys, {
      onSignalingMessage: (m) => joinerListeners.forEach((cb) => cb(m)),
      onStateChange: () => {},
    });
    clients.push(client);
    const joinerAdapter = new HybridLanTransportAdapter(
      makeMiniBridge(joinerListeners, (m) => client.send(m)) as never,
      joinerKeys.getSummary().peerId,
      { directConnectTimeoutMs: 120 }
    );
    const joinerEvents: TransportEvent[] = [];
    joinerAdapter.onEvent((e) => joinerEvents.push(e));

    await client.connect(`127.0.0.1:${info.port}`, info.inviteCode);
    await new Promise((r) => setTimeout(r, 220));

    // Must emit RELAYED (never fake DIRECT)
    expect(
      hostEvents.some((e) => e.type === "link_established" && e.link.mode === "relayed")
    ).toBe(true);
    expect(hostEvents.some((e) => e.type === "link_established" && e.link.mode === "direct")).toBe(
      false
    );

    // What the host knew before the joiner came arrives over the same link.
    expect(joinerEvents.filter((e) => e.type === "threat_message_received")).toEqual([
      { type: "threat_message_received", message: earlier, mode: "relayed" },
    ]);

    const report = makeSignedIndicator(hostKeys, "203.0.113.88");
    const delivery = await hostAdapter.sendThreatMessage(report);
    expect(delivery).toEqual({ sentDirect: 0, sentRelayed: 1 });

    await new Promise((r) => setTimeout(r, 80));
    expect(
      joinerEvents.some(
        (e) =>
          e.type === "threat_message_received" &&
          e.mode === "relayed" &&
          e.message.envelope.message_id === report.envelope.message_id
      )
    ).toBe(true);

    // 2. Verify host-inclusive MAX_DIRECT_MESH_PEERS (8): a 9-participant roster (1 host + 8 peers)
    // skips WebRTC immediately even when RTCPeerConnection WOULD succeed!
    globalThis.RTCPeerConnection = makeFakeRtcClass(true);
    const capListeners = new Set<(m: SignalingMessage) => void>();
    const localId = derivePeerId("K".repeat(44));
    const capAdapter = new HybridLanTransportAdapter(
      makeMiniBridge(capListeners, () => {}) as never,
      localId,
      { directConnectTimeoutMs: 120 }
    );
    const capEvents: TransportEvent[] = [];
    capAdapter.onEvent((e) => capEvents.push(e));

    const ninePeers = Array.from({ length: MAX_DIRECT_MESH_PEERS + 1 }, (_, idx) => ({
      peerId: idx === 0 ? localId : `peer-0000000000000000000000000000000${idx}`,
      publicKeyB64: "K".repeat(44),
      role: (idx === 0 ? "host" : "peer") as "host" | "peer",
      joinedAt: new Date().toISOString(),
      lastSeenAt: new Date().toISOString(),
    }));
    const rosterMsg: SignalingMessage = {
      v: PROTOCOL_VERSION,
      type: "auth_ok",
      sessionId: "sess-cap-check",
      hostPeerId: localId,
      peers: ninePeers,
      maxDirectMeshPeers: MAX_DIRECT_MESH_PEERS,
    };
    capListeners.forEach((cb) => cb(rosterMsg));
    await new Promise((r) => setTimeout(r, 30));

    expect(capEvents.some((e) => e.type === "link_established" && e.link.mode === "direct")).toBe(
      false
    );
    expect(capEvents.filter((e) => e.type === "link_established" && e.link.mode === "relayed").length).toBe(
      MAX_DIRECT_MESH_PEERS
    );

    await capAdapter.disconnect();
    await hostAdapter.disconnect();
    await joinerAdapter.disconnect();
  });

  it("passes configured STUN/TURN iceServers to RTCPeerConnection in Internet mode while keeping [] in LAN mode", async () => {
    const observedConfigs: RTCConfiguration[] = [];
    const BaseRtc = makeFakeRtcClass(true);
    class RecordingRtc extends (BaseRtc as unknown as new (cfg?: RTCConfiguration) => RTCPeerConnection) {
      constructor(cfg?: RTCConfiguration) {
        super(cfg);
        observedConfigs.push(cfg ?? {});
      }
    }
    globalThis.RTCPeerConnection = RecordingRtc as unknown as typeof RTCPeerConnection;

    const listeners = new Set<(m: SignalingMessage) => void>();
    const localId = "peer-aaaaaaaaaaaa00000000000000000000";
    const remoteId = "peer-bbbbbbbbbbbb00000000000000000000";

    const lanAdapter = new HybridLanTransportAdapter(
      makeMiniBridge(listeners, () => {}) as never,
      localId
    );
    listeners.forEach((cb) =>
      cb({
        v: PROTOCOL_VERSION,
        type: "auth_ok",
        sessionId: "sess-lan",
        hostPeerId: localId,
        peers: [
          {
            peerId: localId,
            publicKeyB64: "A".repeat(44),
            role: "host",
            joinedAt: new Date().toISOString(),
            lastSeenAt: new Date().toISOString(),
          },
          {
            peerId: remoteId,
            publicKeyB64: "B".repeat(44),
            role: "peer",
            joinedAt: new Date().toISOString(),
            lastSeenAt: new Date().toISOString(),
          },
        ],
        maxDirectMeshPeers: MAX_DIRECT_MESH_PEERS,
      })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(observedConfigs[0]?.iceServers).toEqual([]);
    await lanAdapter.disconnect();

    observedConfigs.length = 0;
    const netListeners = new Set<(m: SignalingMessage) => void>();
    const stunList: RTCIceServer[] = [{ urls: "stun:stun.cloudflare.com:3478" }];
    const netAdapter = new HybridLanTransportAdapter(
      makeMiniBridge(netListeners, () => {}) as never,
      localId,
      { getIceServers: () => stunList }
    );
    netListeners.forEach((cb) =>
      cb({
        v: PROTOCOL_VERSION,
        type: "auth_ok",
        sessionId: "sess-net",
        hostPeerId: localId,
        peers: [
          {
            peerId: localId,
            publicKeyB64: "A".repeat(44),
            role: "host",
            joinedAt: new Date().toISOString(),
            lastSeenAt: new Date().toISOString(),
          },
          {
            peerId: remoteId,
            publicKeyB64: "B".repeat(44),
            role: "peer",
            joinedAt: new Date().toISOString(),
            lastSeenAt: new Date().toISOString(),
          },
        ],
        maxDirectMeshPeers: MAX_DIRECT_MESH_PEERS,
      })
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(observedConfigs[0]?.iceServers).toEqual(stunList);
    await netAdapter.disconnect();
  });
});
