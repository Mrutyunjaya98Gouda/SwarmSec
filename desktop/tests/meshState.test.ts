import { describe, expect, it } from "vitest";
import {
  applyTransportEvent,
  canonicalLinkId,
  computeTopologyMode,
  INITIAL_MESH_STATE,
  type MeshState,
} from "@renderer/lib/meshState";

describe("Mesh peer join/leave and honest link state machine", () => {
  const peerA = {
    peerId: "peer-aaaaaaaaaaaa00000000000000000000",
    publicKeyB64: "A".repeat(44),
    role: "host" as const,
    joinedAt: new Date().toISOString(),
    lastSeenAt: new Date().toISOString(),
  };
  const peerB = {
    peerId: "peer-bbbbbbbbbbbb00000000000000000000",
    publicKeyB64: "B".repeat(44),
    role: "peer" as const,
    joinedAt: new Date().toISOString(),
    lastSeenAt: new Date().toISOString(),
  };

  it("adds peers, tracks join pulse, upgrades relayed links to direct, and cleans up on leave", () => {
    let state: MeshState = { ...INITIAL_MESH_STATE, localPeerId: peerA.peerId };
    state = applyTransportEvent(state, { type: "peer_connected", peer: peerA });
    state = applyTransportEvent(state, { type: "peer_connected", peer: peerB });

    expect(Object.keys(state.peers)).toHaveLength(2);
    expect(state.recentlyJoined[peerB.peerId]).toBeDefined();
    expect(computeTopologyMode(state.links)).toBe("none");

    // Establish relayed link first
    const relayedId = canonicalLinkId(peerA.peerId, peerB.peerId, "relayed");
    state = applyTransportEvent(state, {
      type: "link_established",
      link: {
        id: relayedId,
        sourcePeerId: peerA.peerId,
        targetPeerId: peerB.peerId,
        mode: "relayed",
        establishedAt: new Date().toISOString(),
      },
    });
    expect(computeTopologyMode(state.links)).toBe("relay");

    // Upgrade to direct WebRTC link — replaces relayed edge between the same pair
    const directId = canonicalLinkId(peerA.peerId, peerB.peerId, "direct");
    state = applyTransportEvent(state, {
      type: "link_established",
      link: {
        id: directId,
        sourcePeerId: peerA.peerId,
        targetPeerId: peerB.peerId,
        mode: "direct",
        establishedAt: new Date().toISOString(),
      },
    });
    expect(Object.keys(state.links)).toHaveLength(1);
    expect(computeTopologyMode(state.links)).toBe("direct");

    // Peer B disconnects -> peer and its links are removed cleanly
    state = applyTransportEvent(state, {
      type: "peer_disconnected",
      peerId: peerB.peerId,
      reason: "graceful",
    });
    expect(Object.keys(state.peers)).toEqual([peerA.peerId]);
    expect(Object.keys(state.links)).toHaveLength(0);
    expect(state.events[0]?.kind).toBe("peer_left");
  });

  it("ignores link_established for unauthenticated peers", () => {
    const state = applyTransportEvent(INITIAL_MESH_STATE, {
      type: "link_established",
      link: {
        id: "direct:fake",
        sourcePeerId: peerA.peerId,
        targetPeerId: peerB.peerId,
        mode: "direct",
        establishedAt: new Date().toISOString(),
      },
    });
    expect(Object.keys(state.links)).toHaveLength(0);
  });
});
