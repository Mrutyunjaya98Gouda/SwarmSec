/**
 * Pure, deterministic Mesh & Session State Machine.
 *
 * Driven strictly by verified transport events — never fabricates peers, links,
 * or connection states. Computes honest TopologyMode from actually established links.
 */

import type {
  ActivityEvent,
  ConnectionState,
  PeerLink,
  SessionMode,
  TopologyMode,
  TransportEvent,
} from "@shared/events";
import type { SessionPeer } from "@shared/protocol";

export interface MeshState {
  sessionMode: SessionMode;
  connectionState: ConnectionState;
  connectionDetail: string;
  sessionId: string | null;
  hostPeerId: string | null;
  localPeerId: string | null;
  peers: Record<string, SessionPeer>;
  links: Record<string, PeerLink>;
  recentlyJoined: Record<string, number>; // peerId -> epoch ms for brief pulse
  events: ActivityEvent[];
}

export const INITIAL_MESH_STATE: MeshState = {
  sessionMode: "real",
  connectionState: "idle",
  connectionDetail: "Not connected to a LAN session",
  sessionId: null,
  hostPeerId: null,
  localPeerId: null,
  peers: {},
  links: {},
  recentlyJoined: {},
  events: [],
};

const MAX_EVENTS = 150;

function makeEvent(
  kind: ActivityEvent["kind"],
  message: string,
  peerId?: string
): ActivityEvent {
  return {
    id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
    kind,
    message,
    ...(peerId ? { peerId } : {}),
  };
}

export function computeTopologyMode(links: Record<string, PeerLink>): TopologyMode {
  const values = Object.values(links);
  if (values.length === 0) return "none";
  let hasDirect = false;
  let hasRelayed = false;
  for (const link of values) {
    if (link.mode === "direct") hasDirect = true;
    if (link.mode === "relayed") hasRelayed = true;
  }
  if (hasDirect && hasRelayed) return "hybrid";
  if (hasDirect) return "direct";
  return "relay";
}

export function canonicalLinkId(a: string, b: string, mode: PeerLink["mode"]): string {
  const [first, second] = a < b ? [a, b] : [b, a];
  return `${mode}:${first}<->${second}`;
}

export function applyTransportEvent(state: MeshState, event: TransportEvent): MeshState {
  const appendEvent = (entry: ActivityEvent): ActivityEvent[] =>
    [entry, ...state.events].slice(0, MAX_EVENTS);

  switch (event.type) {
    case "connection_state_changed": {
      const clearSession =
        event.state === "idle" ||
        event.state === "disconnected" ||
        event.state === "reconnecting";
      return {
        ...state,
        connectionState: event.state,
        connectionDetail: event.detail ?? event.state,
        ...(clearSession ? { peers: {}, links: {}, recentlyJoined: {} } : {}),
        events: appendEvent(
          makeEvent(
            event.state === "error" ? "error" : "connection_changed",
            event.detail ? `Connection ${event.state}: ${event.detail}` : `Connection ${event.state}`
          )
        ),
      };
    }

    case "peer_discovered":
    case "peer_connected": {
      const existed = Boolean(state.peers[event.peer.peerId]);
      const nextPeers = {
        ...state.peers,
        [event.peer.peerId]: event.peer,
      };
      const isSelf = event.peer.peerId === state.localPeerId;
      const nextRecentlyJoined =
        !existed && !isSelf
          ? { ...state.recentlyJoined, [event.peer.peerId]: Date.now() }
          : state.recentlyJoined;

      return {
        ...state,
        peers: nextPeers,
        recentlyJoined: nextRecentlyJoined,
        events: existed
          ? state.events
          : appendEvent(
              makeEvent(
                "peer_joined",
                `Peer ${event.peer.peerId} (${event.peer.role}) joined and authenticated`,
                event.peer.peerId
              )
            ),
      };
    }

    case "peer_disconnected": {
      if (!state.peers[event.peerId]) return state;
      const nextPeers = { ...state.peers };
      delete nextPeers[event.peerId];

      const nextLinks: Record<string, PeerLink> = {};
      for (const [id, link] of Object.entries(state.links)) {
        if (link.sourcePeerId !== event.peerId && link.targetPeerId !== event.peerId) {
          nextLinks[id] = link;
        }
      }

      const nextPulse = { ...state.recentlyJoined };
      delete nextPulse[event.peerId];

      return {
        ...state,
        peers: nextPeers,
        links: nextLinks,
        recentlyJoined: nextPulse,
        events: appendEvent(
          makeEvent(
            "peer_left",
            `Peer ${event.peerId} departed (${event.reason})`,
            event.peerId
          )
        ),
      };
    }

    case "link_established": {
      // Never draw a link for unauthenticated/missing peers
      if (!state.peers[event.link.sourcePeerId] || !state.peers[event.link.targetPeerId]) {
        return state;
      }
      const nextLinks = { ...state.links };
      // If upgrading to direct link between two peers, replace any relayed link between the same pair
      if (event.link.mode === "direct") {
        const oldRelayedId = canonicalLinkId(
          event.link.sourcePeerId,
          event.link.targetPeerId,
          "relayed"
        );
        delete nextLinks[oldRelayedId];
      }
      const existed = Boolean(nextLinks[event.link.id]);
      nextLinks[event.link.id] = event.link;

      return {
        ...state,
        links: nextLinks,
        events: existed
          ? state.events
          : appendEvent(
              makeEvent(
                "link_established",
                `${event.link.mode === "direct" ? "Direct WebRTC" : "Relayed LAN"} link established: ${event.link.sourcePeerId} ↔ ${event.link.targetPeerId}`
              )
            ),
      };
    }

    case "link_closed": {
      const existing = state.links[event.linkId];
      if (!existing) return state;
      const nextLinks = { ...state.links };
      delete nextLinks[event.linkId];
      return {
        ...state,
        links: nextLinks,
        events: appendEvent(
          makeEvent(
            "link_closed",
            `Link closed: ${existing.sourcePeerId} ↔ ${existing.targetPeerId} (${existing.mode})`
          )
        ),
      };
    }

    case "threat_message_received": {
      const p = event.message.payload;
      const sender = event.message.envelope.credential_id;
      const summary =
        p.type === "indicator"
          ? `Received signed STIX Indicator (${p.pattern}) from ${sender} via ${event.mode}`
          : p.type === "sighting"
            ? `Received signed STIX Sighting of ${p.sighting_of_ref} from ${sender} via ${event.mode}`
            : `Received signed STIX Opinion (${p.opinion}) from ${sender} via ${event.mode}`;
      return {
        ...state,
        events: appendEvent(
          makeEvent(
            p.type === "opinion" ? "opinion_received" : "report_received",
            summary,
            sender
          )
        ),
      };
    }
  }
}
