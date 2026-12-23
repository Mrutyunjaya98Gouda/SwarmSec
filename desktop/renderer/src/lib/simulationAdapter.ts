/**
 * Explicitly separated Offline Simulation Adapter.
 *
 * Used ONLY when the user clicks "Launch Offline Simulation" for solo rehearsal
 * without a second laptop. Never mixes synthetic peers with real LAN mode.
 */

import type { PeerLink, TransportAdapter, TransportEvent } from "@shared/events";
import type { SessionPeer } from "@shared/protocol";
import type { SignedThreatMessage } from "@shared/reports";
import { canonicalLinkId } from "./meshState";

const SIM_PEERS: { peerId: string; publicKeyB64: string; mode: "direct" | "relayed" }[] = [
  { peerId: "peer-a1b2c3d4e50100000000000000000000", publicKeyB64: "SIMULATED_KEY_01_NOT_REAL_CRYPTO_PLACEHOLDER_0001", mode: "direct" },
  { peerId: "peer-a1b2c3d4e50200000000000000000000", publicKeyB64: "SIMULATED_KEY_02_NOT_REAL_CRYPTO_PLACEHOLDER_0002", mode: "direct" },
  { peerId: "peer-a1b2c3d4e50300000000000000000000", publicKeyB64: "SIMULATED_KEY_03_NOT_REAL_CRYPTO_PLACEHOLDER_0003", mode: "relayed" },
];

export class OfflineSimulationAdapter implements TransportAdapter {
  public readonly mode = "simulation" as const;
  private readonly localPeerId: string;
  private readonly localPublicKeyB64: string;
  private listeners = new Set<(event: TransportEvent) => void>();
  private timers: ReturnType<typeof setTimeout>[] = [];
  private activeSimPeers: string[] = [];

  constructor(localPeerId: string, localPublicKeyB64: string) {
    this.localPeerId = localPeerId;
    this.localPublicKeyB64 = localPublicKeyB64;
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

  public start(): void {
    const now = new Date().toISOString();
    this.emit({
      type: "connection_state_changed",
      state: "hosting",
      detail: "OFFLINE SIMULATION — synthetic peers (no network traffic)",
    });

    const hostPeer: SessionPeer = {
      peerId: this.localPeerId,
      publicKeyB64: this.localPublicKeyB64,
      role: "host",
      joinedAt: now,
      lastSeenAt: now,
    };
    this.emit({ type: "peer_connected", peer: hostPeer });

    SIM_PEERS.forEach((sim, idx) => {
      const t = setTimeout(() => {
        const ts = new Date().toISOString();
        this.activeSimPeers.push(sim.peerId);
        this.emit({
          type: "peer_connected",
          peer: {
            peerId: sim.peerId,
            publicKeyB64: sim.publicKeyB64,
            role: "peer",
            joinedAt: ts,
            lastSeenAt: ts,
          },
        });
        const link: PeerLink = {
          id: canonicalLinkId(this.localPeerId, sim.peerId, sim.mode),
          sourcePeerId: this.localPeerId,
          targetPeerId: sim.peerId,
          mode: sim.mode,
          establishedAt: ts,
        };
        this.emit({ type: "link_established", link });

        if (idx === 1 && this.activeSimPeers.length >= 2) {
          const crossLink: PeerLink = {
            id: canonicalLinkId(SIM_PEERS[0].peerId, SIM_PEERS[1].peerId, "direct"),
            sourcePeerId: SIM_PEERS[0].peerId,
            targetPeerId: SIM_PEERS[1].peerId,
            mode: "direct",
            establishedAt: ts,
          };
          this.emit({ type: "link_established", link: crossLink });
        }
      }, 600 + idx * 900);
      this.timers.push(t);
    });
  }

  public async sendThreatMessage(
    _message: SignedThreatMessage
  ): Promise<{ sentDirect: number; sentRelayed: number }> {
    return { sentDirect: 0, sentRelayed: 0 };
  }

  public async disconnect(): Promise<void> {
    for (const t of this.timers) clearTimeout(t);
    this.timers = [];
    this.activeSimPeers = [];
    this.emit({
      type: "connection_state_changed",
      state: "idle",
      detail: "Exited offline simulation mode",
    });
    this.listeners.clear();
  }
}
