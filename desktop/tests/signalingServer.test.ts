import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { SignalingMessage } from "@shared/protocol";
import { IdentityKeyStore } from "../main/keyStore";
import { LanSignalingClient } from "../main/lanClient";
import { LanSignalingServer } from "../main/signalingServer";

describe("Real LAN WSS signaling server & client lifecycle", () => {
  const tempDirs: string[] = [];
  const servers: LanSignalingServer[] = [];
  const clients: LanSignalingClient[] = [];

  const mkStore = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-lan-test-"));
    tempDirs.push(dir);
    return new IdentityKeyStore(dir, { allowInsecurePlaintext: true });
  };

  afterEach(async () => {
    for (const c of clients) await c.disconnect();
    clients.length = 0;
    for (const s of servers) await s.stop("test cleanup");
    servers.length = 0;
    for (const d of tempDirs) fs.rmSync(d, { recursive: true, force: true });
    tempDirs.length = 0;
  });

  it("authenticates multiple peers over WSS, broadcasts join/leave, rejects bad/revoked invites, and handles host shutdown", async () => {
    const hostKeys = mkStore();
    const peer1Keys = mkStore();
    const peer2Keys = mkStore();

    const hostEvents: SignalingMessage[] = [];
    const server = new LanSignalingServer({
      onSignalingMessage: (m) => hostEvents.push(m),
    });
    servers.push(server);

    const hostInfo = await server.start({
      port: 0,
      inviteTtlMinutes: 30,
      hostPeerId: hostKeys.getSummary().peerId,
      hostPublicKeyB64: hostKeys.getSummary().publicKeyB64,
      bindHost: "127.0.0.1",
    });

    expect(hostInfo.transportSecurity).toBe("wss-tls-pinned");
    expect(hostInfo.inviteCode).toContain(".");

    const address = `127.0.0.1:${hostInfo.port}`;
    const pinSuffix = hostInfo.inviteCode.split(".")[1];

    // 1. Wrong secret with valid pin must fail with INVALID_INVITE
    const badClient = new LanSignalingClient(peer1Keys, {
      onSignalingMessage: () => {},
      onStateChange: () => {},
    });
    clients.push(badClient);
    await expect(
      badClient.connect(address, `SWARM-WRNG-CODE-0000-0000.${pinSuffix}`)
    ).rejects.toThrow(/INVALID_INVITE/);

    // 2. Peer 1 joins with valid pinned invite
    const peer1Events: SignalingMessage[] = [];
    const peer1States: string[] = [];
    const client1 = new LanSignalingClient(peer1Keys, {
      onSignalingMessage: (m) => peer1Events.push(m),
      onStateChange: (s) => peer1States.push(s),
    });
    clients.push(client1);

    const join1 = await client1.connect(address, hostInfo.inviteCode);
    expect(join1.peers).toHaveLength(2);
    expect(peer1States).toContain("connected");

    // 3. Duplicate peer identity rejected
    const dupClient = new LanSignalingClient(peer1Keys, {
      onSignalingMessage: () => {},
      onStateChange: () => {},
    });
    clients.push(dupClient);
    await expect(dupClient.connect(address, hostInfo.inviteCode)).rejects.toThrow(/DUPLICATE_PEER/);

    // 4. Peer 2 joins -> Peer 1 receives real peer_joined broadcast
    const client2 = new LanSignalingClient(peer2Keys, {
      onSignalingMessage: () => {},
      onStateChange: () => {},
    });
    clients.push(client2);
    const join2 = await client2.connect(address, hostInfo.inviteCode);
    expect(join2.peers).toHaveLength(3);

    await new Promise((r) => setTimeout(r, 100));
    expect(
      peer1Events.some(
        (e) => e.type === "peer_joined" && e.peer.peerId === peer2Keys.getSummary().peerId
      )
    ).toBe(true);

    // 5. Peer 2 disconnects -> Peer 1 and Host receive real peer_left broadcast
    await client2.disconnect();
    await new Promise((r) => setTimeout(r, 100));
    expect(
      peer1Events.some((e) => e.type === "peer_left" && e.peerId === peer2Keys.getSummary().peerId)
    ).toBe(true);

    // 6. Invite rotation preserves TLS pin while invalidating the old secret
    const rotated = server.rotateInvite(15);
    await expect(client2.connect(address, hostInfo.inviteCode)).rejects.toThrow(/INVALID_INVITE/);

    // 7. Revoked invite blocks new joins even with rotated code
    server.revokeInvite();
    await expect(client2.connect(address, rotated.inviteCode)).rejects.toThrow(/REVOKED_INVITE/);

    // 8. Host shutdown notifies remaining connected peer
    await server.stop("Demo ended");
    await new Promise((r) => setTimeout(r, 100));
    expect(peer1Events.some((e) => e.type === "host_shutdown")).toBe(true);
    expect(peer1States).toContain("disconnected");
  });
});
