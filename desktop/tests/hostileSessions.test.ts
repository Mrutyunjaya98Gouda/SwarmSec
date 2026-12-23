/** Joining and leaving sessions while somebody attacks or the network fails. */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WebSocket } from "ws";
import type { ConnectionState } from "@shared/events";
import { parseInviteToken, PROTOCOL_VERSION, type SignalingMessage } from "@shared/protocol";
import { RELAY_PROTOCOL_VERSION } from "@shared/relayProtocol";
import { SwarmSecRelayServer } from "../../relay/src/server";
import { IdentityKeyStore } from "../main/keyStore";
import type { JoinerCredentialVerifier } from "@shared/registrar";
import { InternetRelayClient } from "../main/relayClient";
import { InternetRelayHost } from "../main/relayHost";
import { LanSignalingServer } from "../main/signalingServer";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";

let dir: string;
const cleanups: (() => Promise<unknown>)[] = [];
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-sessions-"));
});
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
  fs.rmSync(dir, { recursive: true, force: true });
});

const keyStore = (name: string) =>
  new IdentityKeyStore(path.join(dir, name), { allowInsecurePlaintext: true });

async function lanHost(name: string, verifyJoinerCredential?: JoinerCredentialVerifier) {
  const events: SignalingMessage[] = [];
  const server = new LanSignalingServer({
    onSignalingMessage: (m) => events.push(m),
    verifyJoinerCredential,
  });
  const { peerId, publicKeyB64 } = keyStore(name).getSummary();
  const info = await server.start({
    port: 0,
    inviteTtlMinutes: 30,
    hostPeerId: peerId,
    hostPublicKeyB64: publicKeyB64,
    bindHost: "127.0.0.1",
  });
  cleanups.push(() => server.stop());
  return { server, info, events };
}

/** Opens a connection to a LAN host and waits for its challenge. */
async function challenged(port: number) {
  const ws = new WebSocket(`wss://127.0.0.1:${port}`, { rejectUnauthorized: false });
  cleanups.push(async () => ws.terminate());
  const received: SignalingMessage[] = [];
  ws.on("message", (raw) => received.push(JSON.parse(raw.toString()) as SignalingMessage));
  await vi.waitFor(() => expect(received).toHaveLength(1));
  const challenge = received[0];
  if (challenge.type !== "auth_challenge") throw new Error(challenge.type);
  return { ws, received, challenge };
}

function answer(
  keys: IdentityKeyStore,
  challenge: Extract<SignalingMessage, { type: "auth_challenge" }>,
  inviteCode: string,
  channel: string
): string {
  const { peerId, publicKeyB64 } = keys.getSummary();
  return JSON.stringify({
    v: PROTOCOL_VERSION,
    type: "auth_response",
    inviteCode,
    peerId,
    publicKeyB64,
    // Written out, so that a change of the format is noticed.
    nonceSignature: keys.signCanonical({
      type: "swarmsec-join-v2",
      nonce: challenge.nonce,
      sessionId: challenge.sessionId,
      peerId,
      hostPeerId: challenge.hostPeerId,
      channel,
    }),
  });
}

const pinOf = (inviteCode: string) => {
  const parsed = parseInviteToken(inviteCode);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.certFingerprintHex;
};

describe("LAN sessions", () => {
  it("does not let a hostile host join elsewhere with the answer of its guest", async () => {
    const target = await lanHost("target");
    const hostile = await lanHost("hostile");
    const guest = keyStore("guest");

    // The hostile host is a member of the other session, so it knows that invite. It passes the
    // challenge on to its guest, who signs for the certificate that the guest is connected to.
    const attacker = await challenged(target.info.port);
    attacker.ws.send(
      answer(guest, attacker.challenge, target.info.inviteCode, pinOf(hostile.info.inviteCode))
    );
    await vi.waitFor(() =>
      expect(attacker.received[1]).toMatchObject({ type: "auth_error", code: "INVALID_SIGNATURE" })
    );
    expect(target.server.getPeers()).toHaveLength(1);

    const honest = await challenged(target.info.port);
    honest.ws.send(
      answer(guest, honest.challenge, target.info.inviteCode, pinOf(target.info.inviteCode))
    );
    await vi.waitFor(() => expect(honest.received[1]).toMatchObject({ type: "auth_ok" }));
  });

  it("admits a peer once, and not at all after it left, while its credential is checked", async () => {
    const waiting: (() => void)[] = [];
    const host = await lanHost("host", async () => {
      await new Promise<void>((resolve) => waiting.push(resolve));
      return { ok: true, status: "verified" };
    });
    const guest = keyStore("guest");
    const join = async () => {
      const c = await challenged(host.info.port);
      c.ws.send(answer(guest, c.challenge, host.info.inviteCode, pinOf(host.info.inviteCode)));
      return c;
    };
    const first = await join();
    await vi.waitFor(() => expect(waiting).toHaveLength(1));
    first.ws.terminate();
    const second = await join();
    const third = await join();
    await vi.waitFor(() => expect(waiting).toHaveLength(3));
    await new Promise((resolve) => setTimeout(resolve, 50)); // the host notices that the first left
    for (const release of waiting) release();

    await vi.waitFor(() => {
      const outcome = [second.received[1]?.type, third.received[1]?.type];
      expect(outcome.sort()).toEqual(["auth_error", "auth_ok"]);
    });
    expect(host.events.filter((e) => e.type === "peer_joined")).toHaveLength(1);
    expect(host.server.getPeers()).toHaveLength(2);
  });

  it("lets a member come back after the invite has expired, and nobody else", async () => {
    const host = await lanHost("host");
    const outcome = async (name: string) => {
      const c = await challenged(host.info.port);
      const { inviteCode } = host.info;
      c.ws.send(answer(keyStore(name), c.challenge, inviteCode, pinOf(inviteCode)));
      await vi.waitFor(() => expect(c.received.length).toBeGreaterThan(1));
      c.ws.terminate();
      await vi.waitFor(() => expect(host.server.getPeers()).toHaveLength(1));
      return c.received[1].type === "auth_error" ? c.received[1].code : c.received[1].type;
    };
    expect(await outcome("guest")).toBe("auth_ok");
    const later = Date.now() + 31 * 60_000;
    const clock = vi.spyOn(Date, "now").mockReturnValue(later);
    try {
      expect(await outcome("stranger")).toBe("EXPIRED_INVITE");
      expect(await outcome("guest")).toBe("auth_ok");
      host.server.revokeInvite();
      expect(await outcome("guest")).toBe("REVOKED_INVITE");
      host.server.rotateInvite(30);
      expect(await outcome("guest")).toBe("INVALID_INVITE");
    } finally {
      clock.mockRestore();
    }
  });
});

describe("a relay that fails", () => {
  const tls = generateEphemeralTlsIdentity("localhost", { sanIps: ["127.0.0.1"] });
  const member = (name: string) => {
    const states: [ConnectionState, string?][] = [];
    const client = new InternetRelayClient(
      keyStore(name),
      { onSignalingMessage: () => {}, onStateChange: (...state) => states.push(state) },
      { tlsCa: tls.certPem }
    );
    cleanups.push(() => client.disconnect());
    return { client, states };
  };
  async function session() {
    const relay = new SwarmSecRelayServer({ tls: { key: tls.keyPem, cert: tls.certPem } });
    const { url } = await relay.start(0, "127.0.0.1");
    const host = new InternetRelayHost(
      keyStore("host"),
      { onSignalingMessage: () => {} },
      { tlsCa: tls.certPem }
    );
    const { inviteCode } = await host.start({ relayUrl: url, inviteTtlMinutes: 30 });
    cleanups.push(() => relay.stop(), () => host.stop());
    return { relay, url, inviteCode };
  }

  it("does not retry by itself if the first attempt fails", async () => {
    const { relay, inviteCode } = await session();
    await relay.stop();
    const { client, states } = member("member");
    await expect(client.connect(inviteCode)).rejects.toThrow(/Could not connect/);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(states.map(([state]) => state)).toEqual(["connecting", "error"]);
  });

  it("waits longer after every failed attempt to come back", async () => {
    const { relay, inviteCode } = await session();
    const { client, states } = member("member");
    await client.connect(inviteCode);
    const announced = () => states.filter(([s]) => s === "reconnecting").map(([, detail]) => detail);
    (client as unknown as { ws: WebSocket }).ws.terminate(); // the network cable is pulled
    await vi.waitFor(() => expect(announced()).toHaveLength(1));
    await relay.stop();
    await vi.waitFor(() => expect(announced()).toHaveLength(2), { timeout: 5_000 });
    expect(announced()[0]).toContain("1.5s (attempt 1)");
    expect(announced()[1]).toContain("3s (attempt 2)");
  });

  it("can be left while it is still connecting", async () => {
    const { inviteCode } = await session();
    const { client, states } = member("member");
    const attempt = client.connect(inviteCode);
    const refused = expect(attempt).rejects.toThrow(/cancelled/);
    await client.disconnect();
    await refused;
    await new Promise((resolve) => setTimeout(resolve, 100)); // a late socket error would fail the run
    expect(states.at(-1)?.[0]).toBe("disconnected");
    expect(client.isConnected()).toBe(false);
  });

  it("gives a room back to the host that opened it, and to nobody else", async () => {
    const { url, inviteCode } = await session();
    const roomId = /room-\w+/.exec(inviteCode)![0];
    const open = async (name: string) => {
      const keys = keyStore(name);
      const { peerId, publicKeyB64 } = keys.getSummary();
      const ws = new WebSocket(url, { ca: tls.certPem });
      cleanups.push(async () => ws.terminate());
      await new Promise((resolve) => ws.once("open", resolve));
      const signed = {
        type: "relay_create_room",
        roomId,
        hostPeerId: peerId,
        hostX25519PubB64: Buffer.alloc(32, 9).toString("base64"),
        timestamp: new Date().toISOString(),
      };
      const reply = new Promise<Record<string, unknown>>((resolve) =>
        ws.once("message", (raw) => resolve(JSON.parse(raw.toString()) as Record<string, unknown>))
      );
      const signature = keys.signCanonical(signed);
      ws.send(JSON.stringify({ v: RELAY_PROTOCOL_VERSION, ...signed, hostPublicKeyB64: publicKeyB64, signature }));
      return reply;
    };
    expect(await open("stranger")).toMatchObject({ type: "relay_error", code: "ROOM_EXISTS" });
    expect(await open("host")).toMatchObject({ type: "relay_room_created", roomId });
  });
});
