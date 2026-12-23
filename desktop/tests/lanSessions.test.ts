/** What both sides of a LAN session do when the other side is wrong, silent or gone. */

import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import type { ConnectionState } from "@shared/events";
import { hexDigestToBase64Url, joinProof, PROTOCOL_VERSION, type SignalingMessage } from "@shared/protocol";
import { IdentityKeyStore } from "../main/keyStore";
import { LanSignalingClient } from "../main/lanClient";
import { LanSignalingServer } from "../main/signalingServer";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";

type Json = Record<string, unknown>;
const now = () => new Date().toISOString();
const v = PROTOCOL_VERSION;
let dir: string;
const cleanups: (() => unknown)[] = [];
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-lan-"));
});
afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
  fs.rmSync(dir, { recursive: true, force: true });
});
const keyStore = (name: string) =>
  new IdentityKeyStore(path.join(dir, name), { allowInsecurePlaintext: true });

function appClient(name: string) {
  const events: SignalingMessage[] = [];
  const states: ConnectionState[] = [];
  const client = new LanSignalingClient(keyStore(name), {
    onSignalingMessage: (m) => events.push(m),
    onStateChange: (state) => states.push(state),
  });
  cleanups.push(() => client.disconnect());
  return { client, events, states };
}

async function appHost(options: ConstructorParameters<typeof LanSignalingServer>[0] | object = {}) {
  const events: SignalingMessage[] = [];
  const server = new LanSignalingServer({ onSignalingMessage: (m) => events.push(m), ...options });
  const { peerId, publicKeyB64 } = keyStore("host").getSummary();
  const info = await server.start({
    port: 0, inviteTtlMinutes: 30, hostPeerId: peerId, hostPublicKeyB64: publicKeyB64, bindHost: "127.0.0.1",
  });
  cleanups.push(() => server.stop());
  return { server, events, info, peerId, address: `127.0.0.1:${info.port}` };
}

/** A host that says only what the test tells it to. */
async function scriptedHost() {
  const tls = generateEphemeralTlsIdentity("host", { sanIps: ["127.0.0.1", "not an address"], sanDns: ["h"] });
  const server = https.createServer({ key: tls.keyPem, cert: tls.certPem });
  const wss = new WebSocketServer({ server });
  const guests: { ws: WebSocket; received: Json[]; say: (message: Json) => void }[] = [];
  wss.on("connection", (ws) => {
    const received: Json[] = [];
    ws.on("message", (raw) => received.push(JSON.parse(raw.toString()) as Json));
    guests.push({ ws, received, say: (m) => ws.send(JSON.stringify({ v, ...m })) });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanups.push(() => {
    for (const client of wss.clients) client.terminate();
    server.close();
  });
  const { port } = server.address() as { port: number };
  const { peerId, publicKeyB64 } = keyStore("host").getSummary();
  const guest = (n: number) =>
    vi.waitFor(() => {
      if (!guests[n]) throw new Error("nobody is here yet");
      return guests[n];
    });
  return {
    guest,
    peerId,
    publicKeyB64,
    address: `127.0.0.1:${port}`,
    invite: `SWARM-ABCD-ABCD-ABCD-ABCD.${hexDigestToBase64Url(tls.fingerprintHex)}`,
    welcome: { type: "auth_ok", sessionId: "session-0001", hostPeerId: peerId, peers: [], maxDirectMeshPeers: 8 },
  };
}

/** A guest that says only what the test tells it to. */
async function scriptedGuest(host: Awaited<ReturnType<typeof appHost>>, name: string) {
  const keys = keyStore(name);
  const { peerId, publicKeyB64 } = keys.getSummary();
  const ws = new WebSocket(`wss://${host.address}`, { rejectUnauthorized: false });
  cleanups.push(() => ws.terminate());
  const received: Json[] = [];
  let closed = false;
  ws.on("message", (raw) => received.push(JSON.parse(raw.toString()) as Json));
  ws.on("close", () => (closed = true));
  await vi.waitFor(() => expect(received).toHaveLength(1));
  const say = (message: unknown) => ws.send(JSON.stringify(message));
  const answer = (changes: Json = {}) => ({
    v,
    type: "auth_response",
    inviteCode: host.info.inviteCode,
    peerId,
    publicKeyB64,
    nonceSignature: keys.signCanonical(
      joinProof({
        nonce: String(received[0].nonce),
        sessionId: String(received[0].sessionId),
        peerId,
        hostPeerId: host.peerId,
        channel: Buffer.from(host.info.inviteCode.split(".")[1], "base64url").toString("hex"),
      })
    ),
    ...changes,
  });
  const reply = async () => {
    await vi.waitFor(() => expect(received.length).toBeGreaterThan(1));
    return String(received[1].code ?? received[1].type);
  };
  return { ws, peerId, received, say, answer, reply, isClosed: () => closed };
}

describe("the host", () => {
  it("refuses a guest that does not follow the protocol, and after five faults its address", async () => {
    const host = await appHost();
    const attempt = async (name: string, message: (g: Awaited<ReturnType<typeof scriptedGuest>>) => unknown) => {
      const guest = await scriptedGuest(host, name);
      guest.say(message(guest));
      const reply = await guest.reply();
      await vi.waitFor(() => expect(guest.isClosed()).toBe(true));
      return reply;
    };
    expect(await attempt("a", () => "junk")).toBe("PROTOCOL_ERROR");
    expect(await attempt("b", (g) => ({ v, type: "heartbeat", peerId: g.peerId, timestamp: now() }))).toBe(
      "PROTOCOL_ERROR"
    );
    expect(await attempt("c", (g) => g.answer({ inviteCode: "junk ".repeat(8) }))).toBe("INVALID_INVITE");
    const { publicKeyB64 } = keyStore("other").getSummary();
    expect(await attempt("d", (g) => g.answer({ publicKeyB64 }))).toBe("INVALID_SIGNATURE");
    expect(await attempt("e", (g) => g.answer({ nonceSignature: `${"A".repeat(86)}==` }))).toBe("INVALID_SIGNATURE");
    const sixth = new WebSocket(`wss://${host.address}`, { rejectUnauthorized: false });
    cleanups.push(() => sixth.terminate());
    const first = await new Promise((resolve) => sixth.once("message", (raw) => resolve(JSON.parse(raw.toString()))));
    expect(first).toMatchObject({ type: "auth_error", code: "RATE_LIMITED" });
    expect(host.server.getPeers()).toHaveLength(1);
  });

  it("refuses a guest whose credential is refused", async () => {
    let answer: object = { ok: false, status: "revoked" };
    const host = await appHost({ verifyJoinerCredential: async () => answer });
    const join = async (name: string) => {
      const guest = await scriptedGuest(host, name);
      guest.say(guest.answer());
      return guest.reply();
    };
    expect(await join("a")).toBe("INVALID_CREDENTIAL");
    answer = { ok: false, status: "unregistered", errorCode: "MISSING_CREDENTIAL", errorMessage: "x" };
    expect(await join("b")).toBe("MISSING_CREDENTIAL");
    answer = { ok: true, status: "verified" };
    expect(await join("host")).toBe("DUPLICATE_PEER");
    expect(await join("c")).toBe("auth_ok");
  });

  it("removes a member whose credential is revoked during the session", async () => {
    const host = await appHost();
    const [bad, good] = [await scriptedGuest(host, "bad"), await scriptedGuest(host, "good")];
    for (const guest of [bad, good]) {
      guest.say(guest.answer());
      expect(await guest.reply()).toBe("auth_ok");
    }
    host.server.removeMembers((peer) => peer.peerId !== bad.peerId);
    await vi.waitFor(() => expect(bad.isClosed()).toBe(true));
    expect(bad.received.at(-1)).toMatchObject({ type: "auth_error", code: "REVOKED_CREDENTIAL" });
    const left = { type: "peer_left", peerId: bad.peerId, reason: "kicked" };
    await vi.waitFor(() => expect(good.received.at(-1)).toMatchObject(left));
    expect(good.isClosed()).toBe(false);
    expect(host.server.getPeers()).toHaveLength(2);
  });

  it("passes on what members say in their own name, only to the addressee", async () => {
    const host = await appHost();
    const [one, two, three] = [
      await scriptedGuest(host, "one"), await scriptedGuest(host, "two"), await scriptedGuest(host, "three"),
    ];
    for (const guest of [one, two, three]) {
      guest.say(guest.answer());
      expect(await guest.reply()).toBe("auth_ok");
    }
    const before = host.events.length;
    const ids = { v, type: "history_ids", after: null, upTo: null, ids: [], fromPeerId: one.peerId };
    one.ws.send("junk"); // does not end a session
    one.say({ v, type: "host_shutdown", reason: "x", timestamp: now() });
    one.say({ ...ids, fromPeerId: two.peerId, toPeerId: host.peerId });
    one.say({ ...ids, toPeerId: two.peerId });
    one.say({ ...ids, toPeerId: host.peerId });
    one.say({ v, type: "heartbeat", peerId: one.peerId, timestamp: now() });
    await vi.waitFor(() => expect(one.received.at(-1)?.type).toBe("heartbeat_ack"));
    await vi.waitFor(() => expect(two.received.at(-1)?.type).toBe("history_ids"));
    expect(host.events.slice(before).map((e) => e.type)).toEqual(["history_ids"]);
    host.server.sendFromHost({ ...ids, fromPeerId: host.peerId, toPeerId: three.peerId } as SignalingMessage);
    host.server.sendFromHost({ ...ids, fromPeerId: host.peerId, toPeerId: `peer-${"0".repeat(32)}` } as SignalingMessage);
    host.server.sendFromHost({ v, type: "heartbeat_ack", timestamp: now() });
    await vi.waitFor(() => expect(three.received.at(-1)?.type).toBe("history_ids"));
    expect(three.received.filter((m) => m.type === "history_ids")).toHaveLength(1);
    expect(two.received.filter((m) => m.type === "history_ids")).toHaveLength(1);
    expect(three.received.some((m) => m.type === "host_shutdown")).toBe(false);
  });

  it("throws out who does not answer, and who falls silent", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
    const host = await appHost();
    const member = await scriptedGuest(host, "member");
    member.say(member.answer());
    expect(await member.reply()).toBe("auth_ok");
    const silent = await scriptedGuest(host, "silent");
    await vi.advanceTimersByTimeAsync(10_500);
    expect(await silent.reply()).toBe("PROTOCOL_ERROR");
    await vi.advanceTimersByTimeAsync(10_000);
    await vi.waitFor(() => expect(member.isClosed()).toBe(true));
    expect(host.events.at(-1)).toMatchObject({ type: "peer_left", reason: "timeout" });
  });

  it("starts again after a start, and does nothing when it is stopped", async () => {
    const host = await appHost();
    const { peerId, publicKeyB64 } = keyStore("host").getSummary();
    const again = await host.server.start({
      port: 0, inviteTtlMinutes: 30, hostPeerId: peerId, hostPublicKeyB64: publicKeyB64, bindHost: "127.0.0.1",
    });
    expect(again.inviteCode).not.toBe(host.info.inviteCode);
    expect(host.server.isRunning()).toBe(true);
    await host.server.stop();
    expect(host.server.isRunning()).toBe(false);
    expect(() => host.server.rotateInvite(5)).toThrow();
    host.server.sendFromHost({ v, type: "heartbeat_ack", timestamp: now() });
  });
});

describe("the guest", () => {
  it("ignores junk, tells its app the rest, and stays away after the host has ended the session", async () => {
    const host = await scriptedHost();
    const { client, events, states } = appClient("guest");
    const joining = client.connect(host.address, host.invite);
    const guest = await host.guest(0);
    guest.ws.send("junk");
    guest.say(host.welcome);
    await joining;
    expect(client.isConnected()).toBe(true);
    guest.say({ type: "peer_left", peerId: host.peerId, reason: "graceful", timestamp: now() });
    guest.say({ type: "host_shutdown", reason: "", timestamp: now() });
    await vi.waitFor(() => expect(states.at(-1)).toBe("disconnected"));
    guest.ws.close();
    await vi.waitFor(() => expect(client.isConnected()).toBe(false));
    expect(events.map((e) => e.type)).toEqual(["auth_ok", "peer_left", "host_shutdown"]);
    expect(states).toEqual(["connecting", "connected", "disconnected"]);
  });

  it("comes back after a lost connection, and not after a refusal that is final", async () => {
    const host = await scriptedHost();
    const { client, states } = appClient("guest");
    const joining = client.connect(host.address, host.invite);
    (await host.guest(0)).say(host.welcome);
    await joining;
    (await host.guest(0)).ws.terminate();
    const second = await vi.waitFor(() => host.guest(1), { timeout: 4_000 });
    second.say({ type: "auth_error", code: "REVOKED_INVITE", message: "gone" });
    await vi.waitFor(() => expect(states.at(-1)).toBe("error"));
    second.ws.close();
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(states).toEqual(["connecting", "connected", "reconnecting", "connecting", "error"]);
  });

  it("notices a host that is silent, and gives up at some point", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
    const host = await scriptedHost();
    const { client, states } = appClient("guest");
    const joining = client.connect(host.address, host.invite);
    const guest = await host.guest(0);
    guest.say(host.welcome);
    await joining;
    await vi.advanceTimersByTimeAsync(5_500);
    await vi.waitFor(() => expect(guest.received.at(-1)?.type).toBe("heartbeat"));
    guest.say({ type: "heartbeat_ack", timestamp: now() });
    await vi.waitFor(() => new Promise((resolve) => setImmediate(resolve)));
    (client as unknown as { reconnectAttempt: number }).reconnectAttempt = 1_000;
    await vi.advanceTimersByTimeAsync(25_000);
    await vi.waitFor(() => expect(states.at(-1)).toBe("disconnected"));
  });

  it("says why it could not join", async () => {
    const host = await scriptedHost();
    const { client } = appClient("guest");
    await expect(client.reconnect()).rejects.toThrow(/No previous/);
    await expect(client.connect(host.address, "junk")).rejects.toThrow(/INVALID_INVITE/);
    const joining = client.connect(host.address, host.invite);
    const refused = expect(joining).rejects.toThrow(/closed before/);
    (await host.guest(0)).ws.close();
    await refused;
    const again = client.reconnect();
    (await host.guest(1)).say(host.welcome);
    await again;
    client.send({ v, type: "heartbeat", peerId: host.peerId, timestamp: now() });
    await client.disconnect();
    client.send({ v, type: "heartbeat", peerId: host.peerId, timestamp: now() });
  });
});
