/** Members, hosts and strangers that attack a session over the relay. */

import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WebSocketServer } from "ws";
import type { ConnectionState } from "@shared/events";
import {
  formatInternetInviteToken,
  hexDigestToBase64Url,
  parseInternetInviteToken,
  PROTOCOL_VERSION,
  type SignalingMessage,
} from "@shared/protocol";
import { sha256Hex } from "@shared/hash";
import { SwarmSecRelayServer, type RelayServerOptions } from "../../relay/src/server";
import { generateGroupKey, generateX25519KeyPair } from "../main/e2ee";
import { IdentityKeyStore } from "../main/keyStore";
import { InternetRelayClient } from "../main/relayClient";
import { InternetRelayHost, type InternetRelayHostCallbacks } from "../main/relayHost";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";
import { RawHost, RawJoiner } from "./helpers/rawRelay";

const tls = generateEphemeralTlsIdentity("localhost", { sanIps: ["127.0.0.1"] });
const now = () => new Date().toISOString();
let dir: string;
let relay: SwarmSecRelayServer;
let url: string;
const cleanups: (() => Promise<unknown>)[] = [];

async function startRelay(options: RelayServerOptions = {}) {
  relay = new SwarmSecRelayServer({
    tls: { key: tls.keyPem, cert: tls.certPem },
    maxConnectionsPerMinutePerIp: 1_000,
    ...options,
  });
  ({ url } = await relay.start(0, "127.0.0.1"));
  const { stop } = relay;
  cleanups.push(() => stop.call(relay));
}

beforeEach(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "swarmsec-hostile-relay-"));
  await startRelay();
});
afterEach(async () => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
  fs.rmSync(dir, { recursive: true, force: true });
});

const keyStore = (name: string) =>
  new IdentityKeyStore(path.join(dir, name), { allowInsecurePlaintext: true });

async function appHost(callbacks: Partial<InternetRelayHostCallbacks> = {}) {
  const events: SignalingMessage[] = [];
  const host = new InternetRelayHost(
    keyStore("host"),
    { onSignalingMessage: (m) => events.push(m), ...callbacks },
    { tlsCa: tls.certPem }
  );
  const info = await host.start({ relayUrl: url, inviteTtlMinutes: 30 });
  cleanups.push(() => host.stop());
  return { host, events, inviteCode: info.inviteCode, roomId: info.roomId! };
}

function appMember(name: string, connectTimeoutMs?: number) {
  const events: SignalingMessage[] = [];
  const states: ConnectionState[] = [];
  const client = new InternetRelayClient(
    keyStore(name),
    { onSignalingMessage: (m) => events.push(m), onStateChange: (s) => states.push(s) },
    { tlsCa: tls.certPem, connectTimeoutMs }
  );
  cleanups.push(() => client.disconnect());
  return { client, events, states };
}

async function rawJoiner(name: string, roomId: string) {
  const joiner = await RawJoiner.connect(url, tls.certPem, keyStore(name), roomId);
  cleanups.push(async () => joiner.ws.terminate());
  return joiner;
}

describe("a hostile member", () => {
  it("can not speak for the host", async () => {
    const { inviteCode, roomId } = await appHost();
    const victim = appMember("victim");
    await victim.client.connect(inviteCode);
    const member = await (await rawJoiner("member", roomId)).admitted(inviteCode);
    await vi.waitFor(() => expect(victim.events.at(-1)?.type).toBe("peer_joined"));
    const before = victim.events.length;

    const v = PROTOCOL_VERSION;
    const { peerId: victimId } = keyStore("victim").getSummary();
    member.toGroup({ v, type: "host_shutdown", reason: "x", timestamp: now() });
    member.toGroup({ v, type: "peer_left", peerId: member.hostPeerId, reason: "kicked", timestamp: now() });
    member.toGroup({ v, type: "auth_error", code: "REVOKED_INVITE", message: "x" });
    const key = generateGroupKey().toString("base64");
    const update = { v, type: "group_key_update", groupKeyB64: key, groupKeyEpoch: 9, reason: "x" };
    member.toGroup(update);
    member.toGroup({
      v, type: "e2ee_auth_ok", sessionId: "session-0001", hostPeerId: member.hostPeerId, peers: [],
      maxDirectMeshPeers: 8, groupKeyB64: key, groupKeyEpoch: 9,
    });
    // Nor for another member, nor with something that is not a message.
    const ids = { v, type: "history_ids", after: null, upTo: null, ids: [] };
    member.toGroup({ ...ids, fromPeerId: member.hostPeerId, toPeerId: victimId }, victimId);
    member.toGroup({ nonsense: true });
    member.send(member.frame(generateGroupKey(), ids, "group", undefined, 1));
    member.toGroup({ ...ids, fromPeerId: member.peerId, toPeerId: victimId }, victimId);

    await vi.waitFor(() => expect(victim.events.at(-1)?.type).toBe("history_ids"));
    expect(victim.events.slice(before).map((e) => e.type)).toEqual(["history_ids"]);
    expect(victim.client.isConnected()).toBe(true);
    expect(victim.client.getGroupKeyEpoch()).toBe(1);
  });

  it("can not make the host accept what is not its own", async () => {
    const { events, inviteCode, roomId } = await appHost();
    const member = await (await rawJoiner("member", roomId)).admitted(inviteCode);
    const other = await (await rawJoiner("other", roomId)).admitted(inviteCode);
    const before = events.length;
    const ids = { v: PROTOCOL_VERSION, type: "history_ids", after: null, upTo: null, ids: [] };
    member.toHost({ ...ids, fromPeerId: other.peerId, toPeerId: member.hostPeerId });
    member.toHost({ v: PROTOCOL_VERSION, type: "host_shutdown", reason: "x", timestamp: now() });
    member.toHost("not a message");
    member.send(member.frame(generateGroupKey(), ids, "pairwise", member.hostPeerId));
    member.send(member.frame(member.groupKey, ids, "group", undefined, 77));
    member.send({ ...member.frame(member.key, ids, "pairwise", member.hostPeerId), fromPeerId: other.peerId });
    member.toHost({ v: PROTOCOL_VERSION, type: "heartbeat", peerId: member.peerId, timestamp: now() });
    const answer = await member.next("relay_encrypted_frame", 2); // after auth_ok and peer_joined
    expect(member.open(member.key, answer).type).toBe("heartbeat_ack");
    expect(member.errors()).toEqual(["UNAUTHORIZED"]); // the relay saw the wrong sender
    member.toHost({ ...ids, fromPeerId: member.peerId, toPeerId: member.hostPeerId });
    await vi.waitFor(() => expect(events.length).toBeGreaterThan(before));
    expect(events.slice(before).map((e) => e.type)).toEqual(["history_ids"]);
  });

  it("loses the group key when it leaves, while late messages of the others still arrive", async () => {
    const { events, inviteCode, roomId } = await appHost();
    const leaver = await (await rawJoiner("leaver", roomId)).admitted(inviteCode);
    const stays = await (await rawJoiner("stays", roomId)).admitted(inviteCode);
    leaver.ws.close();
    await vi.waitFor(() => expect(events.at(-1)?.type).toBe("peer_left"));
    const updates = stays.received
      .filter((m) => m.type === "relay_encrypted_frame" && m.scope === "pairwise")
      .map((m) => stays.open(stays.key, m));
    expect(updates.at(-1)).toMatchObject({ type: "group_key_update", groupKeyEpoch: 2 });
    expect(updates.at(-1)!.groupKeyB64).not.toBe(leaver.groupKey.toString("base64"));
    const message = { v: PROTOCOL_VERSION, type: "history_ids", after: null, upTo: null, ids: [] };
    stays.toGroup({ ...message, fromPeerId: stays.peerId, toPeerId: stays.hostPeerId }, stays.hostPeerId);
    await vi.waitFor(() => expect(events.at(-1)?.type).toBe("history_ids"));
  });
});

describe("a hostile joiner", () => {
  it("is refused by the host, with the reason", async () => {
    const { host, inviteCode, roomId } = await appHost();
    const invite = parseInternetInviteToken(inviteCode);
    if (!invite.ok) throw new Error(invite.error);
    const guess = inviteCode.replace(invite.secret, "SWARM-AAAA-AAAA-AAAA-AAAA");
    const attempt = async (name: string, act: (joiner: RawJoiner) => void) => {
      const joiner = await rawJoiner(name, roomId);
      await joiner.challenge();
      act(joiner);
      const outcome = await joiner.outcome();
      await vi.waitFor(() => expect(joiner.closed).toBe(true)); // evicted from the relay too
      return outcome;
    };
    const other = keyStore("other").getSummary();
    expect(await attempt("a", (j) => j.toHost(j.answer(guess)))).toBe("INVALID_INVITE");
    expect(await attempt("b", (j) => j.toHost(j.answer("junk.".repeat(9))))).toBe("INVALID_INVITE");
    expect(await attempt("c", (j) => j.toHost({ type: "junk" }))).toBe("PROTOCOL_ERROR");
    expect(await attempt("d", (j) => j.toHost(j.answer(inviteCode, { publicKeyB64: other.publicKeyB64 })))).toBe(
      "INVALID_SIGNATURE"
    );
    expect(
      await attempt("e", (j) => j.toHost(j.answer(inviteCode, { nonceSignature: "A".repeat(86) + "==" })))
    ).toBe("INVALID_SIGNATURE");
    expect(
      await attempt("f", (j) => j.send(j.frame(generateGroupKey(), "a payload", "pairwise", j.hostPeerId)))
    ).toBe("INVALID_SIGNATURE");
    for (let i = 0; i < 5; i++) await attempt("g", (j) => j.toHost(j.answer(guess)));
    expect(await attempt("g", (j) => j.toHost(j.answer(inviteCode)))).toBe("RATE_LIMITED");
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 31 * 60_000);
    expect(await attempt("h", (j) => j.toHost(j.answer(inviteCode)))).toBe("EXPIRED_INVITE");
    host.revokeInvite();
    expect(await attempt("i", (j) => j.toHost(j.answer(inviteCode)))).toBe("REVOKED_INVITE");
  });

  it("with a wrong encryption key is thrown out before it is asked anything", async () => {
    const { roomId } = await appHost();
    const joiner = await rawJoiner("joiner", roomId);
    joiner.join("A".repeat(44));
    await vi.waitFor(() => expect(joiner.closed).toBe(true));
    expect(joiner.errors()).toEqual(["UNAUTHORIZED"]);
  });

  it("is refused if its credential is, and nobody is admitted into a full session", async () => {
    let answer: Awaited<ReturnType<NonNullable<InternetRelayHostCallbacks["verifyJoinerCredential"]>>> = {
      ok: false,
      status: "revoked",
    };
    const { inviteCode, roomId, host } = await appHost({ verifyJoinerCredential: async () => answer });
    const refusal = async (name: string) => {
      const joiner = await rawJoiner(name, roomId);
      await joiner.challenge();
      joiner.toHost(joiner.answer(inviteCode));
      return joiner.outcome();
    };
    expect(await refusal("revoked")).toBe("INVALID_CREDENTIAL");
    answer = { ok: false, status: "unregistered", errorCode: "MISSING_CREDENTIAL", errorMessage: "x" };
    expect(await refusal("missing")).toBe("MISSING_CREDENTIAL");
    answer = { ok: true, status: "verified" };
    const { admitted } = host as unknown as { admitted: Map<string, unknown> };
    for (let i = 0; i < 31; i++) admitted.set(`x${i}`, { lastHeartbeatMs: Infinity, peer: {} });
    expect(await refusal("late")).toBe("SESSION_FULL");
    admitted.clear();
    expect(await refusal("in time")).toBe("e2ee_auth_ok");
  });

  it("is removed when its credential is revoked during the session, and the others get a new key", async () => {
    const { inviteCode, roomId, host, events } = await appHost();
    const bad = await rawJoiner("bad", roomId);
    await bad.admitted(inviteCode);
    const good = appMember("good");
    await good.client.connect(inviteCode);
    const { peerId } = keyStore("bad").getSummary();
    host.removeMembers((peer) => peer.peerId !== peerId);
    await vi.waitFor(() => expect(bad.closed).toBe(true));
    await vi.waitFor(() => expect(good.client.getGroupKeyEpoch()).toBe(2));
    expect(events.at(-1)).toMatchObject({ type: "peer_left", peerId, reason: "kicked" });
    expect(good.client.isConnected()).toBe(true);
  });

  it("that never answers is thrown out, and so is a member that falls silent", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
    const { events, inviteCode, roomId } = await appHost();
    const silent = await rawJoiner("silent", roomId);
    const member = await rawJoiner("member", roomId);
    await member.admitted(inviteCode);
    await silent.challenge();
    await vi.advanceTimersByTimeAsync(10_500);
    await vi.waitFor(() => expect(silent.closed).toBe(true));
    await vi.advanceTimersByTimeAsync(10_000);
    await vi.waitFor(() => expect(member.closed).toBe(true));
    expect(events.at(-1)).toMatchObject({ type: "peer_left", reason: "timeout" });
  });
});

describe("the host of a session", () => {
  it("opens its room again when the relay is silent, and gives up at some point", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
    const states: string[] = [];
    const { host, inviteCode } = await appHost({ onStateChange: (state) => states.push(state) });
    const inside = host as unknown as { lastHeardFromRelayMs: number };
    await vi.waitFor(() => {
      inside.lastHeardFromRelayMs = 0;
      vi.advanceTimersByTime(5_000);
      expect(states).toEqual(["reconnecting"]);
    });
    await vi.advanceTimersByTimeAsync(2_000);
    await vi.waitFor(() => expect(states).toEqual(["reconnecting", "hosting"]));
    const { client } = appMember("member");
    await client.connect(inviteCode);
    host.sendFromHost({ v: PROTOCOL_VERSION, type: "heartbeat_ack", timestamp: now() });
    await relay.stop();
    await vi.waitFor(() => expect(states).toHaveLength(3));
    for (let i = 0; i < 40 && states.at(-1) !== "error"; i++) {
      await vi.advanceTimersByTimeAsync(20_500);
      await new Promise((resolve) => setImmediate(resolve));
      await vi.waitFor(() => expect(states.length).toBeGreaterThan(3 + i));
    }
    expect(states.at(-1)).toBe("error");
    expect(host.isRunning()).toBe(false);
    expect(() => host.rotateInvite(5)).toThrow(/not running/);
    host.sendFromHost({ v: PROTOCOL_VERSION, type: "heartbeat_ack", timestamp: now() });
  });

  it("starts once, invites anew, and says so if the relay refuses the room or never answers", async () => {
    const { host, inviteCode, roomId } = await appHost();
    await host.start({ relayUrl: url, inviteTtlMinutes: 30, embedRelayUrlInInvite: false });
    const rotated = host.rotateInvite(5).inviteCode;
    expect(rotated).not.toContain(roomId);
    expect(rotated.split(".")).toHaveLength(4);
    await expect(appMember("late").client.connect(inviteCode)).rejects.toThrow(/ROOM_NOT_FOUND/);
    await expect(appMember("guest").client.connect(rotated, url)).resolves.toBeDefined();

    await relay.stop();
    await startRelay({ maxRooms: 0 });
    const another = new InternetRelayHost(keyStore("another"), { onSignalingMessage: () => {} }, { tlsCa: tls.certPem });
    await expect(another.start({ relayUrl: url, inviteTtlMinutes: 30 })).rejects.toThrow(/SERVER_BUSY/);
  });

  it("does not wait forever for a relay, and passes calls only to who is there", async () => {
    const silent = https.createServer({ key: tls.keyPem, cert: tls.certPem });
    const wss = new WebSocketServer({ server: silent });
    await new Promise<void>((resolve) => silent.listen(0, "127.0.0.1", resolve));
    const { port } = silent.address() as { port: number };
    cleanups.push(async () => {
      for (const client of wss.clients) client.terminate();
      silent.close();
    });
    const callbacks = { onSignalingMessage: () => {} };
    const waits = new InternetRelayHost(keyStore("waits"), callbacks, { tlsCa: tls.certPem, connectTimeoutMs: 200 });
    await expect(
      waits.start({ relayUrl: `wss://127.0.0.1:${port}`, inviteTtlMinutes: 30 })
    ).rejects.toThrow(/Timed out/);
    wss.on("connection", (ws) => ws.close(1000));
    await expect(
      waits.start({ relayUrl: `wss://127.0.0.1:${port}`, inviteTtlMinutes: 30 })
    ).rejects.toThrow(/closed during room setup/);

    const { host, inviteCode, roomId } = await appHost();
    const member = await (await rawJoiner("member", roomId)).admitted(inviteCode);
    const offer = { v: PROTOCOL_VERSION, type: "rtc_offer", fromPeerId: member.hostPeerId, sdp: "v=0" } as const;
    host.sendFromHost({ ...offer, toPeerId: `peer-${"0".repeat(32)}` });
    host.sendFromHost({ ...offer, toPeerId: member.peerId });
    const frame = await member.next("relay_encrypted_frame", 1);
    expect(member.open(member.key, frame)).toMatchObject({ type: "rtc_offer", toPeerId: member.peerId });
  });
});

describe("a full session", () => {
  it("still works for all others when many members leave at once", async () => {
    const { host, inviteCode } = await appHost();
    const members = Array.from({ length: 31 }, (_, i) => appMember(`member-${i}`));
    await Promise.all(members.map(({ client }) => client.connect(inviteCode)));
    const leaving = members.splice(0, 8);
    await Promise.all(leaving.map(({ client }) => client.disconnect()));
    // Everybody else needs the new key that the host sends after each of them.
    await vi.waitFor(() => {
      const epochs = new Set(members.map(({ client }) => client.getGroupKeyEpoch()));
      expect([...epochs]).toEqual([1 + leaving.length]);
    });
    const { peerId } = keyStore("host").getSummary();
    host.sendFromHost({
      v: PROTOCOL_VERSION, type: "history_ids", after: null, upTo: null, ids: [], fromPeerId: peerId,
      toPeerId: keyStore("member-30").getSummary().peerId,
    });
    await vi.waitFor(() => expect(members.at(-1)?.events.at(-1)?.type).toBe("history_ids"));
  });
});

describe("a member of a session", () => {
  it("notices a silent relay, joins again, and gives up at some point", async () => {
    const { host, inviteCode } = await appHost();
    vi.useFakeTimers({ toFake: ["setTimeout", "setInterval", "clearTimeout", "clearInterval", "Date"] });
    const { client, states } = appMember("member");
    const { peerId } = keyStore("member").getSummary();
    client.send({ v: PROTOCOL_VERSION, type: "heartbeat", peerId, timestamp: now() }); // not connected: nothing
    await client.connect(inviteCode);
    const inside = client as unknown as { lastHeardFromHostMs: number; reconnectAttempt: number };
    const seen = inside.lastHeardFromHostMs;
    await vi.advanceTimersByTimeAsync(5_000);
    await vi.waitFor(() => expect(inside.lastHeardFromHostMs).toBeGreaterThan(seen)); // the host answered
    await vi.waitFor(() => {
      if (!states.includes("reconnecting")) {
        inside.lastHeardFromHostMs = 0;
        vi.advanceTimersByTime(5_000);
      }
      expect(states).toContain("reconnecting");
    });
    await vi.waitFor(async () => {
      await vi.advanceTimersByTimeAsync(500);
      expect(states.at(-1)).toBe("connected");
    }, { timeout: 5_000 });
    expect(host.isRunning()).toBe(true);
    inside.reconnectAttempt = 1_000;
    await relay.stop();
    await vi.waitFor(() => expect(states.at(-1)).toBe("disconnected"));
  });

  it("is told if the connection is lost before it is in the session", async () => {
    const host = await RawHost.open(url, tls.certPem, keyStore("host"));
    await host.next("relay_room_created");
    const invite = formatInternetInviteToken({
      secret: "SWARM-ABCD-ABCD-ABCD-ABCD",
      roomId: host.roomId,
      hostKeyPinB64Url: hexDigestToBase64Url(sha256Hex(host.publicKeyB64)),
      relayUrl: url,
    });
    const { client, states } = appMember("member");
    const refused = expect(client.connect(invite)).rejects.toThrow(/closed/);
    await host.next("relay_peer_connecting"); // and does not answer
    (client as unknown as { ws: { terminate(): void } }).ws.terminate();
    await refused;
    expect(states).not.toContain("reconnecting");
  });

  it("tries again while the relay is gone, until it leaves", async () => {
    const { inviteCode } = await appHost();
    const { client, states } = appMember("member");
    await client.connect(inviteCode);
    await relay.stop();
    await vi.waitFor(() => expect(states.filter((s) => s === "reconnecting").length).toBeGreaterThan(1), {
      timeout: 8_000,
    });
    await client.disconnect();
    expect(client.isConnected()).toBe(false);
  });
});

describe("a hostile host", () => {
  const inviteTo = (host: RawHost, pinned = host.publicKeyB64) =>
    formatInternetInviteToken({
      secret: "SWARM-ABCD-ABCD-ABCD-ABCD",
      roomId: host.roomId,
      hostKeyPinB64Url: hexDigestToBase64Url(sha256Hex(pinned)),
      relayUrl: url,
    });
  const fakeHost = async (name: string) => {
    const host = await RawHost.open(url, tls.certPem, keyStore(name));
    cleanups.push(async () => host.ws.terminate());
    await host.next("relay_room_created");
    return host;
  };

  it("never gets the invite secret if anything in its greeting is wrong", async () => {
    const other = generateX25519KeyPair().publicKeyB64;
    const cases: [string, Parameters<RawHost["greet"]>[0], RegExp][] = [
      ["another key", { wire: { hostPublicKeyB64: keyStore("x").getSummary().publicKeyB64 } }, /PIN_MISMATCH/],
      ["another ID", { wire: { hostPeerId: `peer-${"0".repeat(32)}` } }, /peerId does not match/],
      ["a swapped key", { wire: { hostX25519PubB64: other } }, /handshake signature/],
      ["a key that is none", { signed: { hostX25519PubB64: "A".repeat(44) } }, /key agreement failed/],
      ["another encryption", { key: generateGroupKey() }, /decrypt host challenge/],
      ["another nonce inside", { challenge: { nonce: "m".repeat(32) } }, /Invalid decrypted/],
      ["another session inside", { challenge: { sessionId: "session-0002" } }, /Invalid decrypted/],
      ["another message inside", { challenge: { type: "heartbeat_ack", timestamp: now() } }, /Invalid decrypted/],
    ];
    await Promise.all(
      cases.map(async ([name, lies, message]) => {
        const host = await fakeHost(name);
        const { client } = appMember(`joins ${name}`);
        const refused = expect(client.connect(inviteTo(host)), name).rejects.toThrow(message);
        await host.greet(lies);
        await refused;
        expect(host.received.some((m) => m.type === "relay_encrypted_frame"), name).toBe(false);
      })
    );
  });

  it("can not give a wrong group key, and an old one does not come back", async () => {
    const host = await fakeHost("host");
    const { client, events } = appMember("member");
    const joining = client.connect(inviteTo(host));
    const { key, joinerPeerId } = await host.greet();
    await host.next("relay_encrypted_frame");
    const tell = (payload: object, scope: "pairwise" | "group" = "pairwise") =>
      host.send(host.frame(key, { v: PROTOCOL_VERSION, ...payload }, scope, joinerPeerId));
    const secret = (epoch: number, bytes = 32) => ({
      groupKeyB64: Buffer.alloc(bytes, epoch).toString("base64"),
      groupKeyEpoch: epoch,
    });
    tell({
      type: "e2ee_auth_ok", sessionId: "session-0001", hostPeerId: host.peerId, peers: [],
      maxDirectMeshPeers: 8, ...secret(5),
    });
    await joining;
    const update = { type: "group_key_update", reason: "x" };
    tell({ ...update, ...secret(4) });
    tell({ ...update, ...secret(9, 31) });
    tell({ ...update, ...secret(6) });
    await vi.waitFor(() => expect(client.getGroupKeyEpoch()).toBe(6));
    tell({ ...update, ...secret(7) });
    await vi.waitFor(() => expect(client.getGroupKeyEpoch()).toBe(7));
    host.send(host.frame(Buffer.alloc(32, 5), { v: PROTOCOL_VERSION, type: "heartbeat_ack", timestamp: now() }, "group", joinerPeerId, 5));
    tell({ type: "host_shutdown", reason: "done", timestamp: now() });
    await vi.waitFor(() => expect(events.at(-1)?.type).toBe("host_shutdown"));
    expect(events.map((e) => e.type)).toEqual(["auth_ok", "host_shutdown"]);
  });

  it("does not get a member that it refused, by itself", async () => {
    const host = await fakeHost("host");
    const { client, states } = appMember("member");
    const joining = client.connect(inviteTo(host));
    const refused = expect(joining).rejects.toThrow(/Invalid group key/);
    const { key, joinerPeerId } = await host.greet();
    await host.next("relay_encrypted_frame");
    host.send(
      host.frame(
        key,
        {
          v: PROTOCOL_VERSION, type: "e2ee_auth_ok", sessionId: "session-0001", hostPeerId: host.peerId,
          peers: [], maxDirectMeshPeers: 8, groupKeyB64: "A".repeat(40), groupKeyEpoch: 1,
        },
        "pairwise",
        joinerPeerId
      )
    );
    await refused;
    expect(states.at(-1)).toBe("error");
  });
});

describe("the relay", () => {
  const raw = async (name: string, roomId = `room-${"1".repeat(32)}`, ca = tls.certPem) => {
    const joiner = await RawJoiner.connect(url, ca, keyStore(name), roomId);
    cleanups.push(async () => joiner.ws.terminate());
    return joiner;
  };

  it("opens a room only for the holder of the key, now", async () => {
    const lies = [
      { hostPeerId: `peer-${"0".repeat(32)}` },
      { timestamp: new Date(Date.now() - 3 * 60_000).toISOString() },
      { signature: `${"A".repeat(86)}==` },
    ];
    for (const lie of lies) {
      const host = await RawHost.open(url, tls.certPem, keyStore("liar"), lie);
      await host.next("relay_error");
      expect(host.errors()).toEqual(["UNAUTHORIZED"]);
      host.ws.terminate();
    }
    expect(relay.getStats().activeRooms).toBe(0);
    const host = await RawHost.open(url, tls.certPem, keyStore("host"));
    cleanups.push(async () => host.ws.terminate());
    await host.next("relay_room_created");
    host.create();
    host.send({ type: "relay_join_room", peerId: host.peerId, peerX25519PubB64: host.x25519.publicKeyB64 });
    await host.next("relay_error", 1);
    expect(host.errors()).toEqual(["INVALID_FRAME", "INVALID_FRAME"]);
  });

  it("lets only the host of a room manage it", async () => {
    const { inviteCode, roomId } = await appHost();
    const member = await (await raw("member", roomId)).admitted(inviteCode);
    const frame = member.frame(member.groupKey, "a payload", "group");
    const challenge = {
      type: "relay_host_challenge", toPeerId: member.peerId, hostPeerId: member.peerId,
      hostPublicKeyB64: member.publicKeyB64, hostX25519PubB64: member.x25519.publicKeyB64,
      sessionId: "session-0001", nonce: "n".repeat(32), handshakeSignature: "A".repeat(88),
      ivB64: frame.ivB64, ciphertextB64: "A".repeat(20), tagB64: frame.tagB64,
    };
    member.send(challenge);
    member.send({ type: "relay_admit_peer", peerId: member.peerId });
    member.send({ type: "relay_evict_peer", peerId: member.peerId, reason: "x" });
    member.send({ type: "relay_close_room", reason: "x" });
    member.send({ ...member.frame(member.key, "a payload", "pairwise") }); // pairwise to everybody
    member.send({ type: "relay_pong", timestamp: now() }); // nothing for a relay
    member.ws.send("{");
    await vi.waitFor(() => expect(member.errors()).toHaveLength(6));
    expect(member.errors()).toEqual([...Array(4).fill("UNAUTHORIZED"), "INVALID_FRAME", "INVALID_FRAME"]);
    expect(relay.getStats().activeRooms).toBe(1);
    member.send({ ...frame, toPeerId: `peer-${"0".repeat(32)}` }); // to nobody
    member.send({ type: "relay_ping", timestamp: now() });
    await member.next("relay_pong");

    const stranger = await raw("stranger", roomId);
    stranger.send(stranger.frame(generateGroupKey(), "a payload", "group"));
    await stranger.next("relay_error");
    expect(stranger.errors()).toEqual(["UNAUTHORIZED"]);
  });

  it("ignores a host that manages peers who are not there, and closes its room on request", async () => {
    const host = await RawHost.open(url, tls.certPem, keyStore("host"));
    cleanups.push(async () => host.ws.terminate());
    await host.next("relay_room_created");
    const peerId = `peer-${"0".repeat(32)}`;
    host.send({ type: "relay_admit_peer", peerId });
    host.send({ type: "relay_evict_peer", peerId, reason: "x" });
    const pending = await raw("pending", host.roomId);
    pending.join();
    await host.next("relay_peer_connecting");
    host.send({ type: "relay_close_room", reason: "" });
    await vi.waitFor(() => expect(pending.errors()).toEqual(["HOST_OFFLINE"]));
    host.send(host.frame(generateGroupKey(), "a payload", "group"));
    await host.next("relay_error");
    expect(host.errors()).toEqual(["ROOM_NOT_FOUND"]);
    const late = await raw("late", host.roomId);
    late.join();
    await vi.waitFor(() => expect(late.closed).toBe(true));
    expect(late.errors()).toEqual(["ROOM_NOT_FOUND"]);
  });

  it("limits rooms, members, messages and connections", async () => {
    await relay.stop();
    await startRelay({
      maxRooms: 1, maxPeersPerRoom: 2, maxMessagesPerSecondPerSocket: 5, maxConnectionsPerMinutePerIp: 6,
    });
    const host = await RawHost.open(url, tls.certPem, keyStore("host"));
    await host.next("relay_room_created");
    const second = await RawHost.open(url, tls.certPem, keyStore("second"));
    await second.next("relay_error");
    expect(second.errors()).toEqual(["SERVER_BUSY"]);
    const [one, two] = [await raw("one", host.roomId), await raw("two", host.roomId)];
    one.join();
    await host.next("relay_peer_connecting");
    two.join();
    await vi.waitFor(() => expect(two.closed).toBe(true));
    expect(two.errors()).toEqual(["ROOM_FULL"]);
    const posing = await RawJoiner.connect(url, tls.certPem, keyStore("host"), host.roomId);
    posing.join();
    await vi.waitFor(() => expect(posing.closed).toBe(true));
    expect(posing.errors()).toEqual(["UNAUTHORIZED"]);
    for (let i = 0; i < 12; i++) one.send({ type: "relay_ping", timestamp: now() });
    await vi.waitFor(() => expect(one.errors().length).toBeGreaterThan(0));
    expect(new Set(one.errors())).toEqual(new Set(["RATE_LIMITED"]));
    await raw("six");
    const seventh = await raw("seven").catch(() => null);
    await vi.waitFor(() => expect(seventh?.closed ?? true).toBe(true));
  });

  it("forgets silent sockets, idle rooms and old rooms", async () => {
    for (const [options, after, reason] of [
      [{}, 60_000, "silent"],
      [{ idleRoomTtlMs: 120_000 }, 121_000, "idle"],
      [{ maxRoomAgeMs: 120_000 }, 121_000, "old"],
    ] as const) {
      await relay.stop();
      await startRelay(options);
      const host = await RawHost.open(url, tls.certPem, keyStore(reason));
      await host.next("relay_room_created");
      const sweep = () => (relay as unknown as { sweepIdleRooms(): void }).sweepIdleRooms();
      sweep();
      expect(relay.getStats().activeRooms).toBe(1);
      const clock = vi.spyOn(Date, "now").mockReturnValue(Date.now() + after);
      if (reason !== "silent") {
        host.send({ type: "relay_ping", timestamp: now() });
        await host.next("relay_pong");
      }
      sweep();
      clock.mockRestore();
      await vi.waitFor(() => expect(host.closed, reason).toBe(true));
      await vi.waitFor(() => expect(relay.getStats().activeRooms, reason).toBe(0));
    }
  });

  it("answers its health check, and nothing else over plain requests", async () => {
    await relay.stop();
    relay = new SwarmSecRelayServer();
    const { port } = await relay.start(0, "127.0.0.1");
    cleanups.push(() => relay.stop());
    const health = await fetch(`http://127.0.0.1:${port}/healthz`);
    expect(await health.json()).toEqual({ status: "ok", activeRooms: 0, activeConnections: 0 });
    expect((await fetch(`http://127.0.0.1:${port}/`)).status).toBe(426);
    const second = new SwarmSecRelayServer();
    await expect(second.start(port, "127.0.0.1")).rejects.toThrow(/EADDRINUSE/);
    await relay.start(0, "127.0.0.1"); // a second start replaces the first
    expect(relay.port).not.toBe(0);
  });
});

it("a relay that never answers is given up", async () => {
  const silent = appMember("member", 300);
  const host = await RawHost.open(url, tls.certPem, keyStore("host"));
  await host.next("relay_room_created");
  const invite = formatInternetInviteToken({
    secret: "SWARM-ABCD-ABCD-ABCD-ABCD",
    roomId: host.roomId,
    hostKeyPinB64Url: hexDigestToBase64Url(sha256Hex(host.publicKeyB64)),
  });
  await expect(silent.client.connect(invite, url)).rejects.toThrow(/Timed out/);
  await expect(silent.client.connect("junk")).rejects.toThrow(/must have format/);
  await expect(silent.client.reconnect()).rejects.toThrow(/Timed out/);
  await expect(appMember("new").client.reconnect()).rejects.toThrow(/No previous/);
});
