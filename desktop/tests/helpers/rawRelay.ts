/** Speaks the relay protocol by hand, so that a test can do what the app never would. */

import crypto from "node:crypto";
import { vi } from "vitest";
import { WebSocket } from "ws";
import { joinProof, PROTOCOL_VERSION } from "@shared/protocol";
import { RELAY_PROTOCOL_VERSION } from "@shared/relayProtocol";
import {
  decryptFramePayload,
  derivePairwiseKey,
  encryptFramePayload,
  generateX25519KeyPair,
} from "../../main/e2ee";
import type { IdentityKeyStore } from "../../main/keyStore";

type Json = Record<string, unknown>;
type Scope = "pairwise" | "group";

export class RawPeer {
  readonly received: Json[] = [];
  readonly peerId: string;
  readonly publicKeyB64: string;
  readonly x25519 = generateX25519KeyPair();
  closed = false;

  protected constructor(
    readonly ws: WebSocket,
    readonly keys: IdentityKeyStore,
    readonly roomId: string
  ) {
    ({ peerId: this.peerId, publicKeyB64: this.publicKeyB64 } = keys.getSummary());
    ws.on("message", (raw) => this.received.push(JSON.parse(raw.toString()) as Json));
    ws.on("close", () => (this.closed = true));
    ws.on("error", () => {});
  }

  static async socket(url: string, ca: string, headers: Record<string, string> = {}) {
    const ws = new WebSocket(url, { ca, headers });
    await new Promise((resolve, reject) => ws.once("open", resolve).once("error", reject));
    return ws;
  }

  send(message: Json): void {
    this.ws.send(JSON.stringify({ v: RELAY_PROTOCOL_VERSION, roomId: this.roomId, ...message }));
  }

  next(type: string, skip = 0): Promise<Json> {
    return vi.waitFor(() => {
      const found = this.received.filter((m) => m.type === type)[skip];
      if (!found) throw new Error(`no ${type}, got ${this.received.map((m) => m.type).join()}`);
      return found;
    });
  }

  errors(): unknown[] {
    return this.received.filter((m) => m.type === "relay_error").map((m) => m.code);
  }

  frame(key: Buffer, payload: unknown, scope: Scope, toPeerId?: string, keyEpoch = 0): Json {
    const aad = {
      roomId: this.roomId,
      fromPeerId: this.peerId,
      toPeerId: toPeerId ?? "*",
      scope,
      keyEpoch,
    };
    return {
      type: "relay_encrypted_frame",
      fromPeerId: this.peerId,
      ...(toPeerId ? { toPeerId } : {}),
      scope,
      keyEpoch,
      ...encryptFramePayload(key, payload, aad),
    };
  }

  open(key: Buffer, frame: Json): Json {
    return decryptFramePayload(
      key,
      { ivB64: String(frame.ivB64), ciphertextB64: String(frame.ciphertextB64), tagB64: String(frame.tagB64) },
      {
        roomId: this.roomId,
        fromPeerId: String(frame.fromPeerId ?? frame.hostPeerId),
        toPeerId: String(frame.toPeerId ?? "*"),
        scope: (frame.scope ?? "pairwise") as Scope,
        keyEpoch: Number(frame.keyEpoch ?? 0),
      }
    ) as Json;
  }

  protected pairwise(otherKeyB64: unknown, otherPeerId: string): Buffer {
    return derivePairwiseKey(
      this.x25519.privateKey,
      String(otherKeyB64),
      this.roomId,
      this.peerId,
      otherPeerId
    );
  }
}

/** A joiner. After `challenge()` it holds the key that it shares with the host. */
export class RawJoiner extends RawPeer {
  key!: Buffer;
  groupKey!: Buffer;
  groupKeyEpoch = 0;
  hostPeerId = "";
  private challengeFrame!: Json;

  static async connect(url: string, ca: string, keys: IdentityKeyStore, roomId: string) {
    return new RawJoiner(await RawPeer.socket(url, ca), keys, roomId);
  }

  join(peerX25519PubB64 = this.x25519.publicKeyB64): void {
    this.send({ type: "relay_join_room", peerId: this.peerId, peerX25519PubB64 });
  }

  async challenge(): Promise<Json> {
    this.join();
    this.challengeFrame = await this.next("relay_host_challenge");
    this.hostPeerId = String(this.challengeFrame.hostPeerId);
    this.key = this.pairwise(this.challengeFrame.hostX25519PubB64, this.hostPeerId);
    return this.challengeFrame;
  }

  answer(inviteCode: string, changes: Json = {}): Json {
    const { nonce, sessionId } = this.challengeFrame;
    return {
      v: PROTOCOL_VERSION,
      type: "auth_response",
      inviteCode,
      peerId: this.peerId,
      publicKeyB64: this.publicKeyB64,
      nonceSignature: this.keys.signCanonical(
        joinProof({
          nonce: String(nonce),
          sessionId: String(sessionId),
          peerId: this.peerId,
          hostPeerId: this.hostPeerId,
          channel: this.roomId,
        })
      ),
      ...changes,
    };
  }

  toHost(payload: unknown): void {
    this.send(this.frame(this.key, payload, "pairwise", this.hostPeerId));
  }

  toGroup(payload: unknown, toPeerId?: string): void {
    this.send(this.frame(this.groupKey, payload, "group", toPeerId, this.groupKeyEpoch));
  }

  /** What the host says after the answer: "e2ee_auth_ok" or the code of the refusal. */
  async outcome(): Promise<string> {
    const said = this.open(this.key, await this.next("relay_encrypted_frame"));
    if (said.type !== "e2ee_auth_ok") return String(said.code);
    this.groupKey = Buffer.from(String(said.groupKeyB64), "base64");
    this.groupKeyEpoch = Number(said.groupKeyEpoch);
    return String(said.type);
  }

  async admitted(inviteCode: string): Promise<this> {
    await this.challenge();
    this.toHost(this.answer(inviteCode));
    const outcome = await this.outcome();
    if (outcome !== "e2ee_auth_ok") throw new Error(outcome);
    return this;
  }
}

/** A host that can lie in every field of its challenge. */
export class RawHost extends RawPeer {
  static async open(url: string, ca: string, keys: IdentityKeyStore, changes: Json = {}) {
    const roomId = `room-${crypto.randomBytes(16).toString("hex")}`;
    const host = new RawHost(await RawPeer.socket(url, ca), keys, roomId);
    host.create(changes);
    return host;
  }

  create(changes: Json = {}): void {
    const signed = {
      type: "relay_create_room",
      roomId: this.roomId,
      hostPeerId: this.peerId,
      hostX25519PubB64: this.x25519.publicKeyB64,
      timestamp: new Date().toISOString(),
      ...changes,
    };
    const signature = this.keys.signCanonical(signed);
    this.send({ ...signed, hostPublicKeyB64: this.publicKeyB64, signature, ...changes });
  }

  /** Answers the next joiner. `wire` changes the message after it is signed. */
  async greet(lies: { signed?: Json; wire?: Json; challenge?: Json; key?: Buffer } = {}) {
    const joiner = await this.next("relay_peer_connecting");
    const joinerPeerId = String(joiner.peerId);
    const key = this.pairwise(joiner.peerX25519PubB64, joinerPeerId);
    const nonce = "n".repeat(32);
    const sessionId = "session-0001";
    const signed = {
      type: "relay_host_challenge",
      roomId: this.roomId,
      sessionId,
      hostPeerId: this.peerId,
      hostPublicKeyB64: this.publicKeyB64,
      hostX25519PubB64: this.x25519.publicKeyB64,
      joinerPeerId,
      joinerX25519PubB64: joiner.peerX25519PubB64,
      nonce,
      ...lies.signed,
    };
    const inner = {
      v: PROTOCOL_VERSION,
      type: "auth_challenge",
      nonce,
      sessionId,
      hostPeerId: this.peerId,
      hostPublicKeyB64: this.publicKeyB64,
      ...lies.challenge,
    };
    const { ivB64, ciphertextB64, tagB64 } = this.frame(lies.key ?? key, inner, "pairwise", joinerPeerId);
    const { joinerPeerId: toPeerId, joinerX25519PubB64: _, ...shown } = signed;
    this.send({
      ...shown,
      toPeerId,
      handshakeSignature: this.keys.signCanonical(signed),
      ivB64,
      ciphertextB64,
      tagB64,
      ...lies.wire,
    });
    return { joinerPeerId, key };
  }
}
