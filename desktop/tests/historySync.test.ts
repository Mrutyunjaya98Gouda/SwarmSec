import { describe, expect, it, vi } from "vitest";
import { HistorySync, splitIntoRanges, type HistoryIds } from "@renderer/lib/historySync";
import {
  DirectChannelMessageSchema,
  MAX_HISTORY_IDS,
  MAX_SIGNALING_MESSAGE_BYTES,
  PROTOCOL_VERSION,
} from "@shared/protocol";
import { sha256Hex } from "@shared/hash";
import type { SignedThreatMessage } from "@shared/reports";

const message = (n: number) =>
  ({
    envelope: { message_id: `msg-${sha256Hex(`message ${n}`)}` },
    payload: { description: "x".repeat(400) },
  }) as unknown as SignedThreatMessage;

const numbers = (from: number, to: number) =>
  Array.from({ length: to - from }, (_, i) => message(from + i));

/** Two peers with their own stores and a link that can be made to lose or count traffic. */
function pair(a: SignedThreatMessage[], b: SignedThreatMessage[]) {
  const stores = { a: new Map(), b: new Map() } as Record<string, Map<string, SignedThreatMessage>>;
  for (const m of a) stores.a.set(m.envelope.message_id, m);
  for (const m of b) stores.b.set(m.envelope.message_id, m);
  const stats = { delivered: 0, largest: 0, dropAll: false };
  const sides: Record<string, HistorySync> = {};
  const make = (self: string, other: string) =>
    new HistorySync({
      load: async () => [...stores[self].values()],
      batchDelayMs: 0,
      silenceTimeoutMs: 50,
      onError: (error) => {
        throw error;
      },
      send: async (_peer, msg) => {
        stats.largest = Math.max(stats.largest, JSON.stringify(msg).length);
        if (stats.dropAll) return;
        setTimeout(() => {
          if (msg.type === "history_ids") {
            void sides[other].onIds(self, msg);
            return;
          }
          for (const m of msg.messages) {
            stats.delivered += 1;
            stores[other].set(m.envelope.message_id, m);
          }
          sides[other].onBatch(self, msg.done);
        });
      },
    });
  sides.a = make("a", "b");
  sides.b = make("b", "a");
  return { stores, stats, sides };
}

const settled = (check: () => void) => vi.waitFor(check, 3000);

describe("history exchange", () => {
  it("brings two peers to the same messages without sending any twice", async () => {
    const { stores, stats, sides } = pair(numbers(0, 1000), numbers(400, 1700));
    sides.a.connected("b");
    sides.b.connected("a");
    await settled(() => {
      expect(stores.a.size).toBe(1700);
      expect(stores.b.size).toBe(1700);
    });
    expect(stats.delivered).toBe(400 + 700);
    expect(stats.largest).toBeLessThan((MAX_SIGNALING_MESSAGE_BYTES * 3) / 4); // the relay adds base64
  });

  it("covers every possible ID exactly once with its ranges", () => {
    for (const count of [0, 1, MAX_HISTORY_IDS, MAX_HISTORY_IDS + 1, 3 * MAX_HISTORY_IDS]) {
      const ids = numbers(0, count).map((m) => m.envelope.message_id).sort();
      const ranges = splitIntoRanges(ids);
      expect(ranges.flatMap((r) => r.ids)).toEqual(ids);
      expect(ranges[0].after).toBeNull();
      expect(ranges.at(-1)?.upTo).toBeNull();
      for (let i = 1; i < ranges.length; i++) expect(ranges[i].after).toBe(ranges[i - 1].upTo);
      for (const range of ranges) {
        const wire = { v: PROTOCOL_VERSION, type: "history_ids", ...range };
        expect(DirectChannelMessageSchema.safeParse(wire).success).toBe(true);
      }
    }
  });

  it("does not let a peer make us send our history again and again", async () => {
    const { stats, sides } = pair(numbers(0, 200), []);
    const everything: HistoryIds = { after: null, upTo: null, ids: [] };
    await sides.a.onIds("b", everything); // not connected
    sides.a.connected("b");
    await Promise.all(Array.from({ length: 20 }, () => sides.a.onIds("b", everything)));
    for (let i = 0; i < 5; i++) await sides.a.onIds("b", everything);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(stats.delivered).toBe(200);
  });

  it("asks again when the first question got lost", async () => {
    const { stores, stats, sides } = pair([], numbers(0, 3));
    sides.b.connected("a");
    stats.dropAll = true;
    sides.a.connected("b");
    setTimeout(() => (stats.dropAll = false), 20);
    await settled(() => expect(stores.a.size).toBe(3));
  });

  it("goes on with the next peer when one does not answer", async () => {
    const { sides, stats, stores } = pair([], numbers(0, 3));
    stats.dropAll = true;
    sides.b.connected("a");
    sides.a.connected("silent");
    await new Promise((resolve) => setTimeout(resolve, 20));
    stats.dropAll = false;
    sides.a.connected("b");
    await settled(() => expect(stores.a.size).toBe(3));
  });
});
