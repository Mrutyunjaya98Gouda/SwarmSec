/**
 * Brings two peers to the same set of messages after they connect. Live messages reach only the
 * peers that are online, so without this a late or interrupted peer would rank on less evidence.
 *
 * A peer lists the IDs it has, in ranges of the sorted order. The other one answers each range with
 * the messages that are missing in it. Both sides do this. The receiver checks every message like
 * a live one, so a peer can hold messages back but can't change or invent any.
 */

import { MAX_HISTORY_BATCH_BYTES, MAX_HISTORY_IDS } from "@shared/protocol";
import type { SignedThreatMessage } from "@shared/reports";

export interface HistoryIds {
  after: string | null;
  upTo: string | null;
  ids: string[];
}
export interface HistoryBatch {
  messages: SignedThreatMessage[];
  done: boolean;
}

interface HistoryOptions {
  load: () => Promise<SignedThreatMessage[]>;
  send: (
    peerId: string,
    message: ({ type: "history_ids" } & HistoryIds) | ({ type: "history_batch" } & HistoryBatch)
  ) => Promise<void>;
  onError: (error: unknown) => void;
  /** The relay accepts 30 frames per second from one connection. */
  batchDelayMs?: number;
  silenceTimeoutMs?: number;
}

/** More open requests than any honest peer has. It asks for one range at a time. */
const MAX_OPEN_REQUESTS = 2;

/** For a peer that does not answer. */
const MAX_ATTEMPTS = 3;

export function splitIntoRanges(sortedIds: string[]): HistoryIds[] {
  const ranges: HistoryIds[] = [];
  let after: string | null = null;
  for (let i = 0; i + MAX_HISTORY_IDS < sortedIds.length; i += MAX_HISTORY_IDS) {
    const ids = sortedIds.slice(i, i + MAX_HISTORY_IDS);
    const upTo = ids[ids.length - 1];
    ranges.push({ after, upTo, ids });
    after = upTo;
  }
  const rest = sortedIds.slice(ranges.length * MAX_HISTORY_IDS);
  return [...ranges, { after, upTo: null, ids: rest }];
}

export class HistorySync {
  private readonly peers = new Set<string>();
  private readonly waiting: { peerId: string; attempt: number }[] = [];
  private running = false;
  private answer: { peerId: string; batch: (done: boolean) => void } | null = null;
  /** What each peer already got from us in this session. It can't make us send it twice. */
  private readonly sent = new Map<string, Set<string>>();
  private readonly openRequests = new Map<string, number>();

  constructor(private readonly options: HistoryOptions) {}

  /** Asks this peer for what we miss, once per connection. One peer at a time, to avoid copies. */
  public connected(peerId: string): void {
    if (this.peers.has(peerId)) return;
    this.peers.add(peerId);
    this.waiting.push({ peerId, attempt: 1 });
    this.run().catch(this.options.onError);
  }

  public disconnected(peerId: string): void {
    this.peers.delete(peerId);
    this.sent.delete(peerId);
    if (this.answer?.peerId === peerId) this.answer.batch(true);
  }

  private async run(): Promise<void> {
    if (this.running) return;
    this.running = true;
    try {
      for (let next = this.waiting.shift(); next; next = this.waiting.shift()) {
        const { peerId, attempt } = next;
        const ids = (await this.options.load()).map((m) => m.envelope.message_id);
        // By code units, like the comparisons with the ends of a range. A locale may differ.
        ids.sort((a, b) => (a < b ? -1 : 1));
        for (const range of splitIntoRanges(ids)) {
          if (!this.peers.has(peerId)) break;
          if (await this.ask(peerId, range)) continue;
          if (attempt < MAX_ATTEMPTS) this.waiting.push({ peerId, attempt: attempt + 1 });
          break;
        }
      }
    } finally {
      this.running = false;
    }
  }

  private async ask(peerId: string, range: HistoryIds): Promise<boolean> {
    const { send, silenceTimeoutMs = 10_000 } = this.options;
    const answered = new Promise<boolean>((resolve) => {
      let timer = setTimeout(() => resolve(false), silenceTimeoutMs);
      this.answer = {
        peerId,
        batch: (done) => {
          clearTimeout(timer);
          if (done) resolve(true);
          else timer = setTimeout(() => resolve(false), silenceTimeoutMs);
        },
      };
    });
    await send(peerId, { type: "history_ids", ...range });
    const ok = await answered;
    this.answer = null;
    return ok;
  }

  /** Call this after the messages of the batch were handed on. */
  public onBatch(peerId: string, done: boolean): void {
    if (this.answer?.peerId === peerId) this.answer.batch(done);
  }

  public async onIds(peerId: string, range: HistoryIds): Promise<void> {
    const open = this.openRequests.get(peerId) ?? 0;
    if (!this.peers.has(peerId) || open >= MAX_OPEN_REQUESTS) return;
    this.openRequests.set(peerId, open + 1);
    try {
      await this.sendMissing(peerId, range);
    } finally {
      this.openRequests.set(peerId, (this.openRequests.get(peerId) ?? 1) - 1);
    }
  }

  private async sendMissing(peerId: string, { after, upTo, ids }: HistoryIds): Promise<void> {
    const { load, send, batchDelayMs = 100 } = this.options;
    const sent = this.sent.get(peerId) ?? new Set<string>();
    this.sent.set(peerId, sent);
    const theirs = new Set(ids);
    const missing = (await load()).filter(({ envelope: { message_id: id } }) => {
      const inRange = (after === null || id > after) && (upTo === null || id <= upTo);
      return inRange && !theirs.has(id) && !sent.has(id);
    });

    // Before the first await, so that a second request at the same time gets nothing twice.
    for (const message of missing) sent.add(message.envelope.message_id);

    let batch: SignedThreatMessage[] = [];
    let bytes = 0;
    const flush = async (done: boolean) => {
      await send(peerId, { type: "history_batch", messages: batch, done });
      batch = [];
      bytes = 0;
      if (!done) await new Promise((resolve) => setTimeout(resolve, batchDelayMs));
    };
    for (const message of missing) {
      const size = new TextEncoder().encode(JSON.stringify(message)).byteLength;
      if (batch.length > 0 && (bytes + size > MAX_HISTORY_BATCH_BYTES || batch.length === 100)) {
        await flush(false);
        if (!this.peers.has(peerId)) return;
      }
      batch.push(message);
      bytes += size;
    }
    await flush(true);
  }
}
