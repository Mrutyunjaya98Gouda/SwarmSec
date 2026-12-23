/** Decides what happens to a message from another peer, and which stored messages count. */

import type { LinkMode, ReceivedMessageResult, StoredThreatRecord } from "../shared/events";
import { countsInRanking } from "../shared/registrar";
import type { SignedThreatMessage } from "../shared/reports";
import type { SwarmSecDatabase } from "./database";
import { createLogger } from "./logger";
import { verifyMessage } from "./messages";
import type { RegistrarClient } from "./registrarClient";

const logger = createLogger("Inbox");

interface Context {
  database: SwarmSecDatabase;
  registrar: RegistrarClient;
  registrarUrl: string;
}

/** How much is removed at once from a full store. Looking for it takes time. */
const ROOM_TO_MAKE = 1_000;
const NEXT_TRY_MS = 60_000;
const lastFailure = new WeakMap<SwarmSecDatabase, { at: number; own: number }>();

/**
 * Makes room in a full store: first what does not count anyway, then the oldest messages of the
 * senders that have the most, as long as those have more than the new sender. So a few loud members
 * can't keep the others out. Our own messages always stay.
 */
function makeRoom(sender: string, context: Context): boolean {
  const own = context.database.countFrom(sender);
  const failure = lastFailure.get(context.database);
  // Only for senders with as many messages: a loud one must not block the search for a quiet one.
  if (failure && own >= failure.own && Date.now() - failure.at < NEXT_TRY_MS) return false;
  const remove: string[] = [];
  const bySender = new Map<string, string[]>();
  const records = listRecords(context).sort((a, b) => (a.receivedAt < b.receivedAt ? -1 : 1));
  for (const { message, counts, transportMode } of records) {
    if (transportMode === "local") continue;
    const { credential_id: from, message_id: id } = message.envelope;
    if (!counts) {
      remove.push(id);
      continue;
    }
    const ids = bySender.get(from);
    if (ids) ids.push(id);
    else bySender.set(from, [id]);
  }
  const queues = [...bySender.values()].map((ids) => ({ ids, next: 0 }));
  const left = (queue: (typeof queues)[number]) => queue.ids.length - queue.next;
  while (remove.length < ROOM_TO_MAKE && queues.length > 0) {
    const loudest = queues.reduce((a, b) => (left(b) > left(a) ? b : a));
    if (left(loudest) <= own + 1) break;
    remove.push(loudest.ids[loudest.next++]);
  }
  context.database.removeMessages(remove.slice(0, ROOM_TO_MAKE));
  if (remove.length > 0) logger.warn("The store was full", { removed: Math.min(remove.length, ROOM_TO_MAKE) });
  else lastFailure.set(context.database, { at: Date.now(), own });
  return remove.length > 0;
}

export async function receiveMessage(
  message: SignedThreatMessage,
  transportMode: LinkMode | "simulation",
  context: Context
): Promise<ReceivedMessageResult> {
  const { database, registrar, registrarUrl } = context;
  const {
    credential_id: sender,
    registrar_credential_id: credentialId,
    sender_public_key_b64: publicKey,
  } = message.envelope;
  // The status is not stored. This only gives a new credential the chance to be known already.
  const lookUp = async () => {
    if (credentialId) await registrar.checkCredential(credentialId, publicKey, registrarUrl);
  };
  const check = verifyMessage(message);
  let refusal = check.ok ? database.refusal(message) : check.reason;
  if (refusal === null && database.isFull()) {
    await lookUp();
    const status = registrar.knownStatus(credentialId, publicKey, registrarUrl);
    const counts = countsInRanking(status, database.getSettings().requireRegistrarCredential);
    // Others may have arrived in the meantime. Nothing waits between these checks and the store.
    if (database.isFull() && !(counts && makeRoom(sender, context))) refusal = "The store is full.";
    else refusal = database.refusal(message);
  }
  if (refusal !== null) {
    logger.warn("Refused a message", { reason: refusal });
    return { stored: false, reason: refusal };
  }
  database.saveMessage(message, transportMode);
  await lookUp();
  return { stored: true };
}

/** All stored messages with the status that their senders have now. */
export function listRecords({ database, registrar, registrarUrl }: Context): StoredThreatRecord[] {
  const { requireRegistrarCredential } = database.getSettings();
  return database.listMessages().map((stored) => {
    const { registrar_credential_id: credentialId, sender_public_key_b64: publicKey } =
      stored.message.envelope;
    const registrarStatus = registrar.knownStatus(credentialId, publicKey, registrarUrl);
    return {
      ...stored,
      registrarStatus,
      counts: countsInRanking(registrarStatus, requireRegistrarCredential),
    };
  });
}
