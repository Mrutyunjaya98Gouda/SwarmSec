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

export async function receiveMessage(
  message: SignedThreatMessage,
  transportMode: LinkMode | "simulation",
  { database, registrar, registrarUrl }: Context
): Promise<ReceivedMessageResult> {
  const check = verifyMessage(message);
  const refusal = check.ok ? database.refusal(message) : check.reason;
  if (refusal !== null) {
    logger.warn("Refused a message", { reason: refusal });
    return { stored: false, reason: refusal };
  }
  database.saveMessage(message, transportMode);
  const { registrar_credential_id: credentialId, sender_public_key_b64: publicKey } =
    message.envelope;
  // The status is not stored. This only gives a new credential the chance to be known already.
  if (credentialId) await registrar.checkCredential(credentialId, publicKey, registrarUrl);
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
