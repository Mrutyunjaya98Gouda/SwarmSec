/** Decides what happens to a message from another peer. */

import type { LinkMode, ReceivedMessageResult } from "../shared/events";
import type { PeerRegistrarStatus } from "../shared/registrar";
import type { SignedThreatMessage } from "../shared/reports";
import type { SwarmSecDatabase } from "./database";
import { createLogger } from "./logger";
import { verifyMessage } from "./messages";
import type { RegistrarClient } from "./registrarClient";

const logger = createLogger("Inbox");

export async function receiveMessage(
  message: SignedThreatMessage,
  transportMode: LinkMode | "simulation",
  deps: { database: SwarmSecDatabase; registrar: RegistrarClient; registrarUrl: string }
): Promise<ReceivedMessageResult> {
  const { database, registrar, registrarUrl } = deps;
  const check = verifyMessage(message);
  const refusal = check.ok ? database.refusal(message) : check.reason;
  if (refusal !== null) {
    logger.warn("Refused a message", { reason: refusal });
    return { stored: false, reason: refusal };
  }

  const { registrar_credential_id: credentialId, sender_public_key_b64: publicKey } =
    message.envelope;
  let status: PeerRegistrarStatus = "unregistered";
  if (credentialId) {
    status = registrarUrl
      ? await registrar.verifyCredentialById(credentialId, publicKey, registrarUrl)
      : "unchecked";
  }
  database.saveMessage(message, transportMode, status);
  return { stored: true };
}

/**
 * Fetches the registrar's revocations and checks the senders that could not be checked before.
 * Returns whether the ranking may have changed. Throws if the registrar can't be reached or
 * trusted, and then what is known stays as it is.
 */
export async function syncWithRegistrar(
  database: SwarmSecDatabase,
  registrar: RegistrarClient,
  registrarUrl: string
): Promise<boolean> {
  let changed = database.setRevokedCredentials(await registrar.fetchRevokedIds(registrarUrl));
  for (const credential of database.listUncheckedCredentials()) {
    const status = await registrar.verifyCredentialById(
      credential.credentialId,
      credential.publicKeyB64,
      registrarUrl
    );
    if (status === "unchecked") continue;
    database.resolveUncheckedCredential(credential, status);
    changed = true;
  }
  return changed;
}
