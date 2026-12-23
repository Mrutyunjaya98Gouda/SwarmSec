/** Signing of our own messages, and the checks that every received message must pass. */

import { derivePeerId } from "../shared/identity";
import {
  computePayloadHash,
  deriveMessageId,
  deriveObjectId,
  REPORT_SCHEMA_VERSION,
  validateSignedMessageStructure,
  type CtiPayload,
  type SignedThreatMessage,
  type StixIndicator,
  type StixOpinion,
  type StixSighting,
} from "../shared/reports";
import { isFromTheFuture } from "../shared/trust";
import { verifyCanonicalSignature, type IdentityKeyStore } from "./keyStore";

export type NewObject =
  | Omit<StixIndicator, "id">
  | Omit<StixSighting, "id">
  | Omit<StixOpinion, "id">;

export function createSignedMessage(
  keyStore: IdentityKeyStore,
  object: NewObject,
  options: { sequenceNumber: number; timestamp: string; registrarCredentialId?: string }
): SignedThreatMessage {
  const { peerId, publicKeyB64 } = keyStore.getSummary();
  const payload = { ...object, id: deriveObjectId(publicKeyB64, object) } as CtiPayload;
  const content = {
    schema_version: REPORT_SCHEMA_VERSION,
    credential_id: peerId,
    sender_public_key_b64: publicKeyB64,
    sequence_number: options.sequenceNumber,
    timestamp: options.timestamp,
    payload_hash: computePayloadHash(payload),
    ...(options.registrarCredentialId
      ? { registrar_credential_id: options.registrarCredentialId }
      : {}),
  };
  const envelope = { ...content, message_id: deriveMessageId(content) };
  return { envelope, signature: keyStore.signCanonical(envelope), payload };
}

export function verifyMessage(
  message: SignedThreatMessage
): { ok: true } | { ok: false; reason: string } {
  const structure = validateSignedMessageStructure(message);
  if (!structure.ok) return structure;
  const { envelope, signature } = message;
  if (derivePeerId(envelope.sender_public_key_b64) !== envelope.credential_id) {
    return { ok: false, reason: "The sender ID does not belong to the sender's key." };
  }
  if (!verifyCanonicalSignature(envelope.sender_public_key_b64, envelope, signature)) {
    return { ok: false, reason: "Invalid signature." };
  }
  if (isFromTheFuture(envelope.timestamp)) {
    return { ok: false, reason: "The message is dated in the future." };
  }
  return { ok: true };
}
