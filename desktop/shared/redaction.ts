/**
 * Secret and sensitive-field redaction for structured logs and error reports.
 */

const SENSITIVE_KEYS = new Set([
  "invite",
  "invitecode",
  "invitesecret",
  "privatekey",
  "privatekeypem",
  "privatekeyb64",
  "groupkey",
  "groupkeyb64",
  "pairwisekey",
  "credential",
  "secret",
  "token",
  "password",
  "authorization",
]);

const INVITE_PATTERN =
  /SWARM-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}(?:\.[A-Za-z0-9_-]{2,512}){0,4}/gi;
const PEM_KEY_PATTERN = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;

export function redactString(text: string): string {
  return text
    .replace(INVITE_PATTERN, "SWARM-[REDACTED]")
    .replace(PEM_KEY_PATTERN, "[REDACTED PRIVATE KEY]");
}

export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 8) return "[TRUNCATED]";
  if (typeof value === "string") return redactString(value);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, depth + 1));
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEYS.has(key.toLowerCase())) {
        out[key] = "[REDACTED]";
      } else {
        out[key] = redactValue(val, depth + 1);
      }
    }
    return out;
  }
  return value;
}
