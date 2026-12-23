/**
 * Finds indicators that would hurt their reader: private and reserved addresses, public DNS
 * servers, and what the user's own organization uses. Blocking them breaks things, whoever
 * reports them. The score stays as it is. The same as src/swarmsec/node/known_addresses.py.
 */

import known from "../../src/swarmsec/node/known_addresses.json";
import { hostAndPath, LITERAL, trimSpace, withoutValues } from "./trust";

interface Network {
  bits: 32 | 128;
  value: bigint;
  prefix: number;
}

const ADDRESS = /ipv4-addr|ipv6-addr|domain-name|url:|network-traffic/;
const NEGATION = /!=|<>|\bnot\b/;
const WILDCARD = /[<>]|\b(like|matches|exists|issuperset)\b/;
const MORE = "more than what it names";
const OWN = "one of your own addresses";

function parseIPv4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) < 256)) return null;
  return parts.reduce((sum, p) => (sum << 8n) | BigInt(p), 0n);
}

function parseIPv6(text: string): bigint | null {
  // The last 32 bits may be written as an IPv4 address.
  const tail = /[^:]*\.[^:]*$/.exec(text)?.[0];
  if (tail !== undefined) {
    const v4 = parseIPv4(tail);
    if (v4 === null) return null;
    text = `${text.slice(0, -tail.length)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::").map((half) => (half === "" ? [] : half.split(":")));
  const written = halves.flat();
  const missing = 8 - written.length;
  if (halves.length > 2 || (halves.length === 2 ? missing < 1 : missing !== 0)) return null;
  if (!written.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  const groups = halves.length === 2 ? [...halves[0], ...Array<string>(missing).fill("0"), ...halves[1]] : written;
  return groups.reduce((sum, g) => (sum << 16n) | BigInt(`0x${g}`), 0n);
}

/** A network, or a domain name if it is none. */
function parse(text: string): Network | string {
  let name = trimSpace(text).toLowerCase();
  while (name.endsWith(".")) name = name.slice(0, -1);
  const [address, length, ...rest] = name.split("/");
  const bits = address.includes(":") ? 128 : 32;
  const value = bits === 128 ? parseIPv6(address) : parseIPv4(address);
  const prefix = length === undefined ? bits : /^\d{1,3}$/.test(length) ? Number(length) : Infinity;
  if (value === null || rest.length > 0 || prefix > bits) return name;
  if (bits === 128 && prefix >= 96 && value >> 32n === 0xffffn) {
    return { bits: 32, value: value & 0xffffffffn, prefix: prefix - 96 };
  }
  return { bits, value, prefix };
}

function overlap(a: Network | string, b: Network | string): boolean {
  if (typeof a === "string" || typeof b === "string") {
    if (typeof a !== "string" || typeof b !== "string") return false;
    return a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);
  }
  const shift = BigInt(a.bits - Math.min(a.prefix, b.prefix));
  return a.bits === b.bits && a.value >> shift === b.value >> shift;
}

const KNOWN = (known as [string, string][]).map(([address, name]) => [parse(address), name] as const);

/**
 * Says what a STIX pattern points at if that is a well-known or an own address.
 *
 * It looks at every value, whatever path and operator it stands with. A warning too many costs a
 * look, a missing one can cost the connection. Names count only in patterns about addresses,
 * because a file may be called "test".
 */
export function knownAddress(pattern: string, own: string[] = []): string | null {
  const all = [...own.filter((a) => trimSpace(a)).map((a) => [parse(a), OWN] as const), ...KNOWN];
  const structure = withoutValues(pattern);
  const isText = !pattern.includes("["); // an address without any STIX around it
  const aboutAddresses = isText || ADDRESS.test(structure);
  const values = [...pattern.matchAll(LITERAL)].flatMap(([, dot, text]) => (text === undefined || dot ? [] : [text]));
  for (const quoted of isText ? [pattern] : values) {
    let value = quoted.replace(/\\(.)/gs, "$1");
    if (structure.includes("url:value") || value.includes("://")) {
      value = hostAndPath(value)[0].replace(/:[0-9]*$/, "").replace(/^\[(.*)\]$/s, "$1");
    }
    const target = parse(value);
    if (!target || (typeof target === "string" && !aboutAddresses)) continue;
    const match = all.find(([address]) => overlap(target, address));
    if (match) return match[1];
  }
  const more = NEGATION.test(structure) || (aboutAddresses && WILDCARD.test(structure));
  return more && !isText ? MORE : null;
}
