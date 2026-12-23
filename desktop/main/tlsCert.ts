/**
 * Ephemeral per-session X.509v3 TLS identity for the LAN Host `wss://` server.
 *
 * Uses pure Node.js `node:crypto` (no external `openssl` CLI dependency) to generate
 * a fresh P-256 key pair and self-signed X.509v3 certificate whose SHA-256
 * fingerprint is embedded in the session invite token for strict client pinning.
 */

import crypto from "node:crypto";

export interface EphemeralTlsIdentity {
  keyPem: string;
  certPem: string;
  certDer: Buffer;
  fingerprintHex: string;
  fingerprintB64Url: string;
  fingerprintColon: string;
}

function encodeDerLength(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const bytes: number[] = [];
  let remaining = len;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, body: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(body.length), body]);
}

function derSequence(...items: Buffer[]): Buffer {
  return derTlv(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTlv(0x31, Buffer.concat(items));
}

function derOid(bytes: number[]): Buffer {
  return derTlv(0x06, Buffer.from(bytes));
}

function derUtf8String(value: string): Buffer {
  return derTlv(0x0c, Buffer.from(value, "utf8"));
}

function derUtcTime(date: Date): Buffer {
  const iso = date.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z";
  return derTlv(0x17, Buffer.from(iso, "ascii"));
}

function derInteger(raw: Buffer): Buffer {
  // DER wants the shortest form: no leading zeros, except one that keeps the number positive.
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0) start += 1;
  const digits = raw.subarray(start);
  return derTlv(0x02, digits[0] & 0x80 ? Buffer.concat([Buffer.from([0]), digits]) : digits);
}

function derBitString(raw: Buffer): Buffer {
  return derTlv(0x03, Buffer.concat([Buffer.from([0x00]), raw]));
}

function wrapPem(label: string, der: Buffer): string {
  const b64 = der.toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function encodeSanExtension(sanDns: string[], sanIps: string[]): Buffer {
  const generalNames: Buffer[] = [];
  for (const dns of sanDns) {
    // dNSName [2] IMPLICIT IA5String
    generalNames.push(derTlv(0x82, Buffer.from(dns, "ascii")));
  }
  for (const ip of sanIps) {
    const octets = ip.split(".").map((n) => Number(n));
    if (octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      // iPAddress [7] IMPLICIT OCTET STRING
      generalNames.push(derTlv(0x87, Buffer.from(octets)));
    }
  }
  const sanValue = derSequence(...generalNames);
  // OID 2.5.29.17 = subjectAltName (55 1d 11)
  const ext = derSequence(derOid([0x55, 0x1d, 0x11]), derTlv(0x04, sanValue));
  // extensions [3] EXPLICIT SEQUENCE OF Extension
  return derTlv(0xa3, derSequence(ext));
}

export function generateEphemeralTlsIdentity(
  commonName = "swarmsec-lan-host",
  options?: { sanDns?: string[]; sanIps?: string[] }
): EphemeralTlsIdentity {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = publicKey.export({ type: "spki", format: "der" });

  // Not Ed25519: Electron's TLS library, BoringSSL, refuses such certificates, although Node accepts
  // them. OID 1.2.840.10045.4.3.2 = ecdsa-with-SHA256, OID 2.5.4.3 = commonName.
  const signatureAlgorithm = derSequence(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const name = derSequence(derSet(derSequence(derOid([0x55, 0x04, 0x03]), derUtf8String(commonName))));

  const notBefore = new Date(Date.now() - 5 * 60_000);
  const notAfter = new Date(Date.now() + 7 * 86_400_000);
  const validity = derSequence(derUtcTime(notBefore), derUtcTime(notAfter));

  const serial = derInteger(crypto.randomBytes(16));
  const versionV3 = derTlv(0xa0, derInteger(Buffer.from([0x02])));

  const hasSan =
    (options?.sanDns && options.sanDns.length > 0) ||
    (options?.sanIps && options.sanIps.length > 0);
  const extensions = hasSan
    ? [encodeSanExtension(options?.sanDns ?? [], options?.sanIps ?? [])]
    : [];

  const tbs = derSequence(versionV3, serial, signatureAlgorithm, name, validity, name, spki, ...extensions);
  const signature = crypto.sign("sha256", tbs, privateKey);
  const certDer = derSequence(tbs, signatureAlgorithm, derBitString(signature));

  const certPem = wrapPem("CERTIFICATE", certDer);
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  // Self-check that Node's X509 parser accepts the DER structure cleanly
  const x509 = new crypto.X509Certificate(certPem);
  const fingerprintHex = crypto.createHash("sha256").update(x509.raw).digest("hex");
  const fingerprintB64Url = Buffer.from(fingerprintHex, "hex").toString("base64url");
  const fingerprintColon =
    fingerprintHex.toUpperCase().match(/.{1,2}/g)?.join(":") ?? fingerprintHex.toUpperCase();

  return {
    keyPem,
    certPem,
    certDer: x509.raw,
    fingerprintHex,
    fingerprintB64Url,
    fingerprintColon,
  };
}
