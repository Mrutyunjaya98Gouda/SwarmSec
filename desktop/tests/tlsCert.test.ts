import crypto from "node:crypto";
import { afterEach, expect, it, vi } from "vitest";
import { generateEphemeralTlsIdentity } from "../main/tlsCert";

afterEach(() => vi.restoreAllMocks());

// One random serial number in 512 starts like the first of these. Hosting then failed.
it.each(["0001", "0000", "0080", "8000", "7f00"])("accepts a serial number that starts with %s", (start) => {
  const serial = Buffer.alloc(16, 0x11);
  Buffer.from(start, "hex").copy(serial);
  vi.spyOn(crypto, "randomBytes").mockImplementation((() => serial) as typeof crypto.randomBytes);
  const { certPem } = generateEphemeralTlsIdentity();
  expect(BigInt(`0x${new crypto.X509Certificate(certPem).serialNumber}`)).toBe(
    BigInt(`0x${serial.toString("hex")}`)
  );
});
