import * as fc from "fast-check";
import { isIPv6 } from "node:net";
import { expect, it } from "vitest";
import { knownAddress } from "@shared/knownAddresses";
import vectors from "../../tests/vectors/known_addresses.json";

it.each(vectors as [string, string[], string | null][])("the case shared with Python: %s %j", (pattern, own, expected) => {
  expect(knownAddress(pattern, own)).toBe(expected);
});

it("reads every spelling of an IPv6 address like Node", async () => {
  const group = fc.oneof(fc.constantFrom("", "0", "ffff", "g", "12345", "1.2.3.4", "1.2.3"), fc.constantFrom("a", "1f"));
  await fc.assert(
    fc.property(fc.array(group, { maxLength: 10 }), (groups) => {
      const text = groups.join(":");
      // Everything is in ::/0, so a match means that it was read as an address.
      const read = text.includes(":") && knownAddress(`[ipv6-addr:value = '${text}']`, ["::/0", "0.0.0.0/0"]) !== null;
      expect([text, read]).toEqual([text, isIPv6(text)]);
    }),
    { numRuns: 2_000 }
  );
});
