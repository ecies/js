import { bytesToHex } from "@noble/hashes/utils";
import { describe, expect, it } from "vitest";

import { decodeHex, deriveKey } from "../../src/utils";

describe("test known hash", () => {
  it("tests hkdf", () => {
    const knownKey = decodeHex(
      "0x8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
    );
    expect(knownKey).toStrictEqual(
      deriveKey(decodeHex("0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"))
    );
  });
});

// Each Uint8Array that fn zeroes with fill(0), as it was just before
function zeroedBy(fn: () => void): Uint8Array[] {
  const zeroed: Uint8Array[] = [];
  const fill = Uint8Array.prototype.fill;
  Uint8Array.prototype.fill = function (this: Uint8Array, ...args: Parameters<typeof fill>) {
    if (args.length === 1 && args[0] === 0) {
      zeroed.push(Uint8Array.from(this));
    }
    return fill.apply(this, args);
  };
  try {
    fn();
  } finally {
    Uint8Array.prototype.fill = fill;
  }
  return zeroed;
}

// The PRK that HKDF extracts gives the derived key, and noble's one-step hkdf leaves it in
// memory. Vectors from RFC 5869, A.1 and A.3.
describe("deriveKey zeroes the HKDF PRK", () => {
  const master = decodeHex("0b".repeat(22));

  it.each([
    {
      name: "with a salt and info",
      salt: decodeHex("000102030405060708090a0b0c"),
      info: decodeHex("f0f1f2f3f4f5f6f7f8f9"),
      prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
      key: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
    },
    {
      name: "without a salt or info",
      salt: undefined,
      info: undefined,
      prk: "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
      key: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
    },
  ])("$name", ({ salt, info, prk, key }) => {
    let derived = new Uint8Array();
    const zeroed = zeroedBy(() => {
      derived = deriveKey(master, salt, info);
    });

    expect(zeroed.map((z) => bytesToHex(z)).filter((z) => z === prk)).toHaveLength(1);
    expect(derived).toStrictEqual(decodeHex(key));
    expect(master).toStrictEqual(decodeHex("0b".repeat(22)));
  });
});
