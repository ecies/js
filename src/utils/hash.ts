import { concatBytes } from "@noble/ciphers/utils";
import { expand, extract } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";

export const deriveKey = (
  master: Uint8Array,
  salt?: Uint8Array,
  info?: Uint8Array
): Uint8Array => {
  // HKDF in two steps, since noble's hkdf leaves the PRK, which gives the key, in memory
  const prk = extract(sha256, master, salt);
  try {
    // 32 bytes shared secret for aes256 and xchacha20 derived from HKDF-SHA256
    return expand(sha256, prk, info, 32);
  } finally {
    prk.fill(0); // best effort
  }
};

export const getSharedKey = (...parts: Uint8Array[]): Uint8Array => {
  const master = concatBytes(...parts);
  const key = deriveKey(master);
  master.fill(0); // best effort: the HKDF input gives the key
  return key;
};
