import { aes256gcm } from "@ecies/ciphers/aes";
import { xchacha20 } from "@ecies/ciphers/chacha";
import { type AEAD, openPayload, sealPayload } from "@ecies/ciphers/payload";
import { randomBytes } from "@noble/ciphers/webcrypto";

import type { Config } from "../config.js";
import { XCHACHA20_NONCE_LENGTH } from "../consts.js";

export const symEncrypt = (
  config: Config,
  key: Uint8Array,
  plainText: Uint8Array,
  AAD?: Uint8Array
): Uint8Array => {
  const [aead, nonceLength] = _cipher(config);
  // ecies payload format: pk || nonce || tag || cipherText
  return sealPayload(aead, key, randomBytes(nonceLength), plainText, AAD);
};

export const symDecrypt = (
  config: Config,
  key: Uint8Array,
  cipherText: Uint8Array,
  AAD?: Uint8Array
): Uint8Array => {
  const [aead, nonceLength] = _cipher(config);
  return openPayload(aead, key, nonceLength, cipherText, AAD);
};

function _cipher(config: Config): [aead: AEAD, nonceLength: 12 | 16 | 24] {
  const algorithm = config.symmetricAlgorithm;
  if (algorithm === "aes-256-gcm") {
    return [aes256gcm, config.symmetricNonceLength];
  } else if (algorithm === "xchacha20") {
    return [xchacha20, XCHACHA20_NONCE_LENGTH];
  } else {
    throw new Error("Not implemented");
  }
}
