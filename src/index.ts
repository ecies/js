import { concatBytes } from "@noble/ciphers/utils";

import { type Config, ECIES_CONFIG } from "./config.js";
import { PrivateKey, PublicKey } from "./keys/index.js";

import { symDecrypt, symEncrypt } from "./utils/index.js";

/**
 * Encrypts data with a receiver's public key.
 * @description
 * In version 0.4.18, `Buffer` is returned when available, otherwise `Uint8Array`.
 * From version 0.5.0, this function will always return `Uint8Array`.
 * To preserve the pre-0.5.0 behavior of returning a `Buffer`, wrap the result with `Buffer.from(encrypt(...))`.
 *
 * @param receiverRawPK - Raw public key of the receiver, either as a hex `string` or a `Uint8Array`.
 * @param data - Data to encrypt.
 * @param config - Optional configuration, `ECIES_CONFIG` by default. `decrypt` must use the same one.
 * @param aad - Optional additional authenticated data (AAD). It's authenticated but not encrypted, and the
 * payload doesn't include it: pass the same bytes to `decrypt`.
 * @returns Encrypted payload, format: `public key || encrypted`.
 */
export function encrypt(
  receiverRawPK: string | Uint8Array,
  data: Uint8Array,
  config: Config = ECIES_CONFIG,
  aad?: Uint8Array
): Uint8Array {
  const curve = config.ellipticCurve;
  const ephemeralSK = new PrivateKey(undefined, curve);

  const receiverPK =
    receiverRawPK instanceof Uint8Array
      ? new PublicKey(receiverRawPK, curve)
      : PublicKey.fromHex(receiverRawPK, curve);

  const sharedKey = ephemeralSK.encapsulate(receiverPK, config.isHkdfKeyCompressed);
  const ephemeralPK = ephemeralSK.publicKey.toBytes(config.isEphemeralKeyCompressed);
  ephemeralSK.secret.fill(0); // best effort: the ephemeral secret gives the key

  const encrypted = symEncrypt(config, sharedKey, data, aad);
  // no try/finally: if symEncrypt throws, nothing was encrypted under the key
  sharedKey.fill(0);
  return concatBytes(ephemeralPK, encrypted);
}

/**
 * Decrypts data with a receiver's private key.
 * @description
 * In version 0.4.18, `Buffer` is returned when available, otherwise `Uint8Array`.
 * From version 0.5.0, this function will always return `Uint8Array`.
 * To preserve the pre-0.5.0 behavior of returning a `Buffer`, wrap the result with `Buffer.from(decrypt(...))`.
 *
 * @param receiverRawSK - Raw private key of the receiver, either as a hex `string` or a `Uint8Array`.
 * @param data - Data to decrypt.
 * @param config - Optional configuration, `ECIES_CONFIG` by default. It must be the one `encrypt` used.
 * @param aad - The additional authenticated data (AAD) given to `encrypt`, if any. A missing or different AAD
 * fails the same way as a tampered payload. No AAD and an empty one are the same.
 * @returns Decrypted plain text.
 */
export function decrypt(
  receiverRawSK: string | Uint8Array,
  data: Uint8Array,
  config: Config = ECIES_CONFIG,
  aad?: Uint8Array
): Uint8Array {
  const curve = config.ellipticCurve;

  const receiverSK =
    receiverRawSK instanceof Uint8Array
      ? new PrivateKey(receiverRawSK, curve)
      : PrivateKey.fromHex(receiverRawSK, curve);

  const keySize = config.ephemeralKeySize;
  const ephemeralPK = new PublicKey(data.subarray(0, keySize), curve);
  const encrypted = data.subarray(keySize);
  const sharedKey = ephemeralPK.decapsulate(receiverSK, config.isHkdfKeyCompressed);
  // receiverSK is left alone: given a Uint8Array, it holds the caller's own array
  try {
    return symDecrypt(config, sharedKey, encrypted, aad);
  } finally {
    // even when the tag check fails: the key still opens the original payload
    sharedKey.fill(0);
  }
}

export { ECIES_CONFIG } from "./config.js";
export { PrivateKey, PublicKey } from "./keys/index.js";
