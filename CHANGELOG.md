# Changelog

## 0.5.3

- Bump dependencies
- Wipe the HKDF pseudorandom key (PRK) in `deriveKey` once it's used, best effort. The PRK gives the derived key, and noble's `hkdf` left it in memory
- Use `sealPayload` and `openPayload` from `@ecies/ciphers` 0.2.8. The payload format doesn't change
  - With `aes-256-gcm`, `encrypt` and `decrypt` now refuse a `symmetricNonceLength` other than 12, 16 or 24. The type allows only 12 and 16, but a JavaScript caller could set any length

## 0.5.2

- Bump dependencies
- Add an optional `aad` parameter to `encrypt` and `decrypt`, for additional authenticated data (AAD), as in `encrypt_with_config` and `decrypt_with_config` of ecies (Rust) 0.2.16+
  - The cipher authenticates the AAD, but the payload doesn't include it. You need to pass the same bytes to `decrypt`
  - No AAD and an empty one give the same payload as before

## 0.5.1

- Bump dependencies
- Wipe secrets once they're used, best effort: the HKDF input in `getSharedKey`, the shared point in `encapsulate` and `decapsulate`, the derived key in `encrypt` and `decrypt`, the ephemeral secret key in `encrypt`, and on ed25519 the two halves of the hashed secret key that noble returns to `getPublicKey` and `getSharedPoint`
  - Copies that noble and `@ecies/ciphers` make inside their own calls stay out of reach
- Refuse ed25519 public keys that are small-order or have a small-order component, in `encrypt`, `decrypt` and wherever else a public key meets a secret key
- Decode secp256k1 public keys without a scalar multiplication, making `encrypt` and `decrypt` about 4x faster
- `new PublicKey` and `new PrivateKey` now refuse anything but a `Uint8Array` on every curve
  - `new PublicKey` used to accept a hex string without `0x` on secp256k1, and keep whatever it was given as the key on x25519 and ed25519
  - `new PrivateKey` used to keep a hex string without `0x` as the key on every curve, and a bigint on secp256k1
  - Use `PublicKey.fromHex` and `PrivateKey.fromHex` for hex
- `convertPublicKeyFormat` now refuses a hex string on secp256k1
- `encrypt` now refuses data that isn't a `Uint8Array` on Node, and on Bun with `aes-256-gcm`, through `@ecies/ciphers` 0.2.7
  - It used to encrypt a string as its UTF-8 bytes there, and any other typed array or a `DataView` as its raw bytes
  - Encode a string first, such as with `new TextEncoder().encode(text)`

## 0.5.0

- API change: `encrypt/decrypt` now always returns a `Uint8Array` instead of a `Buffer`
- API change: `symEncrypt/symDecrypt` now accept an optional `Config` parameter instead of relying on the global `ECIES_CONFIG`
  - It fixed a bug caused by config discrepancy between `encrypt/decrypt` and `symEncrypt/symDecrypt`
- Remove deprecated APIs and `utils` re-exports
- Bump dependencies
- Bump emitted JavaScript target to es2021

## 0.4.18

- Bump dependencies
- Prepare for v0.5.0
  - API change: Return a Node.js `Buffer` only when available (otherwise a `Uint8Array`)

## 0.4.17

- Bump dependencies
- Prepare for ESM

## 0.4.16

- Bump dependencies
- Drop Node 18 support
- Remove deprecated `@noble/curves` usage

## 0.4.15

- Bump dependencies
- Revamp documentation
- Make `curve` configurable in `keys` and `utils` via argument

## 0.4.14

- Bump dependencies
- Add details
- Revamp documentation

## 0.4.13

- Bump dependencies

## 0.4.12

- Add `PublicKey.toBytes` and deprecate `PublicKey.compressed` and `PublicKey.uncompressed`
- Save uncompressed public key data for secp256k1

## 0.4.11

- Revamp encapsulate/decapsulate
- Revamp symmetric encryption/decryption
- Revamp elliptic utils
- Add browser tests

## 0.4.10

- Fix commonjs build

## 0.4.9

- Add examples
- Update documentation
- Migrate to [vitest](https://vitest.dev/)
- Export all modules to allow full customization
- Introduce [`@ecies/ciphers`](https://github.com/ecies/js-ciphers) as symmetric cipher adapter for different platforms
  - Use pure JS (`@noble/ciphers`) AES implementation if running in browsers to improve compatibility
  - Use `node:crypto`'s chacha20 implementation on Node runtime to improve performance

## 0.4.1 ~ 0.4.8

- Revamp util functions
- Drop Node 16 support
- Support curve25519 (x25519 and ed25519) tentatively
- Revamp browser compatibility
- Fix symmetric encryption internal types
- Add XChaCha20 as an optional encryption backend
- Add configuration for more compatibility
- Bump dependencies

## 0.4.0

- Change secp256k1 library to audited [noble-curves](https://github.com/paulmillr/noble-curves)
- Change hash library to audited [noble-hashes](https://github.com/paulmillr/noble-hashes)
- Change test library to [jest](https://jestjs.io/)
- Bump dependencies
- Drop Node 14 support

## 0.3.1 ~ 0.3.21

- Revamp tests
- Support Node 18, 20
- Drop Node 10, 12 support
- Bump dependencies
- Update documentation
- Extract constant variables and rename some parameters
- Revamp CI
- Migrate to vitest

## 0.3.0

- API change: `encrypt/decrypt` now can take both hex `string` and `Buffer`

## 0.2.0

- API change: use `HKDF-sha256` to derive shared keys instead of `sha256`
- Bump dependencies
- Update documentation

## 0.1.1 ~ 0.1.5

- Bump dependencies
- Update documentation

## 0.1.0

- First beta version release
