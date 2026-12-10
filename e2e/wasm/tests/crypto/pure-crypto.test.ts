import {
  type PublicKey,
  PublicKeyEncryptionAlgorithm,
  PureCrypto,
  UnsignedSharedKeyNamespace,
} from "@bitwarden/sdk-internal";

// `PureCrypto` lives in `bitwarden-wasm-internal` and is exported to WASM only, so the Swift and
// Kotlin suites have no counterpart to these tests.

// `SymmetricKey` is exposed across the FFI as a base64-encoded `Tagged<string>`.
const decode = (key: unknown): Buffer => Buffer.from(key as unknown as string, "base64");

describe("PureCrypto.make_aes256_cbc_hmac_key", () => {
  it("generates a 64-byte AES256-CBC-HMAC key", () => {
    const key = PureCrypto.make_aes256_cbc_hmac_key();

    // AES256-CBC-HMAC keys are 64 bytes: a 32-byte encryption key + a 32-byte MAC key.
    expect(decode(key).length).toBe(64);
  });

  it("produces a distinct key on each call", () => {
    const first = PureCrypto.make_aes256_cbc_hmac_key();
    const second = PureCrypto.make_aes256_cbc_hmac_key();

    // Two independently generated keys are overwhelmingly unlikely to collide.
    expect(decode(first).equals(decode(second))).toBe(false);
  });
});

describe("PureCrypto.make_public_key_encryption_private_key", () => {
  it("generates a key pair that encapsulates and decapsulates a symmetric key", () => {
    const decapsulationKey = PureCrypto.make_public_key_encryption_private_key(
      PublicKeyEncryptionAlgorithm.RsaOaepSha1,
    );
    // `PublicKey` is exposed across the FFI as a base64-encoded `Tagged<string>`.
    const encapsulationKey = Buffer.from(
      PureCrypto.derive_public_key_encryption_public_key(decapsulationKey),
    ).toString("base64") as unknown as PublicKey;
    const sharedKey = PureCrypto.make_aes256_cbc_hmac_key();

    const encapsulated = PureCrypto.encapsulate_key_unsigned(
      sharedKey,
      encapsulationKey,
      UnsignedSharedKeyNamespace.OrganizationKey,
    );
    const decapsulated = PureCrypto.decapsulate_key_unsigned(
      encapsulated,
      decapsulationKey,
      UnsignedSharedKeyNamespace.OrganizationKey,
    );

    expect(decapsulated).toEqual(sharedKey);
  });
});

describe("PureCrypto.derive_public_key_encryption_public_key", () => {
  it("rejects an invalid key", () => {
    const notAKey = new TextEncoder().encode("not a key");

    expect(() => PureCrypto.derive_public_key_encryption_public_key(notAKey)).toThrow();
  });
});

describe("PureCrypto key pair wrapping", () => {
  it("round-trips a decapsulation key", () => {
    const wrappingKey = PureCrypto.make_user_key_aes256_cbc_hmac();
    const decapsulationKey = PureCrypto.make_public_key_encryption_private_key(
      PublicKeyEncryptionAlgorithm.RsaOaepSha1,
    );

    const wrapped = PureCrypto.wrap_public_key_encryption_private_key(
      decapsulationKey,
      wrappingKey,
    );
    const unwrapped = PureCrypto.unwrap_public_key_encryption_private_key(wrapped, wrappingKey);

    expect(unwrapped).toEqual(decapsulationKey);
  });

  it("round-trips an encapsulation key", () => {
    const wrappingKey = PureCrypto.make_user_key_aes256_cbc_hmac();
    const encapsulationKey = PureCrypto.derive_public_key_encryption_public_key(
      PureCrypto.make_public_key_encryption_private_key(PublicKeyEncryptionAlgorithm.RsaOaepSha1),
    );

    const wrapped = PureCrypto.wrap_public_key_encryption_public_key(encapsulationKey, wrappingKey);
    const unwrapped = PureCrypto.unwrap_public_key_encryption_public_key(wrapped, wrappingKey);

    expect(unwrapped).toEqual(encapsulationKey);
  });

  it("fails to unwrap a decapsulation key under a different wrapping key", () => {
    const decapsulationKey = PureCrypto.make_public_key_encryption_private_key(
      PublicKeyEncryptionAlgorithm.RsaOaepSha1,
    );
    const wrappingKey = PureCrypto.make_user_key_aes256_cbc_hmac();
    const otherKey = PureCrypto.make_user_key_aes256_cbc_hmac();

    const wrapped = PureCrypto.wrap_public_key_encryption_private_key(
      decapsulationKey,
      wrappingKey,
    );

    expect(() => PureCrypto.unwrap_public_key_encryption_private_key(wrapped, otherKey)).toThrow();
  });

  it("fails to unwrap an encapsulation key under a different wrapping key", () => {
    const encapsulationKey = PureCrypto.derive_public_key_encryption_public_key(
      PureCrypto.make_public_key_encryption_private_key(PublicKeyEncryptionAlgorithm.RsaOaepSha1),
    );
    const wrappingKey = PureCrypto.make_user_key_aes256_cbc_hmac();
    const otherKey = PureCrypto.make_user_key_aes256_cbc_hmac();

    const wrapped = PureCrypto.wrap_public_key_encryption_public_key(encapsulationKey, wrappingKey);

    expect(() => PureCrypto.unwrap_public_key_encryption_public_key(wrapped, otherKey)).toThrow();
  });
});
