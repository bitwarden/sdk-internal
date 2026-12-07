import { createPrivateKey, createPublicKey, verify } from "node:crypto";

import { PublicKeyEncryptionAlgorithm, PureCrypto } from "@bitwarden/sdk-internal";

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
    const encapsulationKey = PureCrypto.derive_public_key_encryption_public_key(decapsulationKey);
    const sharedKey = PureCrypto.make_user_key_aes256_cbc_hmac();

    const encapsulated = PureCrypto.encapsulate_key_unsigned(sharedKey, encapsulationKey);
    const decapsulated = PureCrypto.decapsulate_key_unsigned(encapsulated, decapsulationKey);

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

// `PureCrypto` is exported to WASM only, so `e2e/kotlin` and `e2e/swift` have no counterpart.
// Node's crypto (OpenSSL) is the independent ML-DSA-44 implementation these tests check against.
describe("PureCrypto ML-DSA-44", () => {
  const MESSAGE = Buffer.from("authenticatorData || clientDataHash");
  const PUBLIC_KEY_LEN = 1312;

  // RFC 9881 example key (seed `00 01 … 1f`): the seed-only private key (Appendix C.1.1.1) and its
  // public key (Appendix C.2). https://www.rfc-editor.org/rfc/rfc9881#appendix-C
  const RFC9881_PRIVATE_KEY = `-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----`;
  const RFC9881_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIIFMjALBglghkgBZQMEAxEDggUhANeytHJUquDbReeTDUqY0sl9jxOX0Xidr6Fw
JLMW6b7JT8mUbULxm3mnQTu6oz5xSctC7VEVaTrAQfrLmIretf4OHYYxGEmVtZLD
l9IpTi4U+QqkFLo4JomaxD9MzKy8JumoMrlRGNXLQzy++WYLABOOCBf2HnYsonTD
atVU6yKqwRYuSrAay6HjjE79j4C2WzM9D3LlXf5xzpweu5iJ58VhBsD9c4A6Kuz+
r97XqjyyztpU0SvYzTanjPl1lDtHq9JeiArEUuV0LtHo0agq+oblkMdYwVrk0oQN
kryhpQkPQElll/yn2LlRPxob2m6VCqqY3kZ1B9Sk9aTwWZIWWCw1cvYu2okFqzWB
ZwxKAnd6M+DKcpX9j0/20aCjp2g9ZfX19/xg2gI+gmxfkhRMAvfRuhB1mHVT6pNn
/NdtmQt/qZzUWv24g21D5Fn1GH3wWEeXCaAepoNZNfpwRgmQzT3BukAbqUurHd5B
rGerMxncrKBgSNTE7vJ+4TqcF9BTj0MPLWQtwkFWYN54h32NirxyUjl4wELkKF9D
GYRsRBJiQpdoRMEOVWuiFbWnGeWdDGsqltOYWQcf3MLN51JKe+2uVOhbMY6FTo/i
svPt+slxkSgnCq/R5QRMOk/a/Z/zH5B4S46ORZYUSg2vWGUR09mWK56pWvGXtOX8
YPKx7RXeOlvvX4m9x52RBR2bKBbnT6VFMe/cHL501EiFf0drzVjyHAtlOzt2pOB2
plWaMCcYVVzGP3SFmqurkl8COGHKjND3utsocfZ9VTJtdFETWtRfShumkRj7ssij
DuyTku8/l3Bmya3VxxDMZHsVFNIX2VjHAXw+kP0gwE5nS5BIbpNwoxoAHTL0c5ee
SQZ0nn5Hf6C3RQj4pfI3gxK4PCW9OIygsP/3R4uvQrcWZ+2qyXxGsSlkPlhuWwVa
DCEZRtTzbmdb7Vhg+gQqMV2YJhZNapI3w1pfv0lUkKW9TfJIuVxKrneEtgVnMWas
QkW1tLCCoJ6TI+YvIHjFt2eDRG3v1zatOjcC1JsImESQCmGDM5e8RBmzDXqXoLOH
wZEUdMTUG1PjKpd6y28Op122W7OeWecB52lX3vby1EVZwxp3EitSBOO1whnxaIsU
7QvAuAGz5ugtzUPpwOn0F0TNmBW9G8iCDYuxI/BPrNGxtoXdWisbjbvz7ZM2cPCV
oYC08ZLQixC4+rvfzCskUY4y7qCl4MkEyoRHgAg/OwzS0Li2r2e8NVuUlAJdx7Cn
j6gOOi2/61EyiFHWB4GY6Uk2Ua54fsAlH5Irow6fUd9iptcnhM890gU5MXbfoySl
Er2Ulwo23TSlFKhnkfDrNvAUWwmrZGUbSgMTsplhGiocSIkWJ1mHaKMRQGC6RENI
bfUVIqHOiLMJhcIW+ObtF43VZ7MEoNTK+6iCooNC8XqaomrljbYwCD0sNY/fVmw/
XWKkKFZ7yeqM6VyqDzVHSwv6jzOaJQq0388gg76O77wQVeGP4VNw7ssmBWbYP/Br
IRquxDyim1TM0A+IFaJGXvC0ZRXMfkHzEk8J7/9zkwmrWLKaFFmgC85QOOk4yWeP
cusOTuX9quZtn4Vz/Jf8QrSVn0v4th14Qz6GsDNdbpGRxNi/SHs5BcEIz9asJLDO
t9y3z1H4TQ7Wh7lerrHFM8BvDZcCPZKnCCWDe1m6bLfU5WsKh8IDhiro8xW6WSXo
7e+meTaaIgJ2YVHxapZfn4Hs52zAcLVYaeTbl4TPBcgwsyQsgxI=
-----END PUBLIC KEY-----`;

  const pemToDer = (pem: string): Buffer =>
    Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");

  it("signs messages that Node's crypto verifies", () => {
    const keyPair = PureCrypto.ml_dsa_generate();

    const signature = PureCrypto.ml_dsa_sign(keyPair.private_key(), MESSAGE);

    const publicKey = createPublicKey({
      key: Buffer.from(keyPair.public_key_spki()),
      format: "der",
      type: "spki",
    });
    expect(verify(null, MESSAGE, publicKey, signature)).toBe(true);
    keyPair.free();
  });

  it("encodes keys that Node's crypto parses as one key pair", () => {
    const keyPair = PureCrypto.ml_dsa_generate();

    const privateKey = createPrivateKey({
      key: Buffer.from(keyPair.private_key()),
      format: "der",
      type: "pkcs8",
    });
    const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });

    expect(Buffer.from(keyPair.public_key_spki()).equals(spki)).toBe(true);
    expect(Buffer.from(keyPair.public_key()).equals(spki.subarray(-PUBLIC_KEY_LEN))).toBe(true);
    keyPair.free();
  });

  it("signs with the RFC 9881 example key", () => {
    const signature = PureCrypto.ml_dsa_sign(pemToDer(RFC9881_PRIVATE_KEY), MESSAGE);

    expect(verify(null, MESSAGE, createPublicKey(RFC9881_PUBLIC_KEY), signature)).toBe(true);
  });

  it("rejects a malformed private key", () => {
    const keyPair = PureCrypto.ml_dsa_generate();
    const truncated = keyPair.private_key().slice(0, -1);
    keyPair.free();

    expect(() => PureCrypto.ml_dsa_sign(truncated, MESSAGE)).toThrow();
  });
});
