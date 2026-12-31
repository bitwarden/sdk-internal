import { createPrivateKey, createPublicKey, verify } from "node:crypto";

import {
  MlDsaParameterSet,
  type PublicKey,
  PublicKeyEncryptionAlgorithm,
  PureCrypto,
  UnsignedSharedKeyNamespace,
} from "@bitwarden/sdk-internal";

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

// `PureCrypto` is exported to WASM only, so `e2e/kotlin` and `e2e/swift` have no counterpart.
// Node's crypto (OpenSSL) is the independent ML-DSA implementation these tests check against.

// RFC 9881 example keys (seed `00 01 … 1f`): seed-only private keys (Appendix C.1.1.1, C.1.2.1)
// and their public keys (Appendix C.2). https://www.rfc-editor.org/rfc/rfc9881#appendix-C
const RFC9881_ML_DSA_44_PRIVATE_KEY = `-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----`;
const RFC9881_ML_DSA_44_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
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
const RFC9881_ML_DSA_65_PRIVATE_KEY = `-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----`;
const RFC9881_ML_DSA_65_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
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
HgLy6ERP
-----END PUBLIC KEY-----`;

const pemToDer = (pem: string): Buffer =>
  Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");

// Encoded public key lengths, FIPS 204 Table 2.
describe.each([
  {
    name: "ML-DSA-44",
    parameterSet: MlDsaParameterSet.MlDsa44,
    publicKeyLength: 1312,
    rfcPrivateKey: RFC9881_ML_DSA_44_PRIVATE_KEY,
    rfcPublicKey: RFC9881_ML_DSA_44_PUBLIC_KEY,
  },
  {
    name: "ML-DSA-65",
    parameterSet: MlDsaParameterSet.MlDsa65,
    publicKeyLength: 1952,
    rfcPrivateKey: RFC9881_ML_DSA_65_PRIVATE_KEY,
    rfcPublicKey: RFC9881_ML_DSA_65_PUBLIC_KEY,
  },
])("PureCrypto $name", ({ parameterSet, publicKeyLength, rfcPrivateKey, rfcPublicKey }) => {
  const MESSAGE = Buffer.from("authenticatorData || clientDataHash");

  it("signs messages that Node's crypto verifies", () => {
    const keyPair = PureCrypto.ml_dsa_generate(parameterSet);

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
    const keyPair = PureCrypto.ml_dsa_generate(parameterSet);

    const privateKey = createPrivateKey({
      key: Buffer.from(keyPair.private_key()),
      format: "der",
      type: "pkcs8",
    });
    const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" });

    expect(Buffer.from(keyPair.public_key_spki()).equals(spki)).toBe(true);
    expect(Buffer.from(keyPair.public_key()).equals(spki.subarray(-publicKeyLength))).toBe(true);
    keyPair.free();
  });

  it("signs with the RFC 9881 example key", () => {
    const signature = PureCrypto.ml_dsa_sign(pemToDer(rfcPrivateKey), MESSAGE);

    expect(verify(null, MESSAGE, createPublicKey(rfcPublicKey), signature)).toBe(true);
  });

  it("rejects a malformed private key", () => {
    const keyPair = PureCrypto.ml_dsa_generate(parameterSet);
    const truncated = keyPair.private_key().slice(0, -1);
    keyPair.free();

    expect(() => PureCrypto.ml_dsa_sign(truncated, MESSAGE)).toThrow();
  });
});
