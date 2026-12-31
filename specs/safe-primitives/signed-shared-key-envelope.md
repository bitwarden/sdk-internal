# Safe Primitive - Signed Shared Key Envelope

Status: draft

Alice wants to share a key with Bob. If she only encrypts it to Bob's public key, Bob cannot tell
who sent it. The server also knows Bob's public key, so it could encrypt a key of its own, and Bob
would then use it to encrypt his data.

To prevent this, Alice signs the key, and then encrypts the signed key to Bob. This is known as
signcryption. Bob gets the key only if it really comes from Alice, and was meant for him.

We use sign-then-encrypt, with strong two-way binding to the keys.

This document defines one object for this, the `SignedSharedKeyEnvelope`. It contains one symmetric
key.

## Binding both keys

Signing and encrypting separately is not enough. If Alice only signed the key, Bob could decrypt it,
and encrypt the signed key again to Carol. Carol would then think that Alice shared this key with
her.

We want strong binding between the layers. They MUST NOT be usable out of context.

For this, both layers name both keys, by [thumbprint](../trust-log/algorithms.md#hashes), in their
protected headers:

| Header                     | Content                                                  |
| -------------------------- | -------------------------------------------------------- |
| `SENDER_KEY_THUMBPRINT`    | Thumbprint of the signature key of the sender            |
| `RECIPIENT_KEY_THUMBPRINT` | Thumbprint of the public encryption key of the recipient |

### Sender binding

The recipient can authenticate the sender, by verifying the signature with the sender's public key.
The thumbprint of the sender's key is authenticated on both layers.

### Recipient binding

Only the recipient can decrypt the envelope. The thumbprint of the recipient's key is authenticated
on both layers, so the inner signed object cannot be encrypted again to someone else.

In summary, the sender knows that only the recipient can read the key, and the recipient knows that
the sender sent the key, intended for the recipient.

## Format

The outer layer is a `COSE_Encrypt` message. Its plaintext is the inner layer, a `COSE_Sign1`
message:

```text
COSE_Encrypt (tag 96) [
  protected: {
    1 (alg):                  3 (A256GCM),
    3 (content type):         18 (COSE_Sign1),
    CONTAINED_KEY_ID:         key ID of the shared key,
    SENDER_KEY_ID:            key ID of the sender's key,
    SENDER_KEY_THUMBPRINT:    thumbprint of the sender's key,
    RECIPIENT_KEY_THUMBPRINT: thumbprint of the recipient's key,
    SAFE_CONTENT_NAMESPACE:   SignedSharedKeyEnvelopeNamespace,
    SAFE_OBJECT_NAMESPACE:    SignedSharedKeyEnvelope,
  },
  unprotected: { 5 (iv): 12-byte nonce },
  ciphertext:  AES-256-GCM(CEK, COSE_Sign1),
  recipients: [[
    protected:   { 1 (alg): ALG_MLKEM1024_P384, 4 (kid): key ID of the recipient's key },
    unprotected: { KEM_CIPHERTEXT: mlkemCT || tradCT },
    ciphertext:  nil,
  ]],
]

COSE_Sign1 (tag 18) [
  protected: {
    1 (alg):                  algorithm of the sender's key,
    3 (content type):         101 (COSE_Key),
    4 (kid):                  key ID of the sender's key,
    SENDER_KEY_THUMBPRINT:    thumbprint of the sender's key,
    RECIPIENT_KEY_THUMBPRINT: thumbprint of the recipient's key,
    SIGNING_NAMESPACE:        SignedSharedKeyEnvelope,
    SAFE_CONTENT_NAMESPACE:   SignedSharedKeyEnvelopeNamespace,
    SAFE_OBJECT_NAMESPACE:    SignedSharedKeyEnvelope,
  },
  unprotected: {},
  payload:     COSE_Key of the shared key,
  signature:   over the protected header and the payload,
]
```

All of it is encoded as canonical CBOR
([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1)), including the protected headers
and the `COSE_Key`. The headers above are in canonical order.

The recipient, and how the content encryption key (`CEK`) is derived, are the same as in
`UnsignedSharedKey` in `bitwarden-crypto`. This follows the direct key agreement mode of
[draft-ietf-cose-pqc-kem](https://datatracker.ietf.org/doc/html/draft-ietf-cose-pqc-kem-01#section-6.1),
but with a hybrid KEM
([draft-ietf-lamps-pq-composite-kem](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/))
instead of ML-KEM:

```text
CEK              = KMAC256(K = shared secret of the KEM, X = COSE_KDF_Context, L = 256, S = "")
COSE_KDF_Context = [3 (A256GCM), [256, bstr(recipient protected header)]]
```

### Labels

| Label                      | Value  |                           |
| -------------------------- | ------ | ------------------------- |
| `CONTAINED_KEY_ID`         | -71005 | As in the other envelopes |
| `SENDER_KEY_ID`            | -71006 | New. 16 bytes             |
| `SENDER_KEY_THUMBPRINT`    | -71007 | New. 32 bytes             |
| `RECIPIENT_KEY_THUMBPRINT` | -71008 | New. 32 bytes             |
| `KEM_CIPHERTEXT`           | -72001 | As in `UnsignedSharedKey` |
| `SIGNING_NAMESPACE`        | -80000 | As in `SignedObject`      |
| `SAFE_CONTENT_NAMESPACE`   | -80001 | As in the other envelopes |
| `SAFE_OBJECT_NAMESPACE`    | -80002 | As in the other envelopes |

### Namespaces

Both layers have an object namespace and a content namespace, like all safe objects in
`bitwarden-crypto`. The object namespace says what kind of object this is, and the content namespace
says what the shared key is used for. This binds to the context, and prevents cross-context
swapping.

Since the signature covers them too, someone with the private key of the recipient, such as an admin
of an organization, cannot encrypt the signed key again for another purpose.

| Namespace                          | Value | Name                      |
| ---------------------------------- | ----- | ------------------------- |
| Object (`SAFE_OBJECT_NAMESPACE`)   | 8     | `SignedSharedKeyEnvelope` |
| Content (`SAFE_CONTENT_NAMESPACE`) | 1     | `OrganizationKey`         |
|                                    | 2     | `EmergencyAccess`         |
|                                    | 3     | `AccountRecovery`         |
|                                    | 4     | `ProviderKey`             |
| Signature (`SIGNING_NAMESPACE`)    | 3     | `SignedSharedKeyEnvelope` |

The inner layer also has a signing namespace, because the sender signs other messages with the same
key. The signature of an envelope can then never be used as the signature of another message.

## Seal

To share a key, the sender needs the key, its own signature key, the public encryption key of the
recipient, and the content namespace. Keys without a key ID (`Aes256CbcKey`) cannot be shared, since
`CONTAINED_KEY_ID` is required. The sender

1. checks that the recipient's key belongs to the recipient, for instance with their
   [trust log](../trust-log/trust-log.md),
2. encodes the shared key as a `COSE_Key`, and signs it as the inner layer,
3. encapsulates to the recipient's key, and derives the `CEK`,
4. encrypts the inner layer as the outer layer.

## Unseal

The recipient needs its own private key, the public signature key of the expected sender, and the
expected content namespace. The recipient must know whom it expects the key from. It must not take
the sender from the envelope, since anyone can create an envelope that names themselves.

The recipient must check, in this order, that

1. the outer layer is canonical CBOR, has one recipient, and has exactly the headers above, with the
   values for its own key, the expected sender's key and the expected content namespace,
2. the outer layer can be decrypted,
3. the inner layer is canonical CBOR, and has exactly the headers above, with the values for the
   same keys and content namespace,
4. the signature is valid for the expected sender's key,
5. the key ID of the shared key is `CONTAINED_KEY_ID`.

If any check fails, the recipient must not use the key.

## Debug output

Like the other envelopes, the `SignedSharedKeyEnvelope` can be logged. The `Debug` output only
contains public data, which is taken from the headers of the outer layer. For example, formatted
with `{:#?}`:

```text
SignedSharedKeyEnvelope {
    object_namespace: SignedSharedKeyEnvelope,
    content_namespace: OrganizationKey,
    content_encryption_algorithm: "AES-256-GCM",
    sender_key_thumbprint: CoseKeyThumbprint(3b1f0c5e9a7d42886ef1b0c4d2a95e7713c8f64b0ad9e25718be43f6907c2da1),
    recipient_key_thumbprint: CoseKeyThumbprint(c47a90e2165bd83f0e6c71a9f4823bd55d0e97b61fa2c8340b7de15942f8a36c),
    sender_key_id: KeyId(2f6ad81497be4c03a5d2709e16cb38f1),
    recipient_key_id: KeyId(8e2d5b70c1f94a36b7e80d1c62f3a594),
    contained_key_id: KeyId(51c9e07f3ab846d2905f1e7bd4682ca3),
}
```

A missing or invalid header is left out. The values are logged without decrypting the envelope or
checking the signature, so `sender_key_thumbprint` and `sender_key_id` are only who the envelope
claims to be from.

The shared key, the inner layer, the ciphertexts and the nonce are never logged.

## Algorithms

The recipient's key must be a MLKEM1024-ECDH-P384-SHA3-256 key, and the sender's key an ML-DSA key,
as in [Algorithms](../trust-log/algorithms.md). RSA keys are not supported, since this is a new
object, and does not have to be compatible with existing ones.
