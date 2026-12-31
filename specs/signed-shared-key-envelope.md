# Safe Primitive - Signed Shared Key Envelope

Status: draft

Alice wants to share a key with Bob. If she only encrypts it to Bob's public key, Bob cannot tell
who sent it. The server also knows Bob's public key, so it could encrypt a key of its own, and Bob
would then use it to encrypt his data.

To prevent this, Alice signs the key, and then encrypts the signed key to Bob. This is known as
signcryption. Bob gets the key only if it really comes from Alice, and was meant for him.

This document defines one object for this, the `SignedSharedKeyEnvelope`. It contains one symmetric
key.

## Binding both keys

Signing and encrypting separately is not enough. If Alice only signed the key, Bob could decrypt it,
and encrypt the signed key again to Carol. Carol would then think that Alice shared this key with
her.

To prevent this, both layers name both keys, by [thumbprint](./algorithms.md#hashes), in their
protected headers:

| Header         | Content                                                  |
| -------------- | -------------------------------------------------------- |
| `SIGNED_BY`    | Thumbprint of the signature key of the sender            |
| `ENCRYPTED_BY` | Thumbprint of the public encryption key of the recipient |

- Since the signature covers `ENCRYPTED_BY`, Bob cannot pass it on to Carol.
- Since the encryption covers `SIGNED_BY`, the server cannot change whom the envelope names as the
  sender.

## Format

The outer layer is a `COSE_Encrypt` message. Its plaintext is the inner layer, a `COSE_Sign1`
message:

```text
COSE_Encrypt (tag 96) [
  protected: {
    1 (alg):                3 (A256GCM),
    3 (content type):       18 (COSE_Sign1),
    CONTAINED_KEY_ID:       key ID of the shared key,
    SIGNED_BY:              thumbprint of the sender's key,
    ENCRYPTED_BY:           thumbprint of the recipient's key,
    SAFE_OBJECT_NAMESPACE:  SignedSharedKeyEnvelope,
    SAFE_CONTENT_NAMESPACE: SignedSharedKeyEnvelopeNamespace,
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
    1 (alg):            algorithm of the sender's key,
    3 (content type):   101 (COSE_Key),
    4 (kid):            key ID of the sender's key,
    SIGNED_BY:          thumbprint of the sender's key,
    ENCRYPTED_BY:       thumbprint of the recipient's key,
    SIGNING_NAMESPACE:  SignedSharedKeyEnvelope,
  },
  unprotected: {},
  payload:     COSE_Key of the shared key,
  signature:   over the protected header and the payload,
]
```

The recipient, and how the content encryption key (`CEK`) is derived, are the same as in
`UnsignedSharedKey` in `bitwarden-crypto`:

```text
CEK              = KMAC256(K = shared secret of the KEM, X = COSE_KDF_Context, L = 256, S = "")
COSE_KDF_Context = [3 (A256GCM), [256, bstr(recipient protected header)]]
```

AES-256-GCM authenticates the protected header of the outer layer, as defined in
[RFC 9052](https://www.rfc-editor.org/rfc/rfc9052#section-5.3). The `CEK` is new for each envelope,
and the nonce is random.

An envelope has about 4.5 KB with ML-DSA-44, and 6.7 KB with ML-DSA-87. Most of it are the signature
and the KEM ciphertext.

### Labels

| Label                    | Value  |                           |
| ------------------------ | ------ | ------------------------- |
| `CONTAINED_KEY_ID`       | -71005 | As in the other envelopes |
| `SIGNED_BY`              | -71006 | New. 32 bytes             |
| `ENCRYPTED_BY`           | -71007 | New. 32 bytes             |
| `KEM_CIPHERTEXT`         | -72001 | As in `UnsignedSharedKey` |
| `SIGNING_NAMESPACE`      | -80000 | As in `SignedObject`      |
| `SAFE_CONTENT_NAMESPACE` | -80001 | As in the other envelopes |
| `SAFE_OBJECT_NAMESPACE`  | -80002 | As in the other envelopes |

### Namespaces

The outer layer has an object namespace and a content namespace, like all safe objects in
`bitwarden-crypto`. The object namespace says what kind of object this is, and the content namespace
says what the shared key is used for. Otherwise, the server could return an envelope that was made
for another purpose.

| Namespace                          | Value | Name                      |
| ---------------------------------- | ----- | ------------------------- |
| Object (`SAFE_OBJECT_NAMESPACE`)   | 8     | `SignedSharedKeyEnvelope` |
| Content (`SAFE_CONTENT_NAMESPACE`) | 1     | `OrganizationKey`         |
|                                    | 2     | `EmergencyAccess`         |
|                                    | 3     | `AccountRecovery`         |
|                                    | 4     | `ProviderKey`             |
| Signature (`SIGNING_NAMESPACE`)    | 3     | `SignedSharedKeyEnvelope` |

The inner layer has a signing namespace, because the sender signs other messages with the same key.
The signature of an envelope can then never be used as the signature of another message.

## Seal

To share a key, the sender needs its own signature key, the public encryption key of the recipient,
and the content namespace. The sender

1. checks that the recipient's key belongs to the recipient, for instance with their
   [trust log](./trust-log.md),
2. encodes the shared key as a `COSE_Key`, and signs it as the inner layer,
3. encapsulates to the recipient's key, and derives the `CEK`,
4. encrypts the inner layer as the outer layer.

## Unseal

The recipient needs its own private key, the public signature key of the expected sender, and the
expected content namespace. The recipient must know whom it expects the key from. It must not take
the sender from the envelope, since anyone can create an envelope that names themselves.

The recipient must check, in this order, that

1. the envelope has exactly the headers above and one recipient, and is encoded as canonical CBOR,
2. the object namespace is `SignedSharedKeyEnvelope`, and the content namespace is the expected one,
3. `ENCRYPTED_BY` of the outer layer is the thumbprint of its own key,
4. `SIGNED_BY` of the outer layer is the thumbprint of the expected sender's key,
5. the outer layer can be decrypted,
6. the inner layer has exactly the headers above, and the same `SIGNED_BY` and `ENCRYPTED_BY` as the
   outer one,
7. the algorithm is the one of the sender's key, the signing namespace is `SignedSharedKeyEnvelope`,
   and the signature is valid,
8. the key ID of the shared key is `CONTAINED_KEY_ID`.

If any check fails, the recipient must not use the key.

## Algorithms

The recipient's key must be a MLKEM1024-ECDH-P384-SHA3-256 key, and the sender's key an ML-DSA key,
as in [Algorithms](./algorithms.md). RSA keys are not supported, since this is a new object, and
does not have to be compatible with existing ones.

## Security considerations

- **Who sees the sender.** The protected header of the outer layer is authenticated, but not
  encrypted. Anyone who has the envelope can see the thumbprints of both keys, the key ID of the
  shared key, and the namespaces.
- **Content namespace.** The signature does not cover the content namespace. Someone with the
  private key of the recipient could encrypt the signed key again to the same recipient, with
  another content namespace. This matters if several people share this private key, such as the
  admins of an organization. In the trust log, the
  [`share_key`](./organization-cryptography-v2.md#messages) link prevents this, since the sender
  signs it together with the purpose.
- **Old envelopes.** The envelope does not say when it was made, so the server can return an older
  one. The trust log prevents this, since its links have an order.
- **Stolen keys.** With the private key of the recipient, all envelopes to this key can be
  decrypted, also older ones. With the signature key of the sender, someone can make new envelopes
  in their name.
