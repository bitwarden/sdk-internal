# Algorithms

Status: draft

The trust log and the Merkle tree only use the algorithms on this page. Everything that is not
listed as allowed must be rejected.

## Allowed

| Use                            | Algorithm                                    | Name in `add_key`                     | New keys |
| ------------------------------ | -------------------------------------------- | ------------------------------------- | -------- |
| Signature keys                 | ML-DSA-44, ML-DSA-65, ML-DSA-87 ([FIPS 204]) | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | Yes      |
| Encryption keys                | MLKEM1024-ECDH-P384-SHA3-256 ([draft])       | `mlkem1024-ecdh-p384-sha3-256`        | Yes      |
| Encryption keys                | RSA-2048 with OAEP and SHA-1                 | `rsa-2048-oaep-sha1`                  | No       |
| Hashes of the log and the tree | SHA3-256 ([FIPS 202])                        |                                       |          |
| Thumbprints of keys            | SHA-256 ([RFC 9679])                         |                                       |          |
| Signature of the tree          | ML-DSA-44, ML-DSA-65, ML-DSA-87              |                                       |          |

### Signature keys

RSA and elliptic curve based signature schemes are being deprecated soon ([NIST transition
timelines]), and should not be allowed. The trust log is post-quantum from the start.

All three parameter sets of ML-DSA are allowed, and a reader must support all of them. They differ
in their security category, and in the size of the signatures. The size matters, since a log can
have [many of them](./trust-log.md#sparse-replay):

| Parameter set | Security category | Public key | Signature  |
| ------------- | ----------------- | ---------- | ---------- |
| ML-DSA-44     | 2                 | 1312 bytes | 2420 bytes |
| ML-DSA-65     | 3                 | 1952 bytes | 3309 bytes |
| ML-DSA-87     | 5                 | 2592 bytes | 4627 bytes |

### Encryption keys

RSA and elliptic curve based key establishment is also being deprecated soon ([NIST transition
timelines]), and should not be used for new keys. New keys use the hybrid KEM
MLKEM1024-ECDH-P384-SHA3-256, which is post-quantum from the start. Its ECDH part is deprecated as
well after 2028. From then on, the claimed security relies on ML-KEM alone.

RSA is only allowed because existing accounts and organizations have RSA keys, and need to add them
to their log to [upgrade legacy pins](./organization-cryptography-v2.md#upgrading-a-legacy-pin). A
reader cannot tell whether a key is new, so it accepts RSA keys, but clients must not generate new
ones for a log. SHA-1 is only used within OAEP, where the known collision attacks do not apply.

### Hashes

SHA3-256 is used for the hashes that this protocol defines. The hash of a message cannot be extended
to the hash of a longer one, which is possible with SHA-256.

Thumbprints use SHA-256, because this is the default of [RFC 9679], and already implemented in
`bitwarden-crypto`. Length extension is not a problem there, since the hashed key is public and has
a fixed encoding.

## Disallowed

| Algorithm                                     | Reason                                                                      |
| --------------------------------------------- | --------------------------------------------------------------------------- |
| Ed25519, ECDSA and RSA signatures             | Not secure against quantum computers                                        |
| X25519 or ECDH without ML-KEM                 | Not secure against quantum computers                                        |
| ML-KEM without ECDH                           | Not secure anymore if a weakness in ML-KEM is found                         |
| Other RSA key sizes, and PKCS #1 v1.5 padding | The SDK only generates RSA-2048. PKCS #1 v1.5 allows padding oracle attacks |
| MD5, and SHA-1 outside of OAEP                | Collisions can be found                                                     |

## Checks

A reader must check that

1. the `algorithm` in `add_key` is allowed for the `type` of the key,
2. the public key has the same algorithm as in `add_key`,
3. a signature has the same algorithm as the key that signed it. The reader must take the algorithm
   from the log, and not from the signature. Otherwise, whoever makes the signature could choose a
   weaker one.

If one of these checks fails, the link is invalid
([Chain validation](./trust-log.md#chain-validation)).

## Changing the algorithms

A client that does not know an algorithm rejects the link, and cannot use the rest of the log. A new
algorithm therefore needs a new `version` of the link, and must only be used once all supported
clients know it.

To move to the new algorithm, the actor adds a new key, and then
[sets the status](./trust-log.md#key-status) of the old one to `deprecated`, or to `disallowed` if
the old algorithm is broken. Older links stay protected, since the signature of the new key also
covers [all links before it](./trust-log.md#why-skipping-signatures-is-sound).

## Open questions

1. Which algorithm signcrypts a [shared key](./organization-cryptography-v2.md#messages)? The SDK
   can only encrypt to a recipient so far, without authenticating the sender.

[FIPS 202]: https://csrc.nist.gov/pubs/fips/202/final
[FIPS 204]: https://csrc.nist.gov/pubs/fips/204/final
[NIST transition timelines]: https://csrc.nist.gov/projects/crypto-transitions/timelines
[RFC 9679]: https://www.rfc-editor.org/rfc/rfc9679
[draft]: https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/
