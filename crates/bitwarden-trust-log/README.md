# bitwarden-trust-log

This crate implements the Bitwarden **trust log**, a tamper-resistant append only data structure. It
is the core data structure on top of which key transparency, and cryptographically attested concepts
such as organization memberships are built.

The crate implements the protocol only. It does not implement the sync layer.

## Status

Proof of concept of the protocol in [trust-log.md](./trust-log.md). Nothing uses it yet.

## Usage

- `TrustLog::create` starts a log and `TrustLog::append` extends it. Both return the link to upload.
- `Verifier::verify` turns served links into a `TrustLog`, by full or sparse replay.
- `Registry` declares the message types of the application. Their bodies are opaque to this crate,
  so the application validates them.

## Choices the specification leaves open

- **Encoding.** Structures are deterministic CBOR arrays, in the field order of the specification.
  Links are hashed as received.
- **Hashing.** SHA-256 over a domain string followed by the encoded structure.
- **Signature input.** The signature covers the hash of the outer link. The specification signs the
  outer link itself.
- **Actor binding.** The genesis `add_key` body carries the kind and id of the actor.
- **Key lifecycle.** Several signature keys can be valid at once. A key cannot revoke itself, so a
  log always keeps a valid signature key. A key cannot be added again after its revocation.
- **Algorithms.** Signature keys are ML-DSA-44. An actor with only an Ed25519 key cannot start a
  log.
- **Signing scope.** Only signature keys with the `default` scope sign links.

## Limitations

- Truncated, forked and fabricated logs are detected only by a reader with a `Pin` on or past the
  affected link.
- `tests/simulator/limits.rs` demonstrates the attacks the protocol does not prevent.
- The _Principal kind_ check of the replay rules is not implemented. A `Registry` cannot restrict a
  message type to some kinds of actor.
- Sparse replay relies on the signer of the head for skipped links. A link that full replay rejects
  can pass sparse replay if a valid key signed a later link.
- The thumbprint of a key does not cover its key id. A device that adds a key served with a changed
  id logs that id, and the key can then never sign.
- A reader has one entitlement for the whole log. A log with `privileged` messages of several scopes
  cannot be read by someone entitled to only one of them.
- The number of links and keys is not limited. The caller bounds the size of what it downloads.
- Proof of possession, closing a log and encrypted bodies are not implemented.

## Tests

- `tests/simulator` runs random histories through an honest and a malicious server, and compares
  readers with a reference model.
- `tests/vectors.rs` holds static vectors for a valid log and for invalid links.
