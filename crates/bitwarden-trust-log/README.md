# bitwarden-trust-log

This crate implements the Bitwarden **trust log**, a tamper-resistant append only data structure. It
is the core data structure on top of which key transparency, and cryptographically attested concepts
such as organization memberships are built.

The crate implements the protocol and how a log is synchronized. The access to server and storage is
in [bitwarden-trust-log-sync](../bitwarden-trust-log-sync).

## Specs

- [Trust log](./trust-log.md): the signed log of one actor.
- [Organization cryptography v2](./organization-cryptography-v2.md): messages for organization
  membership.
- [Versioned Merkle tree](./versioned-merkle-tree.md): maps keys to hashes, with signed epochs and
  proofs.
- [Versioned Merkle tree over HTTP](./versioned-merkle-tree-http.md): how a client reads the tree
  from a server.

## Status

Proof of concept of the protocol in [trust-log.md](./trust-log.md). Nothing uses it yet.

## Usage

- `TrustLog::create` starts a log and `TrustLog::append` extends it. Both return the link to upload.
- `Verifier::verify` turns served links into a `TrustLog`, by full or sparse replay.
- `SyncEngine` reads and extends logs through a `SyncRemote` and a `StorageRepository`.
- `Session` holds the decisions of the engine. It exchanges messages with its driver and does no
  I/O, so tests can replay recorded messages.
- `SyncEngine::with_central_log` compares every log with a [central log](./central-log.md), which
  shows whether everyone is served the same log.
- `Registry` declares the message types of the application. Their bodies are opaque to this crate,
  so the application validates them.

## Modules

```text
 protocol/            generic over a Suite, without cryptography of its own
   crypto             traits Suite and Signer
   encoding           every byte layout and hash input
   log                links, messages, replay
   central            Merkle tree, epochs, quorum, auditors
   sync               session and engine
 bitwarden            Suite with ML-DSA-44, COSE and SHA-256
```

- The crate root exports the types of `protocol` for the suite `Bitwarden`, such as
  `TrustLog = protocol::log::TrustLog<Bitwarden>`.
- A `Signer` is a view of a signing key. `ContextKey` is a slot in an open `KeyStoreContext`, and
  `StoreKey` a slot in a `KeyStore`.
- Another suite has to define its key and signature types, a hash with 32 bytes of output, and the
  algorithm numbers. The tests use one with short, deterministic signatures.

## Logging

`Verifier::verify` logs every event it replays at debug level, and skipped links at trace level.
Bodies of application messages are not logged, only their length. To see an example, run
`cargo run -p bitwarden-trust-log --example replay`.

The example `central_log` shows an audit and a log that contradicts the central log.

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

## Synchronization

- **Pins.** A log is verified before it is stored, and its head becomes the pin for the next pull.
- **Anchor.** Before there is a pin, a log must match an `Anchor`. An actor's own log must have a
  link signed by one of its keys. A server can list any key on a log it made up, but cannot sign
  with it. `SyncEngine::append` requires the signing key.
- **Pending link.** A signed link is stored before it is uploaded. The next pull drops it from
  storage if it is on the log, uploads the same link again if its position is free, and otherwise
  returns its message.
- **Refusals.** After a refused upload the log is fetched again, because an earlier attempt may have
  stored the link. The engine does not sign a message again for a new position.
- **Unsettled messages.** An append fails while an earlier link is stored. Only a pull settles it,
  and reports what happened to its message.

## Central log

The central log is an append-only log of hashes that independent auditors watch. A server that shows
two people different versions of it, or removes an entry, cannot get both versions signed. The
module `central` keeps everything in memory.

```text
 entries --> CentralLog --Proposal--> Auditors
                 ^                       |
                 +------ signatures -----+
                 |
                 +--EpochProof--> clients, who check it with a Quorum
```

- **Server.** `CentralLog::insert` queues entries, `CentralLog::propose` returns the next epoch, and
  `CentralLog::add_signature` publishes it once enough auditors signed. `CentralLog::prove` answers
  clients.
- **Auditor.** `Auditor::audit` checks that an epoch only adds entries to the one before, and signs
  it. Its `AuditorStorage` must be durable.
- **Client.** `CentralPolicy` holds the trusted auditors. The engine then checks every proof.
- **Entries.** `entry_key` and `entry_value` give the entry of a link. The server adds one for every
  link.
- **Result.** `Synced::assurance` and `Appended::assurance` say whether the log is proven, and why
  not. A log without a proof is not refused.
- **Refusals.** A log that contradicts a signed epoch fails with `SessionError::CentralLog`.

## Limitations

Hiding, freezing, rolling back or forking a log succeeds only without a central log, with a warning
if the server gives no proof, or until the last signed epoch is too old.

- Every pull fetches and verifies the whole outer chain.
- A crash between storing and returning the result of a pull or append loses the notice of what
  happened to a message. A replay that includes its type shows whether it is on the log.
- Two devices that sign the same message for the same position in the same millisecond create the
  same link. The log holds it once and both appends succeed.
- A server that refuses a link can still add it to the log later, while its position is free. If the
  message is appended again, it is on the log twice. If another message is appended, the device has
  signed two links for one position, and the server can show each to different readers.
- Without a pin, a hidden log looks like an actor without a log. A new device that is shown no log
  or an old log extends what it is shown, and revoked keys are valid there.
- A device that is served the same log forever does not notice. Nothing says how old a log is.
- The first log read with `Anchor::FirstContact` is pinned, even if the server made it up. The
  device then refuses the real log.
- A new device cannot read its own log with a key that has not signed a link yet, or whose
  signatures sparse replay skips. It must first pull with an older key, or by full replay.
- If two devices start a log with different keys, the device that is second fails with
  `NotAnchored`. Its link stays pending until it pulls with a key of the first device.
- Truncated, forked and fabricated logs are detected only by a reader with a `Pin` on or past the
  affected link.
- `tests/simulator/limits.rs` and `tests/simulator/sync/hostile.rs` demonstrate the attacks the
  protocol does not prevent.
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

The simulations use the suite in `tests/common/suite.rs`, with short, deterministic keys and
signatures.

- `tests/simulator` runs random histories through an honest and a malicious server, and compares
  readers with a reference model. It also runs several devices that sync through failing storage and
  a failing or lying server.
- `tests/protocol` simulates users, a server with a central log, and auditors. The server and up to
  two auditors lie, and one run has 5,000 users.
- `src/protocol/central/tree.rs` and `src/protocol/encoding/tree.rs` compare the tree with a map,
  change every bit of a proof, and hold vectors from a separate implementation.
- `tests/central_log.rs` runs auditors against a server that manipulates its proposals.
- `tests/bitwarden.rs` checks the suite `Bitwarden` with real keys.
- `tests/json_vectors` and `tests/vectors.rs` check the
  [test vectors](../../test-vectors/trust-log/README.md) for other implementations.
- `tests/central_log_vectors.rs` checks a recorded run of the central log with real keys.
- `tests/layers.rs` fails if `protocol` uses `bitwarden_crypto`, or if a module other than
  `encoding` uses CBOR or hash domains.
