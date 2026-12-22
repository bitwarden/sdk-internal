# Central log

An append-only log of hashes that independent auditors watch. A server that shows two people
different versions of it, or removes an entry, cannot get both versions signed.

This is a proof of concept of the protocol in [central-log.md](./central-log.md). It keeps
everything in memory, and is not used by any application.

```text
 entries --> CentralLog --Proposal--> Auditors
                 ^                       |
                 +------ signatures -----+
                 |
                 +--EpochProof--> clients, who check it with a Quorum
```

- **Tree:** `CentralLog` stores entries in a Merkle tree. An entry can be added, but not changed or
  removed.
- **Epoch:** a numbered version of the tree. It contains the root hash of the tree and the hash of
  the epoch before it.
- **Auditor:** checks that an epoch only adds entries to the one before, and signs it. It signs one
  epoch per number.
- **Quorum:** the auditors a client trusts, and how many of them must sign.
- **Proof:** a `PrunedTree`, which is the tree without the parts that do not matter. It shows that a
  key has a value, or that it has none.

The crate does not know what the entries mean, and does no I/O.
[bitwarden-trust-log](../bitwarden-trust-log) adds an entry for every link of a trust log, and
compares served logs with the proofs.

## Usage

- Server: `CentralLog::insert` queues entries. `CentralLog::propose` returns the next epoch, and
  `CentralLog::add_signature` publishes it once enough auditors signed. `CentralLog::prove` answers
  clients.
- Auditor: `Auditor::audit` checks proposals and returns a signature. Its `AuditorStorage` must be
  durable.
- Client: check `Epoch::log_id`, the age of `Epoch::timestamp` and `Quorum::is_met`, compare
  `PrunedTree::root` with the root of the epoch, then use `PrunedTree::get`.

## Tests

- `src/tree.rs` and `src/proof.rs` compare the tree with a map, change every bit of a proof, and
  hold vectors from a separate implementation.
- `tests/central_log.rs` runs auditors against a server that manipulates its proposals.
- `../bitwarden-trust-log/tests/protocol` simulates the complete system with clients.
