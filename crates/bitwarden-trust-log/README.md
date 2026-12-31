# bitwarden-trust-log

This crate implements the Bitwarden **trust log**, a tamper-resistant append only data structure. It
is the core data structure on top of which key transparency, and cryptographically attested concepts
such as organization memberships are built.

The crate implements the protocol only. It does not implement the sync layer.

## Specs

- [Architecture](../../specs/trust-log/architecture.md): what each part does, and how they work
  together. Start here.
- [Trust log](../../specs/trust-log/trust-log.md): the signed log of one actor.
- [Trust log sync over HTTP](../../specs/trust-log/trust-log-sync-http.md): how a client downloads a
  log and its keys.
- [Organizations on Trust Logs](../../specs/trust-log/organization-cryptography-v2.md): messages for
  organization membership.
- [Versioned Merkle tree](../../specs/trust-log/versioned-merkle-tree.md): maps keys to hashes, with
  signed epochs and proofs.
- [Versioned Merkle tree over HTTP](../../specs/trust-log/versioned-merkle-tree-http.md): how a
  client reads the tree from a server.
- [Signed Shared Key Envelope](../../specs/safe-primitives/signed-shared-key-envelope.md): how a key
  is shared, so that the sender is authenticated.
- [Algorithms](../../specs/trust-log/algorithms.md): which algorithms are allowed, and why.

## Status

Empty scaffold — nothing is implemented yet.
