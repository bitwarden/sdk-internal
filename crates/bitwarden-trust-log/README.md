# bitwarden-trust-log

This crate implements the Bitwarden **trust log**, a tamper-resistant append only data structure. It
is the core data structure on top of which key transparency, and cryptographically attested concepts
such as organization memberships are built.

The crate implements the protocol only. It does not implement the sync layer.

## Specs

- [Trust log](./trust-log.md): the signed log of one actor.
- [Trust log sync over HTTP](./trust-log-sync-http.md): how a client downloads a log and its keys.
- [Organization cryptography v2](./organization-cryptography-v2.md): messages for organization
  membership.
- [Versioned Merkle tree](./versioned-merkle-tree.md): maps keys to hashes, with signed epochs and
  proofs.
- [Versioned Merkle tree over HTTP](./versioned-merkle-tree-http.md): how a client reads the tree
  from a server.

## Status

Empty scaffold — nothing is implemented yet.
