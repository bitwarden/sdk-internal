# Architecture

Status: draft

To share something with another user or organization, a client needs their public key. The client
gets this key from the server. However, a malicious server could return its own key instead, and
then read everything that is shared.

To prevent this, clients must be able to check that a key belongs to the user or organization that
they want to share with. Three parts work together for this: the key storage, the trust log and the
Merkle tree.

## Key storage

The key storage stores the public keys that are available, and keeps them so that clients can fetch
them. A key is looked up by its thumbprint, which is a hash of the key.

The key storage knows whom a key belongs to, but it cannot prove this. A malicious server could
return the key of someone else, so clients must not rely on it. A client that knows the thumbprint
can check that it got the right key. The proof that this thumbprint belongs to a user or
organization comes from the trust log.

Keys are never removed from the key storage, even if they are not used anymore. Signature keys are
still needed to verify older signatures. Encryption keys are still needed to decrypt older data,
together with their private key from the key service.

> [!NOTE]
>
> The key storage is implemented by the key service. The key service also stores private keys, but
> these are not part of the key storage.

## Trust log

The [trust log](./trust-log.md) is the protocol that records trust of keys, and other relationships.
Each user and organization has one log. Only the owner can add to it, since every entry is signed
with one of the owner's keys.

For keys, the log records which keys the owner has, by thumbprint, and whether they can still be
used. It does not contain the keys themselves.

For other relationships, an application defines its own entries. For instance, a user records that
they joined an organization, and the organization records that the user is a member. These are
defined in [Organizations on Trust Logs](./organization-cryptography-v2.md).

The server stores the logs, but cannot change an entry, or remove one from the middle, without
clients noticing.

## Merkle tree

A log only proves that it is consistent by itself. The server could still make up an entirely new
log for a user, or hide the newest entries. Different clients would then see different logs for the
same user. This is known as a [split view attack](./trust-log.md#split-view-attack).

To prevent this, the [Merkle tree](./versioned-merkle-tree.md) commits to the current state of all
logs. It is signed, and a new version is published as an epoch, at least once a day. A client looks
up a user id / organization id in the tree, and checks that the log it got from the server is the
one in the tree. It does not accept an epoch that is older than 24 hours, so the server cannot hide
a change for longer.

## How they work together

Alice wants to share something with Bob, and only knows his user id:

```text
 Bob's user id
      |
      v
 Merkle tree   which log is Bob's?         ->  length and head hash of the log
      |
      v
 Trust log     which keys does Bob use?    ->  thumbprint of the active encryption key
      |
      v
 Key storage   what is the key?            ->  public key
```

1. Alice's client looks up Bob's user id in the Merkle tree.
2. It downloads Bob's trust log, verifies it, and checks that it matches the tree.
3. It takes the thumbprint of Bob's active encryption key from the log.
4. It fetches the key from the key storage, and checks that it has this thumbprint.

Each step is checked against the one before, so the client does not have to trust the server for any
of them. It only has to trust the signer of the tree. If the signer and the server work together,
they could show Alice another tree than Bob. This is a split view of the tree itself. It can be
detected, since each log also records which epoch its owner saw.

For now, the server can also be the signer of the tree. Publishing the epochs independently, for
instance through external witnesses, comes later.

## Spec index

| Part                                                                           | What it defines                                            |
| ------------------------------------------------------------------------------ | ---------------------------------------------------------- |
| [Trust log](./trust-log.md)                                                    | Entries, signatures, key status, verification              |
| [Trust log sync over HTTP](./trust-log-sync-http.md)                           | How a client downloads logs, and keys from the key storage |
| [Organizations on Trust Logs](./organization-cryptography-v2.md)               | Entries for organization membership                        |
| [Versioned Merkle tree](./versioned-merkle-tree.md)                            | Epochs, proofs and storage of the tree                     |
| [Versioned Merkle tree over HTTP](./versioned-merkle-tree-http.md)             | How a client reads the tree                                |
| [Signed Shared Key Envelope](../safe-primitives/signed-shared-key-envelope.md) | How a key is shared, so that the sender is authenticated   |
| [Algorithms](./algorithms.md)                                                  | Which algorithms are allowed, and why                      |
