# Versioned Merkle tree

Maps keys to 32-byte hashes, and answers which hash a key had at any epoch. Each epoch has a root
hash. A proof shows, for a root hash, which value a key has or that it is absent.

```rust
use bitwarden_versioned_merkle_tree::{MemoryStorage, ValueHash, VersionedMerkleTree};

async fn example(value: ValueHash) -> Result<(), Box<dyn std::error::Error>> {
    let tree = VersionedMerkleTree::new(MemoryStorage::new());

    // Later epochs take the header of the epoch before. Remember it outside of the storage.
    let pending = tree.prepare(None, &[(b"alice", value)]).await?;
    // Sign or audit the epoch hash here. Nothing is stored yet.
    let header = pending.header();
    let epoch_hash = header.hash();
    let epoch = tree.commit(pending).await?;

    assert_eq!(tree.lookup(b"alice", epoch).await?, Some(value));

    // A client needs only the header, whose hash it trusts, and the proof.
    assert_eq!(header.hash(), epoch_hash);
    let proof = tree.prove(b"bob", epoch).await?;
    assert_eq!(proof.verify(&header.root_hash, b"bob")?, None);

    Ok(())
}
```

Keys can be updated, but not deleted.

## Tree

`key_hash` selects one of 256 slots per tile, with one byte per level. A leaf is in the first tile,
from the root down, in which no other key shares its slot. A single key is in the root tile.

```text
key_hash = a1 07 ...

/[epoch]/root     slot a1: inner { hash, epoch 7 }
                       |
/7/a1             slot 07: leaf { key_hash, value_hash }
```

An inner slot holds the epoch in which its child tile last changed. An epoch stores the root tile
and the tiles that changed. Setting a key to the value it already has changes nothing. Stored tiles
never change.

A position is written as `root`, or as the slots on the path to the tile in lowercase hex, such as
`a107`.

## Hashes

`H(domain, x)` is SHA3-256 over the ASCII domain, a zero byte and `x`. `‖` is concatenation.

| Hash       | Value                                               |
| ---------- | --------------------------------------------------- |
| `key_hash` | `H("bitwarden-vmt-v1-key", key)`                    |
| Leaf       | `H("bitwarden-vmt-v1-leaf", key_hash ‖ value_hash)` |
| Node       | `H("bitwarden-vmt-v1-node", left ‖ right)`          |
| Empty      | `H("bitwarden-vmt-v1-empty", "")`                   |

The hash of a tile is the root of a binary tree over its 256 slots, in order. At the top level, the
most significant bit of the slot selects the left (`0`) or right (`1`) half. The hash of an inner
slot is the hash of its child tile. A subtree without any keys has the hash _Empty_, at every level.

The root hash depends only on the current keys and values, not on the order of changes.

## Epoch hash

```text
epoch_hash = SHA3-256(epoch ‖ root_hash ‖ previous_root_hash)
```

`epoch` is a big-endian `uint64`. `previous_root_hash` is 32 zero bytes for the first epoch.

The epoch hash differs in every epoch, also if the root hash stays the same. It commits to the
previous root hash, but not to the previous epoch hash. To check a longer history, compare the
header of each epoch in it.

## Stored tile

```text
version ‖ used ‖ inner ‖ entries ‖ checksum
```

| Field      | Size     | Content                                                                                          |
| ---------- | -------- | ------------------------------------------------------------------------------------------------ |
| `version`  | 1        | `0x01`                                                                                           |
| `used`     | 32       | Bitmap of the slots that are not empty, slot 0 in the lowest bit                                 |
| `inner`    | 32       | Bitmap of the inner slots                                                                        |
| `entries`  | variable | Used slots in order. Leaf: `key_hash ‖ value_hash`. Inner: `hash ‖ epoch` as big-endian `uint64` |
| `checksum` | 8        | First 8 bytes of `H("bitwarden-vmt-v1-record", version ‖ used ‖ inner ‖ entries)`                |

A tile has at most 16457 bytes. A reader must reject

- an unknown `version` and a wrong `checksum`,
- a slot that is in `inner`, but not in `used`,
- an inner slot whose `hash` is _Empty_, or whose `epoch` is newer than the one of the tile,
- a leaf whose `key_hash` does not start with the path to its slot,
- truncated input and trailing bytes.

## Proof

```text
depth ‖ depth * (present ‖ siblings) ‖ end
```

`depth` is the number of tiles, from the root down. `present` is one byte per tile. Its bit `i` is
set if the sibling after `i` steps from the top of the tile is not _Empty_. Only these siblings
follow, from the top.

| `end`                          | Meaning                                     |
| ------------------------------ | ------------------------------------------- |
| `0x00`                         | The slot is empty. The key is absent        |
| `0x01 ‖ value_hash`            | The key has this value                      |
| `0x02 ‖ key_hash ‖ value_hash` | Another key has the slot. The key is absent |

A decoder must reject

- a `depth` that is not between 1 and 32,
- a sibling that is _Empty_ but listed,
- an unknown `end`,
- truncated input and trailing bytes.

A verifier hashes from `end` up to the root, and rejects the proof if the result is not the root
hash. It must also reject an `end` of `0x02` if its `key_hash` is the requested one, or does not
start with the same `depth` bytes.

A proof of absence can have several valid encodings. Do not use its bytes as an identifier.

Test vectors for other implementations are in `tests/vectors`.

## Security considerations

- Reads check each tile against the hash in its parent. The root tile has no parent, so a storage
  that changes it is not detected. To detect it, verify a proof against a root hash from a trusted
  source.
- `prepare` takes the header of the newest epoch, to detect a changed root tile and lost epochs.
  This only works if the caller remembers it outside of the storage.
- Save the new header before `commit`, and keep the previous one until it succeeds. Otherwise a
  crash in between can lose the only trusted header of the newest epoch.
- No hash covers the `epoch` of an inner slot, or whether a slot is inner. A storage that changes
  these can make keys unreadable, also in later epochs, but cannot change their values.
- The checksum of a tile detects accidental damage. A storage that changes a tile on purpose can
  also change the checksum.
- Proofs contain key hashes. A guessable key, such as an email address, can be recovered from its
  hash.
