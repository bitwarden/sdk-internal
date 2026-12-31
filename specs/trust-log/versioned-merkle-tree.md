# Versioned Merkle tree

Status: draft

A versioned Merkle tree maps keys to 32-byte hashes, and keeps every version. Each version is an
epoch with a root hash and a signature. A proof shows which value a key has at an epoch, or that the
key is absent.

The key words MUST, MUST NOT, SHOULD and MAY are used as in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

[Versioned Merkle tree over HTTP](./versioned-merkle-tree-http.md) defines how a client reads a tree
from a server.

## Roles

| Role     | Has                                                | Trusts                       |
| -------- | -------------------------------------------------- | ---------------------------- |
| Writer   | The header of the newest epoch, access to a signer | The signer                   |
| Signer   | The signing key                                    | The writer                   |
| Storage  | The records                                        |                              |
| Verifier | The public key, the epoch that it wants            | The owner of the signing key |

The storage is not trusted. It can be a database, a directory or a server.

## Notation

- `‖` is concatenation.
- `uint64` is an unsigned 64-bit integer, big-endian.
- `H(domain, x)` is SHA3-256 over the ASCII `domain`, a zero byte and `x`.
- A digit is 4 bits of `key_hash`, from the most significant ones of the first byte.

## Tree

The tree consists of tiles with 16 slots each. A slot is empty, a leaf or an inner slot:

| Slot  | Content                                                                  |
| ----- | ------------------------------------------------------------------------ |
| Leaf  | `key_hash` and `value_hash`                                              |
| Inner | Hash of the child tile, and the epoch in which that tile was last stored |

Each digit of `key_hash` selects a slot, one per level. A leaf is in the first tile, from the root
down, in which no other key shares its slot. A single key is in the root tile. A path has at most 64
tiles.

```text
key_hash = a107...

/7/root           slot a: inner { hash, epoch 7 }
                       |
/7/a              slot 1: leaf { key_hash, value_hash }
```

Keys can be updated, but not deleted.

## Hashes

| Hash         | Value                                                                            |
| ------------ | -------------------------------------------------------------------------------- |
| `key_hash`   | `H("bitwarden-vmt-v1-key", key)`                                                 |
| `value_hash` | `H("bitwarden-vmt-v1-value", state)`, or a 32-byte hash that the caller computed |
| Leaf         | `H("bitwarden-vmt-v1-leaf", key_hash ‖ value_hash)`                              |
| Node         | `H("bitwarden-vmt-v1-node", left ‖ right)`                                       |
| Empty        | `H("bitwarden-vmt-v1-empty", "")`                                                |

The hash of a tile is the root of a binary tree over its 16 slots, in order. At the top level, the
most significant bit of the slot selects the left (`0`) or right (`1`) half. The hash of an inner
slot is the hash of its child tile. A subtree without any keys has the hash _Empty_, at every level.

The root hash depends only on the current keys and values, not on the order of changes.

## Epoch

Epochs are numbered from 0, without gaps. The header of an epoch is its number, its time, its root
hash and the hash of the epoch before.

```text
epoch_hash = SHA3-256(epoch ‖ time ‖ root_hash ‖ previous_epoch_hash)
```

`epoch` and `time` are big-endian `uint64`. `time` is when the writer made the epoch, in seconds
since the UNIX epoch. It MUST NOT be before the time of the previous epoch. `previous_epoch_hash` is
32 zero bytes for the first epoch.

The epoch hash differs in every epoch, also if the root hash stays the same. It commits to all
earlier epochs, so two verifiers with the same epoch hash also have the same history.

### Signature

```text
message = "bitwarden-vmt-v1-epoch" ‖ 0x00 ‖ epoch_hash
```

The signature is over `message`. The signer decides on the algorithm and the encoding. For the tree
of the trust logs, the algorithm is defined in [Algorithms](./algorithms.md). If a key can be
replaced, the signature SHOULD contain a key ID.

The message does not name the tree. Each tree MUST have its own signing key.

## Records

A record is identified by an epoch and a name.

```abnf
name = "header" / "root" / "signature" / tile
tile = 1*63(DIGIT / %x61-66)        ; lowercase hex
```

| Name        | Record                                                     |
| ----------- | ---------------------------------------------------------- |
| `header`    | `time ‖ root_hash ‖ previous_epoch_hash`, 72 bytes         |
| `root`      | The root tile                                              |
| `signature` | The signature, as the signer returned it                   |
| `tile`      | The tile at this path, one digit per level, such as `a107` |

An epoch has its header, its root tile, its signature and the tiles that changed, and no other
records. Setting a key to the value it already has changes nothing.

A storage

- MUST store all records of an epoch, or none,
- MUST reject an epoch that exists, also if two writers add it at the same time,
- MUST NOT change or remove a stored record.

### Tile

```text
version ‖ used ‖ inner ‖ entries ‖ checksum
```

| Field      | Size     | Content                                                                                          |
| ---------- | -------- | ------------------------------------------------------------------------------------------------ |
| `version`  | 1        | `0x01`                                                                                           |
| `used`     | 2        | Bitmap of the slots that are not empty. Slot `i` is bit `i % 8` of byte `i / 8`, from the lowest |
| `inner`    | 2        | Bitmap of the inner slots, in the same order                                                     |
| `entries`  | variable | Used slots in order. Leaf: `key_hash ‖ value_hash`. Inner: `hash ‖ epoch` as big-endian `uint64` |
| `checksum` | 8        | First 8 bytes of `H("bitwarden-vmt-v1-record", version ‖ used ‖ inner ‖ entries)`                |

A tile has at most 1037 bytes. A reader MUST reject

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

A decoder MUST reject

- a `depth` that is not between 1 and 64,
- a `present` with one of its upper 4 bits set,
- a sibling that is _Empty_ but listed,
- an unknown `end`,
- truncated input and trailing bytes.

A verifier hashes from `end` up to the root, and rejects the proof if the result is not the root
hash. It MUST also reject an `end` of `0x02` if its `key_hash` is the requested one, or does not
start with the same `depth` hex digits.

A proof of absence can have several valid encodings. Its bytes MUST NOT be used as an identifier.

## Write an epoch

The writer has the header of the newest epoch, or none for the first epoch. It MUST save this header
outside of the storage.

1. Check that the newest epoch in the storage has the saved header. Without a saved header, the
   storage must be empty.
2. Read the tiles on the paths of the changed keys. Check each tile against the hash in its parent.
3. Apply the changes, and compute the new header.
4. Let the signer sign the message.
5. Check again that the storage has the root tile of the previous epoch.
6. Store the changed tiles, the root tile, the header and the signature.
7. Save the new header.

If the result of step 6 is unknown, the writer MUST read the epoch from the storage. If it exists,
the writer verifies its signature, and that its `previous_epoch_hash` is the hash of the saved
header. If it does not exist, the writer MUST write the same changes again, with the same time. This
gives the same header.

If verifiers limit the age of an epoch, the writer MUST write a new one in time, also if no key
changed.

## Verify an epoch

The verifier has the number of the epoch that it wants. If this number comes from the storage, the
storage can choose an old epoch. The verifier MUST then also do step 3.

1. Read the header, and compute the epoch hash with the wanted number.
2. Verify the signature of its message.
3. Check that `time` is not too long ago, and not in the future. The application defines the limits.

The verifier MUST stop if a check fails. The root hash can be used after it.

### Check the history

Two verifiers with the same epoch only have to compare its hash. If they have seen different epochs,
`M` and a newer `N`, one of them needs both epoch hashes to check that they have seen the same tree:

1. Read the headers of the epochs `M + 1` to `N`.
2. Start with the hash of epoch `M`. For each header, in order, check that its `previous_epoch_hash`
   is the last hash, and compute the next one.
3. The result MUST be the hash of epoch `N`.

If a check fails, the two epochs are from different trees, or the storage returned wrong headers.
The headers do not need signatures, since the hash of epoch `N` commits to them. A verifier that
verified an epoch before MUST do this check when it moves to a newer one.

## Look up a key

The epoch MUST be verified first. There are two ways to look up a key, with the same result.

### With a proof

Decode the proof, and verify it against the root hash and `key_hash`, as in [Proof](#proof).

### With tiles

Start with the root tile, and check that its hash is the root hash. At each level, the next digit of
`key_hash` selects a slot:

| Slot                          | Result                                   |
| ----------------------------- | ---------------------------------------- |
| Empty                         | The key is absent                        |
| Leaf with the same `key_hash` | The key has the `value_hash` of the leaf |
| Leaf with another `key_hash`  | The key is absent                        |
| Inner                         | Read the child tile, and repeat with it  |

The child tile has the epoch of the inner slot, and the digits used so far as its name. The verifier
MUST check that its hash is the one in the inner slot.

The lookup MUST fail, and MUST NOT report the key as absent, if a tile is missing, malformed or has
another hash, or if its name would have more than 63 digits.

## Security considerations

- **Old epochs.** The signature of an old epoch stays valid. A storage that hides newer epochs is
  only detected by a writer that saved the newest header, and by a verifier that knows which epoch
  to expect, or limits its age.
- **Two headers for one epoch.** The storage receives the signature before it confirms the write. It
  can keep the epoch, report an error, and get another signed epoch with the same number if the
  writer then writes other changes. Two writers at the same time also sign two headers, of which one
  is stored. The storage can show each to different verifiers. They detect this only if they
  [compare them](#check-the-history), which also works with later epochs.
- **Lost epochs.** An epoch that is lost between steps 5 and 6 of a write is not detected.
- **Shared keys.** If two trees share a signing key, an epoch of one is valid for the other.
- **Unhashed fields.** No hash covers the epoch of an inner slot, or whether a slot is inner. A
  storage that changes these can make keys unreadable, also in later epochs, but cannot change their
  values.
- **Checksum.** It detects accidental damage. A storage that changes a tile on purpose can also
  change the checksum.
- **Guessable input.** Tiles and proofs contain hashes of other keys and values. A guessable key or
  state, such as an email address, can be recovered from its hash. A state that can be guessed
  SHOULD contain a random salt.

## Open questions

1. Should the signed message contain a tree ID, so that trees can share a signing key?
2. How are signing keys replaced, and how does a verifier find the key of an epoch?
