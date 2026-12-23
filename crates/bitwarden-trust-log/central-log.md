# Central log

> [!NOTE]
>
> This document describes a proof of concept. Nothing uses it yet.

## Problem

A [trust log](../bitwarden-trust-log/trust-log.md) is consistent with itself, but a reader cannot
tell whether it is the log everyone else sees. A server can

- hide a log, or start a second one,
- serve an old log without the latest revocations,
- serve the same old log forever,
- serve different logs to different readers.

The central log holds one entry for every link of every trust log. All readers compare their logs
with it, and independent auditors make sure that there is only one central log.

## Parties

```text
            1. links                    2. proposal
  Client ------------->  Server      ----------------> Auditors
         <-------------  central log <----------------
            4. log and proof            3. signatures
```

| Party   | Trusted for                                                                  |
| ------- | ---------------------------------------------------------------------------- |
| Server  | Availability only                                                            |
| Auditor | Signing one version of each epoch. Some auditors can be dishonest ([Quorum]) |
| Client  | Its own storage, and a clock that is roughly right                           |

## Structures

`HASH(domain, x)` is SHA-256 over the domain string, a zero byte and `x`. Structures are CBOR arrays
with [deterministic encoding](https://www.rfc-editor.org/rfc/rfc8949#section-4.2.1).

### Entry

| Field | Value                                                                      |
| ----- | -------------------------------------------------------------------------- |
| Key   | `HASH("bitwarden-trust-log-v1-central-log-entry", [actor, sequence])`      |
| Value | The hash of the outer link, `HASH("bitwarden-trust-log-v1-outer-link", …)` |

An entry is never changed or removed. A log has the links `0` to `n` if there are entries for these,
and none for `n + 1`. An actor has no log if there is no entry for `0`.

### Tree

A binary tree over the bits of the entry keys, known as a
[crit-bit tree](https://cr.yp.to/critbit.html). An inner node holds the first bit in which the keys
below it differ. Keys with a zero there are on the left.

```text
            bit 0
           /     \
       A (0…)    bit 1
                /     \
           bit 2      D (11…)
          /     \
     B (100…)   C (101…)
```

| Node  | Hash                                                        |
| ----- | ----------------------------------------------------------- |
| Empty | `HASH("bitwarden-central-log-v1-empty", "")`                |
| Leaf  | `HASH("bitwarden-central-log-v1-leaf", key ‖ value)`        |
| Inner | `HASH("bitwarden-central-log-v1-node", bit ‖ left ‖ right)` |

The bit is one byte, and bit 0 is the most significant bit of the first byte. The same entries
always form the same tree, in whatever order they are added.

### Proof

A proof is the tree in which every part that does not matter is replaced by its hash. It has the
same root hash as the complete tree.

- **Presence and absence.** Following the bits of any key ends at one leaf. The key is in the tree
  if the leaf has this key, and is not in the tree otherwise.
- **Extension.** Adding the new entries to the proof of the old tree gives the root hash of the new
  tree.

The nodes are encoded in preorder:

```text
 left out: 0 ‖ hash
 leaf:     1 ‖ key ‖ value
 inner:    2 ‖ bit, followed by the left and the right side
```

A decoder rejects an inner node whose bit is not later than that of the node above it, a leaf whose
key does not belong at its place, and trailing bytes.

### Epoch

`[version, log_id, number, previous_epoch_hash, root_hash, timestamp]`

| Field                 | Meaning                                                                 |
| --------------------- | ----------------------------------------------------------------------- |
| `version`             | `1`                                                                     |
| `log_id`              | 16 bytes that identify the central log, such as that of a region        |
| `number`              | `0` for the first epoch, and one more for each following epoch          |
| `previous_epoch_hash` | The hash of the epoch before, or 32 zero bytes for the first            |
| `root_hash`           | The root hash of the tree                                               |
| `timestamp`           | When the server created the epoch, in milliseconds since the Unix epoch |

The hash of an epoch is `HASH("bitwarden-central-log-v1-epoch", epoch)`. Auditors sign it with
ML-DSA-44, in the signing namespace `CentralLogEpoch`.

## Server rules

1. Add an entry for every link that is accepted.
2. Create an epoch at a fixed interval, also when there are no new entries. Clients take an old
   epoch as a sign that something is hidden.
3. Propose the same epoch until enough auditors have signed it. An auditor that signed it does not
   sign another one with this number. An operator can withdraw an epoch that auditors refuse, for
   example because the clock was wrong, but only if none of them signed it. Otherwise, the auditors
   can be split over two versions for good.
4. Serve a log together with a proof of the last published epoch. The proof covers every sequence
   number the client asks for, and the one after the last link. Read the proof before the log: a log
   that is older than the proof looks like it hides a link.

## Auditor rules

An auditor stores the number, hash, root hash and timestamp of the last epoch it checked. It signs
an epoch only if

1. it has the expected `log_id`,
2. its number is the next one, and it contains the hash of the epoch before,
3. its timestamp is later than that of the epoch before, and not more than 5 minutes in the future,
4. adding its entries to the tree of the epoch before gives its root hash, and no entry existed.

It saves its state **before** it signs. Otherwise, it could sign two versions of an epoch if it
stops in between. It saves only if the stored state is still the one it started from, so that a
delayed write cannot undo a later one. If it is asked for the last epoch again, it signs it again.
An auditor that was offline checks every epoch it missed.

An auditor sees when entries are added and how many. It does not see whose they are, but can test
whether an actor it knows has a link with a certain number.

## Quorum

Of `n` auditors, `f` can be dishonest. An epoch counts if `t = ⌊(n + f) / 2⌋ + 1` auditors signed
it. Two sets of `t` auditors share at least `2t - n > f` auditors, so at least one is honest. This
auditor signs only one version of an epoch, and only one that extends the epoch before. There can be
at most 64 auditors, and clients look at no more than 64 signatures.

| Auditors | Dishonest | Signatures | Can be offline |
| -------- | --------- | ---------- | -------------- |
| 1        | 0         | 1          | 0              |
| 3        | 0         | 2          | 1              |
| 3        | 1         | 3          | 0              |
| 4        | 1         | 3          | 1              |
| 7        | 2         | 5          | 2              |

## Client rules

For every log, a client stores the `log_id`, the last epoch it saw with this log, how many links are
proven, and when it first saw each later link. It starts again if the `log_id` changes. A refused
log is not stored, but the epoch is. After the checks of the trust log itself, it compares the log
with the proof:

| Finding                                                                                                  | Result              |
| -------------------------------------------------------------------------------------------------------- | ------------------- |
| There is an entry, but the log has no such link                                                          | Refused             |
| An entry differs from the link                                                                           | Refused             |
| There are two signed versions of an epoch                                                                | Refused             |
| There is no proof                                                                                        | Warning, `Missing`  |
| Too few signatures, or the proof does not match the epoch or the log                                     | Warning, `Invalid`  |
| The epoch is more than `max_age` away from the local time, or older than the last one stored for the log | Warning, `Outdated` |
| An epoch misses a link that the client saw more than `max_delay` before it                               | Warning, `Overdue`  |
| None of these                                                                                            | `Proven`            |

The client checks every sequence number since the last proven one. Links that are newer than the
epoch are accepted, and are proven by a later epoch.

## Test vectors

The [trust log vectors](../../test-vectors/trust-log/README.md) cover the tree, epochs, auditors and
clients with signatures that need no more than SHA-256. The following ones use ML-DSA-44.

`VECTORS` in [central_log_vectors.rs](./tests/central_log_vectors.rs) is a JSON recording of one
user, four auditors of which one may be dishonest, and three epochs. The third epoch has no new
entries. Bytes are base64, times are milliseconds since the Unix epoch, and an actor is
`[kind, id]`.

| Field      | Content                                                                                          |
| ---------- | ------------------------------------------------------------------------------------------------ |
| `setup`    | `logId`, `maxAge`, `maxDelay`, the quorum, and the COSE keys. A signing key has its public key   |
| `links`    | Links 0 to 2 with their entries, then another version of link 1                                  |
| `epochs`   | Epochs 0 to 2, then another version of epoch 1. `signers[i]` is the auditor of `signatures[i]`   |
| `clients`  | What a client stored and was served, and its result and new state. `name` describes the case     |
| `auditors` | The last epoch an auditor checked and the next proposal, and whether it signs or why it does not |

- `proposal.epoch` is an encoded [epoch](#epoch). In `proof`, `state` and `lastChecked`, an epoch is
  its position in `epochs`, not its number. The served `links` are positions in `links`.
- `tree` is an encoded [proof](#proof). In a proposal, it is the part of the previous tree in which
  the entries are added.
- In a client case, `proof.signatures` is how many signatures of the epoch are served, and `covers`
  is the first and the last sequence number that is proven.
- The state of a client has the last epoch it saw, the number of proven links, and when it first saw
  each later link.
- Clients replay the log in full. Message type 1000 is registered as public.
- ML-DSA signatures are randomized. Everything else is reproducible.

To record them again with the same keys, run
`cargo test -p bitwarden-trust-log --test central_log_vectors generate -- --ignored --nocapture`.

## Limitations

- **Warnings only.** A server that gives no proof can still hide or replace a log. The user is
  warned, but not stopped.
- **Delay.** A server can hide a link until `max_age` after the last epoch without it.
- **Epochs are remembered per log.** A client that saw a new epoch with one log accepts an older one
  with another log, until it is older than `max_age`.
- **Blocking.** The server can add an entry for a link that nobody signed. Auditors cannot see this.
  The log of this actor is then refused by everyone, and the entry cannot be removed.
- **Fake first log.** The server can start a log for an actor before the actor does. New devices and
  other readers accept it. The actor notices when it creates its own log.
- **Refused links.** A server that refuses a link can still add it later. The central log does not
  prevent this.
- **Too many dishonest auditors.** They can sign two versions. Only a client that sees both for the
  same log notices. Clients do not exchange epochs, and keep only the hash of the last one.
- **Privacy.** Anyone who gets a proof can learn some entry keys of others. Keys are hashes of
  public values, so they can be tested against a known actor.
- **Changing auditors.** There is no way to rotate the keys of auditors.
- **Growth.** The tree and the proposals grow forever. This implementation keeps them in memory.

[Quorum]: #quorum
