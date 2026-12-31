# Trust Log

Status: draft

## Introduction

Clients get the public keys of other users and organizations from the server. The server can make up
any number of keys, permissions and relationships, and without further information, the client has
no other choice but to trust it.

To prevent this, each actor — a user, an organization, or a provider — has a trust log. This is an
append-only log of signed messages, in which the actor records security-critical actions, such as
adding a key or joining an organization. The server stores and serves the log, but it cannot add,
change, reorder or remove messages without the clients noticing.

From the trust log, clients can confirm:

- the currently active keys of other users, organizations, and providers;
- their own currently active keys;
- the organizations and providers they agreed to be part of;
- the security-critical permissions an organization holds over a user;
- the devices currently active for a user.

The trust log is not a data store, and must never have the only copy of data. The data itself, such
as the public keys, is still stored and synced as before. The trust log is only used to verify it.

## What can go wrong?

The server stores all logs, so it can try to change what clients see. The following table lists
attacks, and how they are defended against.

| Attack                                        | Defeated by                                                                                              |
| --------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
| Insert a forged action                        | Signature over the outer link ([Chain validation](#chain-validation))                                    |
| Delete an interior action                     | Contiguous sequence + hash chain ([Chain validation](#chain-validation))                                 |
| Truncate the log                              | Merkle tree over all heads ([Finding an actor's log](#finding-an-actors-log))                            |
| Show another log for an actor                 | Merkle tree with one entry per actor ([Finding an actor's log](#finding-an-actors-log))                  |
| Show another version of the tree              | Witnessed epoch in each outer link ([Split view attack](#split-view-attack))                             |
| Reorder actions                               | Hash chain ([Chain validation](#chain-validation))                                                       |
| Swap an inner payload between links           | `inner_message_hash` + duplicated sequence number ([Chain validation](#chain-validation))                |
| Hide a key revocation behind confidentiality  | Type→visibility binding ([Visibility](#visibility), [Chain validation](#chain-validation))               |
| Misrepresent which key signed a link          | The signature names its own key, checked against the active keys ([Chain validation](#chain-validation)) |
| Backdate an action to before a key revocation | Position-based key status — timestamps are not consulted ([Chain validation](#chain-validation))         |

### Goals

| #   | Goal                                                                                                                                                   |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| G1  | An actor can detect any modification, reordering, or omission of its own history.                                                                      |
| G2  | A reader can determine which keys an actor controlled _at a given point in its history_, without trusting the server.                                  |
| G3  | The server cannot suppress a security-critical action (key revocation, policy change)                                                                  |
| G4  | Confidential actions (organization membership, device inventory) stay confidential from unauthorized readers while still being _counted_ in the chain. |

> [!NOTE]
>
> Note on G1: The log itself prevents modification, re-ordering and infix omission. Truncation is
> detected with a Merkle tree over the heads of all logs, see
> [Finding an actor's log](#finding-an-actors-log).

## What does a log look like?

A log is a chain of signed links. Each link has a message, which says what the actor did.

### Architecture overview

The trust log consists of two layers, the (linear) outer chain, and an inner message associated with
each outer chain link. This way, a reader can check the whole log, also if it may not read every
message ([Visibility](#visibility)).

Each message on the log places a message on the outer chain, and references an inner message.

- an **outer link** — small, always visible to any authorized reader of the log, and **the thing
  that is signed**;
- an **inner message** — the full payload, whose readability is gated by the outer link's declared
  visibility.

The outer chain construction is linear. This prevents re-ordering and omission of infixes by the
server. It does not prevent truncation, which the [Merkle tree](#finding-an-actors-log) detects.

The outer chain is comprised of `OuterLink`s, which declare its type, position in the chain, and
visibility of its `InnerMessage`. Additionally, a new `OuterLink` binds to the chain's previous head
`OuterLink` and the `InnerMessage` it contains:

<!-- ASCII diagram for readability and layout. -->

```
 Signing key active at this sequence number
              :
              : signs
              v
 +-------------------------------------------------+
 | OuterLink (~115 bytes)                          |
 |   version, sequence_number, type, visibility    |
 |   previous_outer_link_hash                      |  ----->  HASH(OuterLink[n-1])
 |   inner_message_hash                            |
 |   witnessed_epoch                               |  ----->  epoch of the Merkle tree
 +-------------------------------------------------+
              |
              |  inner_message_hash = HASH(InnerMessage[n])
              |  (inner served only to readers entitled by visibility)
              v
 +-------------------------------------------------+
 | InnerMessage (payload)                          |
 |   version, sequence_number, type, creation_time |
 |   salt, body (discriminated by outer.type)      |
 +-------------------------------------------------+
```

For example, Alice creates an account. Her log starts with her signature key `K_old` and her
encryption key `K_enc`. Once she knows her user id, she binds the log to it, and later joins an
organization. Bob is not an admin of this organization, so he does not get the message of the last
link:

<!-- ASCII diagram for readability and layout. -->

```
 Outer chain                          Inner messages
 (served whole to every               (gated by visibility)
  authorized reader)

 +--------------------------+
 | seq 0  add_key K_old     |  ----->  AddKeyBody
 |        public            |
 +--------------------------+
              |
              v  next link carries previous_outer_link_hash = HASH(this link)
 +--------------------------+
 | seq 1  add_key K_enc     |  ----->  AddKeyBody
 |        public            |
 +--------------------------+
              |
              v
 +--------------------------+
 | seq 2  bind_actor        |  ----->  BindActorBody
 |        public            |
 +--------------------------+
              |
              v
 +--------------------------+
 | seq 3  join              |  ----->  WITHHELD
 |        privileged        |
 +--------------------------+
```

### Hashing

The trust log uses SHA3-256, like the [Merkle tree](./versioned-merkle-tree.md). Each type has its
own label, so that the hash of an outer link can never be the hash of an inner message:

```
HASH(OuterLink)    = SHA3-256("bitwarden-trust-log-v1-outer" ‖ 0x00 ‖ cbor(OuterLink))
HASH(InnerMessage) = SHA3-256("bitwarden-trust-log-v1-inner" ‖ 0x00 ‖ cbor(InnerMessage))
```

The `version` of a link fixes the hash function. Another one needs a new version. All allowed
algorithms are listed in [Algorithms](./algorithms.md).

The thumbprint of a key is its SHA-256 COSE key thumbprint
([RFC 9679](https://www.rfc-editor.org/rfc/rfc9679)), as implemented by `CoseKeyThumbprint` in
`bitwarden-crypto`.

### Outer link

An outer link should at minimum provide the construction for the outer chain - that is, commit to
the previous outer link. It should also validly commit to the inner message. These commitments are
in the form of content hashes.

```
OuterLink = {
  version:                  uint,        // structure + algorithm version
  sequence_number:          uint,        // 0 for genesis, strictly +1 thereafter
  previous_outer_link_hash: bytes[32],   // HASH of the previous OuterLink; all-zero for genesis
  inner_message_hash:       bytes[32],   // HASH of this link's InnerMessage
  type:                     MessageType, // see message types
  visibility:               Visibility,  // public, privileged or private; see visibility
  witnessed_epoch:          WitnessedEpoch | null, // latest epoch of the Merkle tree that the actor verified
}

WitnessedEpoch = {
  epoch:       uint,       // number of the epoch
  epoch_hash:  bytes[32],  // commits to the tree in that epoch, and to all earlier epochs
}
```

The entirety of `OuterLink` comprises the signed data. Note that `type` and `visibility` are
included so the server cannot misrepresent what an action was, nor how confidential it is
([Visibility](#visibility)). Similarly, the signature precludes the server from being able to tamper
with the link's position or content through the included hashes.

The actor encodes the `OuterLink` as CBOR, and uploads these bytes, base64 encoded. The signature
and `previous_outer_link_hash` are both over the CBOR bytes. The server stores and serves them
unchanged, so a reader checks both on the bytes it received. The same applies to the `InnerMessage`
and `inner_message_hash`.

`witnessed_epoch` records which [Merkle tree](#finding-an-actors-log) the actor saw, so that others
can compare it with theirs ([Split view attack](#split-view-attack)). It is `null` until the actor
has verified an epoch.

### Inner message

```
InnerMessage = {
  version:                     uint,       // structure + algorithm version
  sequence_number:             uint,       // must equal the outer link's sequence_number
  type:                        MessageType, // must equal the outer link's type
  creation_time:               uint64,     // client-asserted, UNIX ms — untrusted
  salt:                        bytes[32],  // random, new for each message
  body:                        Body,       // discriminated by the outer link's `type`
}
```

The entirety of `InnerMessage` is hashed to form `inner_message_hash`.

### Signed outer link

```
SignedOuterLink = {
  outer:      OuterLink,
  signature:  bytes,     // over the CBOR bytes of `outer`
}
```

### Message types

Each link carries a message type. For this document, only three message types are relevant:
`add_key`, `bind_actor` and `set_key_status`.

| Type             | Description                                          | Actors                       | Visibility | Scopes    |
| ---------------- | ---------------------------------------------------- | ---------------------------- | ---------- | --------- |
| `add_key`        | The actor added a key it controls.                   | user, organization, provider | `public`   | `default` |
| `bind_actor`     | The actor stated whose log this is.                  | user, organization, provider | `public`   | `default` |
| `set_key_status` | The actor changed the status of one of its own keys. | user, organization, provider | `public`   | `default` |

Applications specify their own message types on top of these, for instance those in
[Organizations on Trust Logs](./organizations-on-trust-logs.md).

### Visibility

```
Visibility = enum { public, privileged, private }
```

| Value        | Who may read the inner message                                                                        |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| `public`     | Anyone who may read the outer chain.                                                                  |
| `privileged` | The actor, and the readers that the message type defines, for instance the recipient of a shared key. |
| `private`    | The actor only.                                                                                       |

Each message type has exactly one visibility ([Message types](#message-types)), and a reader must
reject a link with another one. Otherwise, someone who stole a signature key could add a
`set_key_status` that is marked as `private`, and others would not notice that they miss it.

A reader therefore knows from the outer link whether it should get the inner message. If it should,
but does not, the server withheld it, and the _Visibility_ check fails
([Chain validation](#chain-validation)). For `privileged` messages, this only works if the reader
can tell that it is one of the defined readers without the inner message.

The message types in this document are all `public`.

The server can read `privileged` messages, and must only return them to the defined readers. If a
message contains a secret, such as a shared key, the secret itself must be encrypted. The body of a
`private` message must be encrypted, so that only the actor can read it.

Everyone who can read the outer chain also sees `inner_message_hash`, even if the message is
withheld. Many messages are easy to guess, for instance that a user joined a certain organization.
To prevent others from checking their guesses against the hash, each inner message has a random
`salt`.

## How does an actor add to it?

An actor first creates the log with its own signature key, then binds the log to its id. From then
on, it appends a link for each action.

### Initialization

The link at `sequence_number = 0` must be `add_key` carrying a key of `type = signature` and
`scope = default`, must be self-signed by that key, and must carry `previous_outer_link_hash` of all
zeroes. The body carries only the key's thumbprint, so checking the genesis self-signature requires
the verifying key itself, which is fetched separately and checked against that thumbprint. A trust
log must always have at least one active signature key with the scope `default`.

The log is [bound to its actor](#binding-a-log-to-its-actor) later, once the id is known.

An existing user or organization, which already has an id, may not have a log yet. Before the client
creates one, it must check that the [Merkle tree](#finding-an-actors-log) has no entry for the id.
If there is one, someone else made a log for this actor, and the client must warn the user.

### Adding a key

```
AddKeyBody = {
  key_id:      bytes[16],
  thumbprint:  bytes[32],
  type:        enum { public_key_encryption, signature },
  // See Algorithms
  algorithm:   enum { ml-dsa-44, ml-dsa-65, ml-dsa-87, mlkem1024-ecdh-p384-sha3-256,
                      rsa-2048-oaep-sha1 },
  // What the key may sign. See the scopes of each message type
  scope:       enum { default, invite_link },   // absent => default
  // Signature by the added key. null for encryption keys and for the genesis link
  proof_of_possession: bytes | null,
}
```

Someone could add the public key of another person to their own log, and claim what that person
signed as their own. To prevent this, the added signature key must sign that it is added at this
position:

```
proof_of_possession = Signature("bitwarden-trust-log-v1-possession" ‖ 0x00 ‖ cbor({
  thumbprint:                bytes[32],   // of the added key
  previous_outer_link_hash:  bytes[32],   // same as in the outer link
}))
```

The hash of the previous link differs between logs and positions, so a proof cannot be copied to
another one. The genesis link does not need a proof, because it is signed by the key that it adds.

An encryption key cannot sign, so the log does not prove that the actor has the private key.

The `algorithm` must be [allowed](./algorithms.md#allowed) for the `type` of the key.

A key can only sign the message types that allow its `scope`. For instance, an organization can add
a key with the scope `invite_link`, and give the private key to everyone who has the link. Without
this rule, they could use it to add their own key to the log, and disallow the key of the
organization.

### Binding a log to its actor

Without further information, a log does not say which user or organization it belongs to. The server
could serve the valid log of Bob as the log of Alice. To prevent this, the actor binds the log to
itself:

```
BindActorBody = {
  actor_type:  enum { user, organization, provider },
  actor_id:    uuid,
}
```

This is a separate step, because the server assigns the id, so it is not known when the log is
created:

1. At account creation, the client creates the log with `add_key` links for the keys of the account.
2. At the first login, the client knows its user id. It checks that the genesis of the log is its
   own signature key, and appends `bind_actor`. An organization is bound as soon as its id is known.

`bind_actor` must occur exactly once, and only `add_key` links may come before it. Until then, the
log must not be used by others or added to the [Merkle tree](./trust-log-sync-http.md#merkle-tree),
so others get [`KeysNotAvailable`](./trust-log-sync-http.md#keys-not-available). A reader must check
that `actor_type` and `actor_id` are those of the actor it looked up.

### Key status

Each key has one of three statuses:

| Status       | Signature key              | Public key encryption key   |
| ------------ | -------------------------- | --------------------------- |
| `active`     | Can sign and verify        | Can encrypt and decrypt     |
| `deprecated` | Can only be used to verify | Can only be used to decrypt |
| `disallowed` | Must not be used           | Must not be used            |

A key is `active` when it is added. The actor changes this with `set_key_status`:

```
SetKeyStatusBody = {
  key_id:  bytes[16],
  status:  enum { deprecated, disallowed },
}
```

A key can go from `active` to `deprecated` or `disallowed`, and from `deprecated` to `disallowed`,
but never back. The new status applies to all links after this one. The link can be signed by any
active signature key with the scope `default`, including the one that it changes, but at least one
of these must be left.

To replace a key, the actor adds the new key, and then sets the status of the old one. These two
links do not have to be next to each other, and both keys can be used in between. The trust log does
not limit how many keys are active at the same time. An application can define a limit.

For example, Alice replaces her signature key `K_old` with `K_new`, because she lost a device:

```
 seq 4  add_key K_new                       signed by K_old
 seq 5  set_key_status K_old disallowed     signed by K_new
```

`K_old` can still sign link 4, since it is active until link 5.

A log still contains links that were signed by keys that are now `disallowed`. These links stay
valid, since the key was active at that position. Everything else that is signed by a `disallowed`
key must be rejected.

### Appending

To append link `n + 1`, the actor:

1. builds the `InnerMessage` with `sequence_number = n + 1` and a new random `salt`;
2. builds the `OuterLink` with the same `sequence_number` and `type` as the inner message, the
   `visibility` of this type, `previous_outer_link_hash = HASH(OuterLink[n])`,
   `inner_message_hash = HASH(InnerMessage[n + 1])`, and the latest epoch it verified as
   `witnessed_epoch`;
3. signs the outer link with a key of `type = signature` that is active after link `n`, and whose
   `scope` is allowed for this message type;
4. uploads the `SignedOuterLink` and the `InnerMessage` to the server.

Links are write once, read many. Once the server accepts a link at a sequence number, it serves
exactly that link from then on. It must reject a second link at the same sequence number, also if
two devices append at the same time. The device whose link was rejected syncs the log, and builds a
new link on top of the new head. For a signature key, this includes a new `proof_of_possession`.

A client does not rely on this. If the server replaces a link that the client already verified, the
next sync fails.

Application-specific message types carry their own effects on the rest of the state — memberships,
policies, and the positions at which this log has witnessed another actor's log. Those are specified
by the application, for instance in [Organizations on Trust Logs](./organizations-on-trust-logs.md).

### Deletion

Logs are never deleted, even if the user or organization is. Otherwise, a log could be created again
for the same id, and clients that already know the log could not tell the deletion from an attack.

A log therefore does not say whether its actor still exists.

> [!NOTE]
>
> Whether logs can be kept after an account is deleted still has to be checked against privacy laws.

## How does a reader check it?

A reader first has to know that it got the right log, and all of it. It then checks each link, and
keeps track of what the log says.

### Finding an actor's log

Each actor has exactly one trust log. However, a log by itself only proves that it is internally
consistent, not that it belongs to a given user or organization. The server could make up an
entirely new log, with its own keys, and serve that instead.

To prevent this, the initial connection to a log is made by user id / organization id, through a
[Merkle tree](./trust-log-sync-http.md#merkle-tree). The tree has one entry per actor, which commits
to the length and the head hash of that actor's log. Since the tree is signed, the server cannot
swap out the log, or truncate it below what the tree contains, without the client noticing.

The tree can also prove that an actor has no log, so the server cannot just claim this. When a
client does the lookup, and what it checks, is defined in
[Trust log sync over HTTP](./trust-log-sync-http.md#check-the-tree).

After binding its log, an actor must check that it shows up in the tree. Until then, the server can
still hide it from others.

### Preventing omission by the server

The outer chain is served **in full, to every authorized reader, regardless of visibility**.
Visibility gates inner messages only. Since sequence numbers are contiguous and each link commits to
the previous link's hash, a missing link in the interior of the chain is immediately visible (the
_Sequence_ and _Outer chain_ checks, [Chain validation](#chain-validation)). Missing links at the
_tail_ are **not** detected by the log itself, since a truncated log is still a valid log.

To prevent this, clients check every log, including the one of their own user, against the
[Merkle tree](#finding-an-actors-log), which commits to the head of each log. However, links that
are newer than the checked epoch are not covered yet. An epoch must not be older than 24 hours, so
the server can only hide a link for about a day.

For the log of its own user, a device must also keep the full chain for as long as the user is
logged in. If the server replays an older version of the log, the device notices, because links that
it already has are missing. This also covers links that are not in the tree yet. The chain is
removed on logout, so after a new login, the device only has the tree.

If the server serves the outer link but refuses an inner message the reader is entitled to — this is
detectable but not preventable by this design. This counts as an attack by the server. It is a
denial of service, and clients must treat "outer link present, entitled inner message unavailable"
as a verification failure (the _Visibility_ check, [Chain validation](#chain-validation)), not as a
skippable entry.

### Log state

The log state is the local in-memory structure of a reader that has read the log up to a link. The
reader starts with the `InitialState`, and applies the links in order:

```mermaid
flowchart LR
  INIT["InitialState"] -- "apply(L<sub>0</sub>)" --> S0["state(0)"] -- "apply(L<sub>1</sub>)" --> S1["state(1)"] -- "..." --> SP["state(n-1)"] -- "apply(L<sub>n</sub>)" --> SN["state(n)"]
```

There is one state for each log:

```
LogState = {
  sequence_number:  uint,                      // of the last applied link
  head_hash:        bytes[32],                 // HASH of the last applied outer link
  witnessed_epoch:  WitnessedEpoch | null,     // of the last applied outer link
  actor:            { type, id } | null,       // null until bind_actor
  keys:             map<key_id, KeyRecord>,    // keys that this actor added to this log
  application:      ...                        // defined by the application, for instance memberships
}

KeyRecord = {
  body:                 AddKeyBody,        // from the add_key link
  added_at_sequence:    uint,              // sequence number of the add_key link
  status:               enum { active, deprecated, disallowed },   // active when added
  status_since:         uint,              // sequence number of the link that set the status
}
```

The `InitialState` has no links, no actor and no keys.

Not every reader gets every inner message, because of its [visibility](#visibility), or because the
reader did not ask for it ([Sparse replay](#sparse-replay)). Without the inner message, a link only
changes `sequence_number`, `head_hash` and `witnessed_epoch`. Two readers can therefore have a
different `application` state for the same log. However, `actor` and `keys` are the same for all of
them, since the messages that change these are public and never skipped.

`set_key_status` only changes the status, the key stays in the state. The public keys are stored
separately from the log, and are looked up by thumbprint. The server must keep them, even if they
are deprecated or disallowed, since they are needed to verify older links.

#### Log application rules

| Message type     | Effect on state                                                                                                                               |
| ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `add_key`        | Add a `KeyRecord` to `keys`. Rejected if a required `proof_of_possession` is missing or invalid. Genesis establishes the first signature key. |
| `bind_actor`     | Set `actor`. Rejected if it is already set. Any type except `add_key` is rejected before it.                                                  |
| `set_key_status` | Set `status` and `status_since` of that key in `keys`.                                                                                        |

### Chain validation

A reader processing a trust log must, in sequence order:

1. **Version.** `outer.version` is implemented. Reject otherwise.
2. **Sequence.** `seq == 0` for the first link; `seq == prev.seq + 1` thereafter.
3. **Outer chain.** `outer.previous_outer_link_hash == HASH(prev.outer)`; all-zero at genesis.
4. **Registry.** `outer.visibility == REGISTRY[outer.type].visibility`.
5. **Signature.** `signature` verifies over `outer` under the key its own envelope identifies, that
   key is of `type = signature` in this log, it was **active before this link**, its `scope` is
   allowed for `outer.type`, and its algorithm is the one in the log
   ([Algorithms](./algorithms.md#checks)). The genesis link is signed by the key that it adds.
6. **Inner binding.** If the inner message was received: `HASH(inner) == outer.inner_message_hash`
   and `inner.sequence_number == outer.sequence_number` and `inner.type == outer.type`.
7. **Visibility.** If the reader is entitled to the inner message under `outer.visibility`,
   requested it ([Sparse replay](#sparse-replay)), and did not receive it: **fail**. Do not skip.
8. **Body validity.** The body parses under `outer.type`, and its semantic preconditions hold
   against derived state ([Log application rules](#log-application-rules)).
9. **Actor type.** The type of the actor is allowed for `outer.type`
   ([Message types](#message-types)).
10. **Actor.** Exactly one link has `outer.type == bind_actor`, and every link before it is
    `add_key`. Its body names the actor that the reader looked up.
11. **Witnessed epoch.** `outer.witnessed_epoch` never goes back to an older epoch or to `null`, and
    the same epoch always has the same hash. The latest one must have the same history as the epoch
    that the reader uses ([Split view attack](#split-view-attack)).

Failure of any check invalidates the log **from that link onward**.

For example, Bob wants to share something with Alice. He looks up her user id in the Merkle tree,
which has the length 6 and the hash of link 5, and gets a log that matches. He then checks the links
in order:

| Link | Bob checks, among others                                   | What he knows after it                 |
| ---- | ---------------------------------------------------------- | -------------------------------------- |
| 0    | It is signed by `K_old`, which it adds                     | `K_old` is active                      |
| 1    | It is signed by `K_old`                                    | `K_enc` is active                      |
| 2    | It names Alice's user id                                   | This is Alice's log                    |
| 3    | It is signed by `K_old`. He may not read the message       | Alice did something that he cannot see |
| 4    | It is signed by `K_old`, and has a proof signed by `K_new` | `K_new` is active                      |
| 5    | It is signed by `K_new`                                    | `K_old` is disallowed                  |

Bob can now encrypt to `K_enc`, and rejects everything new that is signed by `K_old`.

## How can this be fast?

A new reader has to check the whole log, which can be large. It does not have to download all of it
though, and only has to do this once.

### Sparse replay

#### Post-quantum signature size issues

Post-quantum signatures are large, between 2420 and 4627 bytes for
[ML-DSA](./algorithms.md#signature-keys). In a long log, they are most of the download. With
ML-DSA-44, which has the smallest ones:

| Links     | Outer chain links | Signatures |
| --------- | ----------------- | ---------- |
| 10,000    | ~1.15 MB          | ~24 MB     |
| 100,000   | ~11.5 MB          | ~242 MB    |
| 1,000,000 | ~115 MB           | ~2.4 GB    |

This would make the login slow, especially for large organizations. To prevent this, a reader can
skip most of the signatures with a sparse replay, and start from a checkpoint.

##### Example

A concrete log: an organization with **25,000 current members**. `add_member` is defined in
[Organizations on Trust Logs](./organizations-on-trust-logs.md).

Per-link sizes, ML-DSA-44:

```
outer link          ~115 bytes    (three 32-byte hashes and small integers)
signature         ~2,420 bytes    (FIPS 204, ML-DSA-44)
inner message       ~200 bytes    (salt, creation_time, and a ~70-byte
                                    body; an add_key body carries a
                                    thumbprint, not a public key)
```

Link inventory:

```
add_member                 25,000
add_key                         2     (signature key + encryption key)
bind_actor                      1
                           ------
total                      25,003
```

| Reader profile                                                    | Outer links | Signatures      | Inner messages | Total       |
| ----------------------------------------------------------------- | ----------- | --------------- | -------------- | ----------- |
| **Full replay** — every link, signature, inner message            | ~2.9 MB     | ~61 MB (25,003) | ~5.0 MB        | **~68 MB**  |
| **Sparse, no types requested** — key events and `bind_actor` only | ~2.9 MB     | ~9.7 KB (4)     | ~0.6 KB (3)    | **~2.9 MB** |
| **Sparse + checkpoint** — one day's activity, ~50 new links       | ~5.8 KB     | ~121 KB (50)    | ~10 KB         | **~137 KB** |

#### Replay rules

The key idea of sparse replay is that a reader needs to verify only three things in full: **every
change to the log's key set**, **the actor**, and **the head**. Everything in between is verified
implicitly by the signature on the head
([Why skipping signatures is sound](#why-skipping-signatures-is-sound)).

A new reader, without a checkpoint, therefore requests the message types it actually cares about,
and the server serves:

- the **complete outer chain**, every link, always —
  [Preventing omission by the server](#preventing-omission-by-the-server) is unchanged and
  non-negotiable;
- signatures and inner messages for the requested types, **plus every `add_key`, `bind_actor` and
  `set_key_status` link, whether or not they were requested**;
- the signature of the last link that was signed by a key with the scope `default`, and of every
  link after it.

A reader with a [checkpoint](#checkpoints-and-incremental-replay) gets the same, but only for the
links after it.

A request for the outer chain accordingly names the types wanted and whether signatures are wanted.

In a full replay, every link is _replayed_, so the reader does all checks. In a sparse replay, a
link is either replayed, or _skipped_ if the reader did not ask for its type:

| Check                 | On a replayed link | On a skipped link            |
| --------------------- | ------------------ | ---------------------------- |
| Version               | must               | must                         |
| Sequence              | must               | **must**                     |
| Outer hash chain      | must               | **must**                     |
| Registry visibility   | must               | must                         |
| Signature             | must               | may skip, except in rule 3   |
| Inner binding         | must               | must, if the inner arrived   |
| Visibility            | must               | relative to the types wanted |
| Body validity + state | must               | may skip                     |
| Actor type            | must               | must                         |
| Actor                 | must               | must                         |
| Witnessed epoch       | must               | must                         |

1. **`add_key`, `bind_actor` and `set_key_status` are never skippable.** A reader must fully
   validate every key event of the log it is replaying — signature, inner message, and body —
   whatever else it asked for. Skipping a `set_key_status` would leave a deprecated or disallowed
   key active in the derived state, and every signature check is evaluated against that state.
   Skipping `bind_actor` would leave open whose log it is.
2. **Hash and sequence integrity are never skippable.** Contiguous sequence numbers and an unbroken
   outer hash chain must be checked over every link, including skipped ones. This is what makes
   skipping signatures sound at all
   ([Why skipping signatures is sound](#why-skipping-signatures-is-sound)).
3. **Only a key with the scope `default` can vouch for skipped links.** Otherwise, someone with an
   `invite_link` key could put a forged link into the log, for instance a `remove_member`, and sign
   a valid one on top. A reader that skips the first signature would not notice. Therefore, every
   reader must verify the signature of the last link that was signed by a `default` key, and of
   every link after it. If there is no such link, it must verify all signatures.

#### Why skipping signatures is sound

```mermaid
flowchart RL
  L4["L4<br/>signature verified here"] --> L3["L3"] --> L2["L2"] --> L1["L1"] --> L0["L0"]
```

Each link contains the hash of the previous one. The signature on `L4` therefore also covers `L3`,
and through it `L2`, `L1` and `L0`. If the server changes one of them, the hashes do not match
anymore.

However, this only works if the key that signed `L4` was active and has the scope `default`. The
reader only knows this if it has seen all key events, so these can never be skipped.

### Checkpoints and incremental replay

A client may persist a verified checkpoint and on the next sync replay only the links after it, as
in [Trust log sync over HTTP](./trust-log-sync-http.md).

## How do Alice and Bob notice a lying server?

Alice and Bob can each check a log, but the server could still show them different ones. To notice
this, they have to compare what they see.

### Split view attack

The hash chain makes a log internally consistent, but internal consistency says nothing about
_which_ chain a reader was shown. The server is the sole distributor of logs, so it can maintain two
divergent chains for the same actor and serve one to Alice and the other to Bob. Both views validate
under [Chain validation](#chain-validation).

```mermaid
flowchart LR
  L0["seq 0 to 2"] --> L3["seq 3: join"]
  L3 --> A4["seq 4: add_key K_new"] --> A5["seq 5: set_key_status K_old disallowed"]
  L3 --> B4["seq 4: add_key K_attacker"]
  A5 --> AV["View served to Alice"]
  B4 --> BV["View served to Bob"]
```

For example, the device that Alice lost was stolen, and the attacker has `K_old` and works together
with the server. Alice replaces the key, but the server hides links 4 and 5 from Bob. Instead, Bob
gets another link 4 that adds `K_attacker`, signed with `K_old`. The server cannot do this without a
stolen key, since it cannot sign links. Each view is valid by itself, so neither Alice nor Bob
notices.

Without a stolen key, the server can still show Bob a shorter log than Alice.

Detecting a split view requires comparing views across parties — gossip between clients, a
transparency log with an independent witness set, or a signed-tree-head auditing protocol as in
[RFC9162] and [CONIKS]. A trust log alone does not detect it.

Each epoch of the [Merkle tree](#finding-an-actors-log) commits to the latest head hash of every
log. Clients that check the same epoch see the same logs. However, the signer of the tree could sign
two versions of an epoch, and the server could show one to Alice and the other to Bob.

To detect this, each outer link contains the latest epoch that its actor verified. When Bob reads
Alice's log, he checks that this epoch and his own
[have the same history](./versioned-merkle-tree.md#check-the-history). If Alice saw another version,
the check fails, even if Bob never saw the same epoch. The server cannot hide only this link from
Bob, since each link commits to the previous one. It would have to hide everything that Alice
appends from then on.

In the example, the server does this, since Bob does not get links 4 and 5 of Alice. His check
therefore passes. However, Bob's own links contain the epoch that he saw. When Alice reads one of
them, her check fails. To prevent this, the server would also have to hide everything that Bob
appends from Alice.

Bob only has to check the latest epoch in Alice's log. Before an actor adds a newer epoch to its
log, it must check that it has the same history as the last one. This also works after a new login,
since the last one is in its own log.

A different hash does not prove who is at fault, since Alice could also have written a wrong hash.
Two signatures for the same epoch do prove it.

Users can also check this directly, by comparing a [dynamic fingerprint](#dynamic-fingerprint).

### Fingerprints

Alice and Bob can check that they see the same logs without trusting the server, or the signer of
the tree. For this, they compare a fingerprint over another channel, for instance in person.

#### Manual fingerprint

The manual fingerprint of a log is `HASH(OuterLink[0])`, the hash of its first link. It never
changes, also if the actor replaces its keys. Bob's client shows the fingerprint of his own log, and
Alice's client the one of the log that it got for Bob. If the server made up a log for Bob, the two
are different.

The fingerprint must show at least 128 bits. Otherwise, the server could try out first links until
one has the same fingerprint.

However, the first link does not say anything about later ones. The manual fingerprint does not show
that the server hides newer links, or that someone added links with a stolen key.

#### Dynamic fingerprint

The dynamic fingerprint also covers the current state of the log and of the tree. It is meant to be
read by another device, for instance as a QR code:

```
DynamicFingerprint = {
  version:          uint,
  time:             uint64,             // when it was made, UNIX ms
  epoch:            uint,               // newest epoch of the Merkle tree that the device verified
  epoch_hash:       bytes[32],
  actor:            { type, id },       // whose log this is
  sequence_number:  uint,               // of the last link in the log
  head_hash:        bytes[32],          // HASH of the last link in the log
}
```

Bob's device shows the fingerprint of his own log. Alice's device reads it, syncs Bob's log, and
checks that

1. `time` is not more than 5 minutes ago, so that nobody can use an old picture of it,
2. `epoch_hash` has the [same history](./versioned-merkle-tree.md#check-the-history) as her own
   epoch,
3. `actor` is the one that she wants to check,
4. the log that she sees for this actor has a link with this `sequence_number` and `head_hash`.

If all of these pass, Alice and Bob see the same tree, and the same log for Bob up to this link. If
check 2 fails, there is a [split view](#split-view-attack) of the tree, which affects all logs. Only
Alice's device learns the result. For Bob to check Alice's log, they do the same the other way
around.

## What does it not protect against?

- The server can refuse to return a log, a message or the tree. Clients notice this, but cannot
  prevent it.
- The server can hide the newest links for about a day, until they have to be in the
  [Merkle tree](#preventing-omission-by-the-server).
- An actor can add an encryption key without having its [private key](#adding-a-key).
- Someone with a stolen signature key can take over the log.

### Stolen signature key

The trust log does not protect against someone who has an active signature key of the actor with the
scope `default`, and can upload links. They can add their own key, and set the status of all other
keys to `disallowed`. The actor can then not append to the log anymore. A new log is not possible
either, since logs are never deleted, and are bound to one id. The actor needs a new account.

However, the actor can notice this. When a device finds a new `add_key` or `set_key_status` link in
the log of its own user, it should tell the user, unless the device made the change itself.

A recovery key, which other keys cannot disallow, would let the actor take back the log. This is not
part of this version.

## Related Reading

- **[FIPS204]** NIST, "Module-Lattice-Based Digital Signature Standard (ML-DSA)", FIPS 204,
  August 2024.
- **[RFC9162]** Laurie, B., et al., "Certificate Transparency Version 2.0", RFC 9162, December 2021.
- **[CONIKS]** Melara, M., et al., "CONIKS: Bringing Key Transparency to End Users", USENIX
  Security 2015. The per-user key-directory model, and the split-view problem.
- **[SEEMless]** Chase, M., Deshpande, A., Ghosh, E., Malvai, H., "SEEMless: Secure End-to-End
  Encrypted Messaging with less trust", CCS 2019. Sparse-trie key transparency with privacy.
