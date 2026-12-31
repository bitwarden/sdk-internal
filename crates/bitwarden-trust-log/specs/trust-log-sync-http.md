# Trust log sync over HTTP

Status: draft

A client downloads the [trust log](./trust-log.md) of an actor and the public keys on it. After the
first sync, it downloads only new links and new keys. It checks each log against a
[versioned Merkle tree](./versioned-merkle-tree.md), which shows links that the server hides. The
client does not trust the server.

The key words MUST, MUST NOT, SHOULD and MAY are used as in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). Uploading links is out of scope.

```text
  Client                                                Server
  checkpoint: 120 links
     | GET .../head           If-None-Match: checkpoint   |
     | -------------------------------------------------> |
     | <------------------------------ 304, or 123 links  |
     | GET .../links?from=120&to=123                      |
     | -------------------------------------------------> |
     | <----------------------------- links 120, 121, 122 |
     | GET /keys/{thumbprint}         only for a new key  |
     | -------------------------------------------------> |
     | <--------------------------------------------- key |
     | GET .../entry?epoch=7                              |
     | -------------------------------------------------> |
     | <------- 122 links, compared with the tree at 7    |
  checkpoint: 123 links, of which 122 are in the tree
```

## Checkpoint

For each log, the client stores what it verified:

| Field       | Content                                                                                    |
| ----------- | ------------------------------------------------------------------------------------------ |
| `length`    | Number of verified links. The next link has this sequence number                           |
| `headHash`  | Hash of the last verified outer link                                                       |
| `state`     | `actor`, `keys` and `application` of the [log state](./trust-log.md#log-state)             |
| `types`     | Message types that were replayed                                                           |
| `witnessed` | `witnessed_epoch` of the last verified outer link                                          |
| `epoch`     | Newest epoch of the tree that was checked, or none                                         |
| `entry`     | [Tree entry](#tree-entry) of the log in that epoch, or none                                |
| `hashes`    | Hash of every outer link after `entry`. Of all links if the client has to check older pins |

The client also stores the number and the hash of the newest epoch it verified, once for all logs.

Before the first sync, `length` is 0 and `headHash` is 32 zero bytes, as in the
`previous_outer_link_hash` of the genesis link.

For the log of its own user, the client MUST also store every link until logout. If the server
replays an older version of the log, the next sync fails. After logout, the next login starts with a
first sync.

The storage of the client is trusted.

## Requests

All requests are `GET` and authenticated. They start with `{base}/trust-logs/{kind}/{id}`, except
for the one for a [key](#key). `{base}` is an `https` URL. `{kind}` is `user`, `organization` or
`provider`. `{id}` is the lowercase UUID of the actor.

Binary values in JSON are base64, with padding.

### Head

```text
GET /head
```

```json
{ "length": 123, "headHash": "..." }
```

`headHash` is the hash of the last outer link. An actor without a log has the `length` 0 and a
`headHash` of 32 zero bytes.

The `ETag` is the base64 of `headHash` in double quotes. If `If-None-Match` has the same value, the
server returns 304 without a body.

### Links

```text
GET /links?from={from}&to={to}
GET /links?from={from}&to={to}&types={types}
```

Returns the links with the sequence numbers from `from` up to, but not including, `to`:

```json
{ "links": [{ "outer": "...", "signature": "...", "inner": "..." }] }
```

- `from` MUST be less than `to`. A range has at most 1000 links. Both numbers are decimal, without
  leading zeros.
- `types` selects the links for [sparse replay](./trust-log.md#sparse-replay). It is a list of
  message types, separated by commas, in ASCII order and without duplicates. Without `types`, all
  links are selected. If it is empty, only the links that are never skippable are.
- Parameters MUST be in the order above, so that the same request has the same URL.

| Field       | Present for                                                                                   |
| ----------- | --------------------------------------------------------------------------------------------- |
| `outer`     | Every link                                                                                    |
| `signature` | Selected links, `add_key`, `bind_actor`, `set_key_status`, and the end of the range, as below |
| `inner`     | Selected links, `add_key`, `bind_actor` and `set_key_status`, if the reader is entitled to it |

The end of the range starts at its last link that was signed by a key with the
[scope](./trust-log.md#adding-a-key) `default`, and includes every link after it. This is usually
only the last link. If no link in the range was signed by such a key, all signatures are present.
Each range can therefore be verified before the next one is read.

### Key

```text
GET {base}/keys/{thumbprint}
```

Returns the public key with this thumbprint from the [key storage](./architecture.md#key-storage),
as an encoded COSE key. The path does not name a log, so each key has only one URL. `{thumbprint}`
is 64 lowercase hex digits. The server MUST also return deprecated and disallowed keys, which are
needed to verify older links.

### Tree entry

```text
GET /entry?epoch={epoch}
```

```json
{ "length": 122, "headHash": "..." }
```

Returns the length and the head hash that the log has in an epoch of the tree. The log can be longer
by now.

## Merkle tree

The tree has one key for each log:

```text
key   = {kind} ‖ "/" ‖ {id}
state = length ‖ head_hash
```

`key` is ASCII, as in the URL. `length` is a big-endian `uint64`, and `head_hash` has 32 bytes.
Their hashes are the `key_hash` and `value_hash` of the tree.

Before the writer of the tree changes an entry, it MUST check that the new log extends the old one:
the `length` is larger, and the outer links from the old `head_hash` to the new one are a valid
chain. Before it adds an entry, it MUST check that the log is complete from link 0, and that its
[`bind_actor`](./trust-log.md#binding-a-log-to-its-actor) link has the kind and ID of the key.

If the server that serves the logs also signs the tree, it can sign an epoch that fits what it
shows. Clients then only notice this by
[comparing the epochs in the logs](./trust-log.md#split-view-attack). External witnesses can be
added later to prevent this.

## Caching

| Response                                | `Cache-Control`                        |
| --------------------------------------- | -------------------------------------- |
| Head, 200 and 304                       | `private, no-cache`, with an `ETag`    |
| Links                                   | `private, max-age=31536000, immutable` |
| Links, if an inner message was withheld | `no-store`                             |
| Tree entry                              | `private, max-age=31536000, immutable` |
| Key                                     | `public, max-age=31536000, immutable`  |
| Any other status                        | `no-store`                             |

- `no-cache` lets a cache store the head, but it has to ask the server before each use.
- A range never changes, because links are never changed or removed. A range without `to` would
  change, so the server MUST reject it.
- Links are `private`, because inner messages depend on the reader.
- An epoch never changes, so its entries do not either.
- A withheld inner message can become readable later, so that response is not stored.
- A key is identified by its hash. Every actor and reader gets the same bytes.

## Status codes

| Status   | Meaning                                                                                |
| -------- | -------------------------------------------------------------------------------------- |
| 200      | The body is as described above                                                         |
| 304      | The head did not change                                                                |
| 400      | The path or a parameter is invalid                                                     |
| 401      | The client is not authenticated                                                        |
| 404      | The actor, the range, the entry or the key does not exist, or the reader has no access |
| 429, 5xx | The client MAY retry later                                                             |

## Sync

1. Get the [newest epoch](./versioned-merkle-tree-http.md#newest-epoch) of the tree, and
   [check it](#check-the-newest-epoch). This MUST be done before the head is read. Otherwise a link
   that is added in between looks like a hidden one.
2. Load the checkpoint, and read the head. If there is a checkpoint, send its `headHash` as
   `If-None-Match`. On a 304, continue with step 7.
3. Compare it with the checkpoint:

   | Head                              | Result                             |
   | --------------------------------- | ---------------------------------- |
   | Smaller `length`                  | Fail. The server removed links     |
   | Same `length`, same `headHash`    | Continue with step 7               |
   | Same `length`, another `headHash` | Fail. The server shows another log |
   | Larger `length`                   | Continue with step 4               |

4. Read the links from the `length` of the checkpoint up to the `length` of the head, in ranges of
   at most 1000 links.
5. For each range, in order:
   1. Check that it has exactly the requested links.
   2. Read the keys that the client needs and does not have. Check each one, as below.
   3. Do the [chain validation](./trust-log.md#chain-validation), starting from the state of the
      checkpoint. The `previous_outer_link_hash` of the first link MUST be the `headHash` of the
      checkpoint.
   4. Verify the signatures at the [end of the range](#links). If one is missing, the check fails.
   5. Replace the checkpoint.
6. Check that the `headHash` of the checkpoint is the one of the head.
7. [Check the tree](#check-the-tree).

Links that are added during a sync are read by the next one.

### Check the newest epoch

The server could return an old epoch, to hide links that are in newer ones. The client therefore

1. [verifies the epoch](./versioned-merkle-tree.md#verify-an-epoch),
2. checks that its `time` is not more than 24 hours ago, and not more than 5 minutes in the future,
   by its own clock,
3. checks that it is not older than the newest epoch that it verified before, and has the
   [same history](./versioned-merkle-tree.md#check-the-history).

An epoch that is too old is not a sign of an attack by itself, since the writer of the tree can also
have failed. The client treats the tree as unavailable, and MUST NOT report a log as confirmed.

### Check the tree

The client can skip this if the checkpoint already has the epoch. If the checkpoint has a newer one,
the check fails.

1. [Look up](./versioned-merkle-tree.md#look-up-a-key) the key of the log, for example
   [over HTTP](./versioned-merkle-tree-http.md).
2. If the key is present, read the tree entry, and check that its hash is the `value_hash`.
3. Compare the result with the log and the checkpoint:

   | Tree                                                                | Result                                                                         |
   | ------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
   | Entry with a larger `length` than the log                           | Fail. The server hides links                                                   |
   | Entry with a `headHash` that the log does not have at this `length` | Fail. The server shows another log                                             |
   | Entry with a smaller `length` than the one in the checkpoint        | Fail. The tree went back                                                       |
   | Any other entry                                                     | The log is confirmed up to this `length`                                       |
   | No entry, but the checkpoint has one                                | Fail. The tree went back                                                       |
   | No entry, and the checkpoint has none                               | Own log: not confirmed. Another log: [`KeysNotAvailable`](#keys-not-available) |

4. Store the epoch and the entry in the checkpoint.
5. Check that the latest epoch that the log [witnessed](./trust-log.md#split-view-attack) has the
   [same history](./versioned-merkle-tree.md#check-the-history) as this epoch. Otherwise, the check
   fails. If the log witnessed a newer epoch, the client starts again from step 1 of the
   [sync](#sync). If the server still returns an older epoch than that, the check fails, because it
   hides epochs.

A client that syncs several logs uses the same epoch for all of them, so that it verifies the epoch
once and reads shared tiles once.

Links after the entry are not in the tree yet. The client can use them, because they are signed with
a key of the log. It MUST NOT use a log of another actor that was never confirmed, because the
server can have made it up. This also applies if it has a pin for the log.

An actor that finds its own link missing from the tree after more than 24 hours SHOULD report it.

### Keys

The client needs

- every signature key in the log, to check its proof of possession and the links that it signed,
- every other key that it is going to use, such as an active encryption key.

It MUST check that the thumbprint of the key is the one in the `add_key` body, and that the type and
the algorithm are the same. It stores the key, and does not read it again.

A key MUST only be used as its [status](./trust-log.md#key-status) allows. Links that it signed
while it was active stay valid.

### Pins

The own log of a client can pin a link of another log, by sequence number and hash. The client MUST
check that the other log has a link with this hash at this position. This also applies to the first
sync, when there is no checkpoint yet.

### Other message types

A checkpoint only has the state of its `types`. To replay other types, the client starts from link
0, and MUST check that the last link of the old checkpoint still has its `headHash`. It keeps the
old checkpoint until then.

### Keys not available

`KeysNotAvailable` means that the tree proves that it has no entry for another actor. The actor has
no log, its log is not [bound](./trust-log.md#binding-a-log-to-its-actor) yet, or it is not in the
tree yet. The client cannot tell which one it is.

- It is not a failed check, and MUST NOT be reported as an attack.
- The client MUST NOT use keys from this log, also if the server returns one. It MAY try again with
  a later epoch.
- It MUST NOT be returned if the client has an entry or a pin for the log. The log was in the tree
  before, so this is a failed check.
- It MUST NOT be returned without the proof, for example if the server does not return the tree.

### Failures

If a check fails, the client

- MUST NOT use the links of that range, or later ones,
- MUST keep the last checkpoint. Starting again without it would accept another log,
- MUST report the failure as a possible attack, and not as a network error.

There is one exception. If the log belongs to another actor, was never confirmed and has no pin, the
server can have made up the checkpoint. If the tree check fails, the client MUST discard this
checkpoint, and starts from link 0 in the next sync.

A 404 for a log without a checkpoint counts as a log with the `length` 0, and the client continues
with the tree. A 404 for a log with a checkpoint is a failed check. The client cannot tell a lost
access from a hidden log.

If a sync is interrupted, the next one continues from the last checkpoint. Two syncs of the same log
MUST NOT replace a checkpoint with a shorter one.

The client MUST limit the size of a body, and MUST NOT follow redirects to another host.

## Example

A client has the first 120 links of an organization. Since then, the organization added two members
and a key.

```text
GET /trust-logs/organization/{id}/head
If-None-Match: "<hash of link 119>"

200
ETag: "<hash of link 122>"
Cache-Control: private, no-cache
{ "length": 123, "headHash": "<hash of link 122>" }

GET /trust-logs/organization/{id}/links?from=120&to=123&types=

200
Cache-Control: private, max-age=31536000, immutable
{ "links": [
  { "outer": "<add_member>" },
  { "outer": "<add_key>", "signature": "...", "inner": "..." },
  { "outer": "<add_member>", "signature": "..." }
] }

GET /keys/{thumbprint}

200
Cache-Control: public, max-age=31536000, immutable
```

The client asked for no other message types. It gets the outer links of the new members, and the
signature of the last one.

## Security considerations

- **First sync.** Without the tree, the client would accept any valid log. The tree shows that the
  log is the one that everyone else sees.
- **Hidden links.** The tree shows links that the server hides, such as a revocation, once an epoch
  has them. Until then, the server can hide them from a client that never saw them.
- **Old epochs.** A server can hide links by returning an old epoch, but only for 24 hours, and not
  from a client that has seen a newer epoch, also in another log. If the server signs the tree
  itself, it can also sign a wrong time.
- **Split view.** Two clients that check the same epoch hash see the same logs. If the signer signs
  two versions of an epoch, each client can see another one. The witnessed epochs in the logs show
  this. See [Split view attack](./trust-log.md#split-view-attack).
- **Tree unavailable.** A server can withhold the tree. The client MUST NOT report the log as
  confirmed then.
- **The head is not signed.** It only says what to download. The links prove it.
- **Shared devices.** An HTTP cache does not separate the accounts on a device. The client MUST use
  one cache for each account, or not use the HTTP cache for links.
- **Metadata.** The server learns which logs a client reads, and when. Anyone who can read the tree
  and knows the ID of an actor can see whether it has a log, and when the log changes.

## Open questions

1. Who signs the tree, and do independent parties check it?
2. How does a client sync many logs, such as those of all members of an organization? One request
   for each head is slow. A request with several heads could return only those that changed.
3. Should links be sent as CBOR? Base64 adds a third to the size of signatures.
