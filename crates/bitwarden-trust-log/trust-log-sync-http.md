# Trust log sync over HTTP

Status: draft

A client downloads the [trust log](./trust-log.md) of an actor and the public keys on it. After the
first sync, it downloads only new links and new keys. The client does not trust the server.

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
     | GET .../keys/{thumbprint}      only for a new key  |
     | -------------------------------------------------> |
     | <--------------------------------------------- key |
  checkpoint: 123 links
```

## Checkpoint

For each log, the client stores what it verified:

| Field      | Content                                                                  |
| ---------- | ------------------------------------------------------------------------ |
| `length`   | Number of verified links. The next link has this sequence number         |
| `headHash` | Hash of the last verified outer link                                     |
| `state`    | [Log state](./trust-log.md#log-state) after that link, with revoked keys |
| `types`    | Message types that were replayed                                         |
| `hashes`   | Hash of every outer link. Only if the client has to check older pins     |

Before the first sync, `length` is 0 and `headHash` is 32 zero bytes, as in the
`previous_outer_link_hash` of the genesis link.

The storage of the client is trusted.

## Requests

All requests are `GET`, start with `{base}/trust-logs/{kind}/{id}`, and are authenticated. `{base}`
is an `https` URL. `{kind}` is `user`, `organization` or `provider`. `{id}` is the lowercase UUID of
the actor.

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
  links are selected. If it is empty, only key events are.
- Parameters MUST be in the order above, so that the same request has the same URL.

| Field       | Present for                                                                 |
| ----------- | --------------------------------------------------------------------------- |
| `outer`     | Every link                                                                  |
| `signature` | Selected links, `add_key`, `revoke_key`, and the last link of the range     |
| `inner`     | Selected links, `add_key` and `revoke_key`, if the reader is entitled to it |

The last link of every range is signed, so that each range can be verified before the next one is
read.

### Key

```text
GET /keys/{thumbprint}
```

Returns the public key that an `add_key` link of this log names, as an encoded COSE key.
`{thumbprint}` is 64 lowercase hex digits. The server MUST also return revoked keys, which are
needed to verify older links.

## Caching

| Response                                | `Cache-Control`                        |
| --------------------------------------- | -------------------------------------- |
| Head, 200 and 304                       | `private, no-cache`, with an `ETag`    |
| Links                                   | `private, max-age=31536000, immutable` |
| Links, if an inner message was withheld | `no-store`                             |
| Key                                     | `public, max-age=31536000, immutable`  |
| Any other status                        | `no-store`                             |

- `no-cache` lets a cache store the head, but it has to ask the server before each use.
- A range never changes, because links are never changed or removed. A range without `to` would
  change, so the server MUST reject it.
- Links are `private`, because inner messages depend on the reader.
- A withheld inner message can become readable later, so that response is not stored.
- A key is identified by its hash. Every actor and reader gets the same bytes.

## Status codes

| Status   | Meaning                                                                     |
| -------- | --------------------------------------------------------------------------- |
| 200      | The body is as described above                                              |
| 304      | The head did not change                                                     |
| 400      | The path or a parameter is invalid                                          |
| 401      | The client is not authenticated                                             |
| 404      | The actor, the range or the key does not exist, or the reader has no access |
| 429, 5xx | The client MAY retry later                                                  |

## Sync

1. Load the checkpoint. If there is one, send its `headHash` as `If-None-Match`.
2. Read the head. On a 304, the sync is complete.
3. Compare it with the checkpoint:

   | Head                              | Result                             |
   | --------------------------------- | ---------------------------------- |
   | Smaller `length`                  | Fail. The server removed links     |
   | Same `length`, same `headHash`    | The sync is complete               |
   | Same `length`, another `headHash` | Fail. The server shows another log |
   | Larger `length`                   | Continue                           |

4. Read the links from the `length` of the checkpoint up to the `length` of the head, in ranges of
   at most 1000 links.
5. For each range, in order:
   1. Check that it has exactly the requested links.
   2. Read the keys that the client needs and does not have. Check each one, as below.
   3. Do the [chain validation](./trust-log.md#chain-validation), starting from the state of the
      checkpoint. The `previous_outer_link_hash` of the first link MUST be the `headHash` of the
      checkpoint.
   4. Verify the signature of the last link.
   5. Replace the checkpoint.
6. Check that the `headHash` of the checkpoint is the one of the head.

Links that are added during a sync are read by the next one.

### Keys

The client needs

- every signature key that signed a link whose signature it verifies,
- every other key that it is going to use, such as a valid encryption key.

It MUST check that the thumbprint of the key is the one in the `add_key` body, and that the type and
the algorithm are the same. It stores the key, and does not read it again.

A key MUST NOT be used if the state has it as revoked, except to verify links from before the
revocation.

### Pins

The own log of a client can pin a link of another log, by sequence number and hash. The client MUST
check that the other log has a link with this hash at this position. This also applies to the first
sync, when there is no checkpoint yet.

### Other message types

A checkpoint only has the state of its `types`. To replay other types, the client starts from link
0, and MUST check that the last link of the old checkpoint still has its `headHash`. It keeps the
old checkpoint until then.

### Failures

If a check fails, the client

- MUST NOT use the links of that range, or later ones,
- MUST keep the last checkpoint. Starting again without it would accept another log,
- MUST report the failure as a possible attack, and not as a network error.

A 404 for a log with a checkpoint is a failed check. The client cannot tell a lost access from a
hidden log.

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

GET /trust-logs/organization/{id}/keys/{thumbprint}

200
Cache-Control: public, max-age=31536000, immutable
```

The client asked only for key events. It gets the outer links of the new members, and the signature
of the last one.

## Security considerations

- **First sync.** Without a checkpoint or a pin, the client accepts any valid log. The server can
  show a log that it made up.
- **Hidden links.** The server can answer with an old head. The client only detects a head that is
  older than its checkpoint or a pin, so a revocation can be hidden.
- **Split view.** The server can show different logs to different clients. See
  [Split view attack](./trust-log.md#split-view-attack).
- **The head is not signed.** It only says what to download. The links prove it.
- **Shared devices.** An HTTP cache does not separate the accounts on a device. The client MUST use
  one cache for each account, or not use the HTTP cache for links.
- **Metadata.** The server learns which logs a client reads, and when.

## Open questions

1. Should the client check the head against a [versioned Merkle tree](./versioned-merkle-tree.md)
   that maps each log to its last link? This would detect hidden links and a split view.
2. How does a client sync many logs, such as those of all members of an organization? One request
   for each head is slow. A request with several heads could return only those that changed.
3. Should links be sent as CBOR? Base64 adds a third to the size of signatures.
