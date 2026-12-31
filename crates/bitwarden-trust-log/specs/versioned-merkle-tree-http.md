# Versioned Merkle tree over HTTP

Status: draft

A server publishes the records of a [versioned Merkle tree](./versioned-merkle-tree.md) as static
files. A client reads them, and looks up keys itself. The client does not trust the server.

The key words MUST, MUST NOT, SHOULD and MAY are used as in
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). "Tree spec" is the document linked above. It
defines all records and hashes.

```text
  Writer ---> records ---> HTTP server ---> Client
              0/header     GET /1/header    has the public key,
              0/root                        and the epoch that it wants
              0/signature
              0/4
              1/header
              1/root
              1/signature
```

The server has no signing key and runs no tree code.

## Request

```text
GET {base}/{epoch}/{name}
```

`{base}` is an `https` URL that identifies one tree. `{name}` is the name of a record in the tree
spec.

```abnf
epoch = "0" / (%x31-39 *DIGIT)      ; at most 18446744073709551615
```

### Newest epoch

```text
GET {base}/latest
```

Returns the number of the newest epoch, as `epoch` above, in ASCII. The response has
`Content-Type: text/plain` and `Cache-Control: no-cache`. It is not signed, so the client MUST check
the time of the epoch.

## Response

| Status | Meaning                                           | Body             | `Cache-Control`                       |
| ------ | ------------------------------------------------- | ---------------- | ------------------------------------- |
| 200    | The record exists                                 | The record bytes | `public, max-age=31536000, immutable` |
| 404    | The record does not exist, or the path is invalid | Ignored          | `no-store`                            |
| 405    | The method is not `GET` or `HEAD`                 | Ignored          | `no-store`                            |
| 5xx    | The server failed. The client MAY retry           | Ignored          | `no-store`                            |

A 200 response has `Content-Type: application/octet-stream`.

Records never change, so every record can be cached. A 404 cannot, because the epoch can be added
later.

## Server

- All records of an epoch MUST be available before one of them is served.
- A record MUST NOT change or be removed after it was served.
- A path that does not match the grammar MUST return 404. It MUST NOT be used as a file path.
- A failure to read a record MUST return 5xx, not 404.

## Client

The client has `{base}`, the public key of the tree, and the number `N` of the epoch that it wants.
It can get the newest one from `/latest`.

1. Read `/{N}/header`, `/{N}/root` and `/{N}/signature`. The requests can be sent at the same time.
2. Verify the epoch, as in "Verify an epoch" of the tree spec. If the client verified an older epoch
   before, also do "Check the history".
3. Look up the key, as in "With tiles" of the tree spec. Each tile is one request, after the one for
   its parent.

If the client reads the root tile again, it MUST check its hash again.

A 404 for `/{N}/header` means that the server does not have the epoch. A 404 for any other record is
a failure. The client MUST NOT report the key as absent.

The client

- MUST stop reading a body that is longer than the record can be: 1037 bytes for a tile, 72 bytes
  for a header, and the length of the signature algorithm for a signature, such as 2420 bytes for
  ML-DSA-44,
- MUST NOT follow redirects to another host,
- SHOULD set a timeout,
- MAY cache verified records without a time limit.

## Example

A tree with 1000 keys in epoch 0, and one changed key in epoch 1. The client looks up an absent key
at epoch 1, whose `key_hash` starts with `4d`.

| Request            | Size       | Use                                                  |
| ------------------ | ---------- | ---------------------------------------------------- |
| `GET /1/header`    | 72 bytes   | Time, root hash, and the hash of epoch 0             |
| `GET /1/root`      | 653 bytes  | Slot `4` is an inner slot of epoch 0                 |
| `GET /1/signature` | 2420 bytes | Signature of the epoch                               |
| `GET /0/4`         | 645 bytes  | Slot `d` is an inner slot of epoch 0                 |
| `GET /0/4d`        | 461 bytes  | The slot does not have the key, so the key is absent |

## Security considerations

The security considerations of the tree spec apply, with the server as the storage. In addition:

- **Denial of service.** The server can withhold records. This makes a lookup fail, but cannot
  change its result.
- **Lookup privacy.** The requested paths show the server the first digits of `key_hash`.
- **Content privacy.** Anyone who can read the records can check whether a guessed key exists.
- **Transport.** The verification does not depend on TLS. TLS hides the requested paths from others.

## Open questions

1. Is the API public, or does it need authentication? Public caches only work without it.
2. Should the server also return a signed header and a proof in one response? It needs one round
   trip and does not reveal whole tiles, but the server has to run tree code and learns the full
   `key_hash`.
