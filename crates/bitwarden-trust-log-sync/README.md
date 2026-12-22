# bitwarden-trust-log-sync

Connects the `SyncEngine` of [bitwarden-trust-log](../bitwarden-trust-log) to the SDK:

- `HttpRemote` implements `SyncRemote` on the Bitwarden API.
- `SdkStorage` implements `StorageRepository` on an SDK `Repository`.

## Status

Proof of concept. The server does not implement the endpoints yet, and `TrustLogRecord` is not in
the SDK-managed database migrations. Until it is, the SDK-managed database cannot store it.

## Usage

```rust,ignore
let remote = HttpRemote::new(client.get_part());
let storage = SdkStorage::new(repository);
let engine = SyncEngine::new(remote, storage, registry);

let synced = engine.pull(actor, reader).await?;
```

## Endpoints

`{kind}` is `user`, `organization` or `provider`. Binary values are base64.

| Request                               | Body                                         | Response                                                        |
| ------------------------------------- | -------------------------------------------- | --------------------------------------------------------------- |
| `GET /trust-logs/{kind}/{id}?types=…` |                                              | `{ links: [{ outer, signature?, inner? }], verifyingKeys: [] }` |
| `POST /trust-logs/{kind}/{id}/links`  | `{ outer, signature, inner, verifyingKey? }` | Status only                                                     |

- `types` is a comma-separated list of message types for sparse replay. It is absent for full
  replay, and empty if only key events are replayed.
- Every outer link is served. Sparse replay also needs the signature and inner message of all
  `add_key` and `revoke_key` links, and the signature of the last link.
- An actor without a log has an empty list of links.
- `verifyingKeys` includes the keys of revoked signature keys.
- `verifyingKey` is the signature key the link adds.

| Status of the `POST`         | Meaning                                            |
| ---------------------------- | -------------------------------------------------- |
| `204`                        | The link is on the log                             |
| `409`                        | The position is taken                              |
| `400`, `403`, `413` or `422` | The link is refused, and is not sent again         |
| Any other                    | Unknown whether it was stored, so it is sent again |

## Limitations

- An SDK `Repository` has no compare-and-swap. Two processes that share storage can replace a newer
  pin with an older one.
- The size of a response is not limited.
- While uploads fail with a status such as `404`, nothing can be appended. There is no way to
  discard the pending link.
