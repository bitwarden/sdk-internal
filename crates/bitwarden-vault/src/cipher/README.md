# Cipher Module

Data model, encryption, and decryption for vault items (logins, cards, identities, secure notes, SSH
keys).

## Type layers

| Type                                        | Role                           | Notes                                                                                                                                                                                                                             |
| ------------------------------------------- | ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Cipher`                                    | Server / storage model         | Encrypted payload + metadata. Sensitive data is either per-field `EncString`s (legacy) or a single sealed `data` string (blob — see below).                                                                                       |
| `CipherView`                                | Fully decrypted DTO            | Returned to clients for display and editing.                                                                                                                                                                                      |
| `CipherListView`                            | Summary projection for list UI | Plaintext `name` + `subtitle` + type-specific preview + copyable hints. Smaller memory footprint than `CipherView` and omits highly sensitive fields (e.g. password, SSH private key) — one row per cipher times the whole vault. |
| `CipherCreateRequest` / `CipherEditRequest` | Public input DTOs              | Entry points into `CiphersClient::create` / `edit`.                                                                                                                                                                               |
| `CipherRequestModel`                        | Server wire format             | What `create` / `edit` send to the API.                                                                                                                                                                                           |

## Storage formats

A `Cipher` can be stored in one of two formats at rest, detected per-cipher:

- **Legacy (field-level)** — individual sensitive fields (`name`, `notes`, `login.username`, etc.)
  are each encrypted as separate `EncString`s.
- **Blob** — sensitive item content (name, notes, type-data, custom fields, password history) sealed
  into a single `Cipher.data` opaque string via a data envelope (CEK + wrapped key, see
  [`blob/`](./blob/)). The opaque string is JSON stored verbatim —
  `{"format_version":…,"wrapped_cek":…,"envelope":…}` — where `wrapped_cek` and `envelope` are the
  base64 inner crypto material. Everything else — non-sensitive metadata (`favorite`, `folder_id`,
  dates) and separately-encrypted data (`attachments`, `local_data`) — stays alongside the blob on
  the `Cipher` struct.

Detection happens via `blob::try_parse_blob(&Cipher)`, which returns `Some(SealedCipherBlob)` when
the `data` string is a JSON object carrying the top-level `format_version` key and `None` otherwise
(legacy field-level `CipherData` never contains it — the same probe is mirrored server-side). Blob
and legacy ciphers coexist during rollout — a single `Vec<Cipher>` from the API routinely contains
both.

## Decryption flow

`Cipher` implements `Decryptable<…, CipherView>` and `Decryptable<…, CipherListView>` directly, so
external callers (`bitwarden-exporters`, `bitwarden-user-crypto-management` key rotation, and tests)
just call `key_store.decrypt(&cipher)` without choosing a path. The impl calls
`blob::try_parse_blob(&Cipher)` and, when it returns `Some`, dispatches to the blob unseal flow; a
`None` routes to the legacy lenient path. `decrypt_list` likewise accepts a homogeneous
`Vec<Cipher>` and routes per-cipher.

`StrictDecrypt<Cipher>` is a `pub(crate)` wrapper that implements the same `Decryptable` traits, but
its legacy branch propagates field decryption errors instead of silently nulling them out. It also
dispatches blob ciphers through the blob path (the strict/lenient distinction does not apply to blob
unseal — it is all-or-nothing). `CiphersClient` constructs `StrictDecrypt(cipher)` only when the
`PM-34500-strict_cipher_decryption` feature flag is on, and falls back to bare `Cipher` otherwise.
The flag and `StrictDecrypt` are both scheduled for removal in PM-34531.

```mermaid
flowchart LR
    A[Cipher] --> C{try_parse_blob = Some?}
    C -->|Yes| D[decrypt_blob_cipher]
    C -->|No| F[lenient_decrypt_*]
    SC[StrictDecrypt&lt;Cipher&gt;] --> SCC{try_parse_blob = Some?}
    SCC -->|Yes| D
    SCC -->|No| E[strict_decrypt_*]
    D --> G[CipherView]
    E --> G
    F --> G
    G -.target = CipherListView.-> H[CipherView::to_list_view]
    H --> I[CipherListView]
    E -.direct to CipherListView.-> I
    F -.direct to CipherListView.-> I
```

### Dispatch matrix

| Cipher format | Wrapper                     | `CipherView` path             | `CipherListView` path                              |
| ------------- | --------------------------- | ----------------------------- | -------------------------------------------------- |
| Blob          | `Cipher` or `StrictDecrypt` | `decrypt_blob_cipher`         | `decrypt_blob_cipher` → `CipherView::to_list_view` |
| Legacy        | `Cipher` (default)          | `lenient_decrypt_cipher_view` | `lenient_decrypt_cipher_list_view`                 |
| Legacy        | `StrictDecrypt<Cipher>`     | `strict_decrypt_cipher_view`  | `strict_decrypt_cipher_list_view`                  |

## Encryption flow

Encryption entry points (`CiphersClient::encrypt`, `encrypt_list`, `encrypt_cipher_for_rotation`,
the `create` / `edit` request paths and their admin counterparts, `change_login_password`, and
`bitwarden-exporters`) choose a format per cipher with `should_use_blob_encryption` and wrap the
`CipherView` in `EncryptMode`:

- **`EncryptMode::Blob`** when the cipher belongs to an individual vault (no `organization_id`) and
  the user's security state version is at least `BLOB_SECURITY_VERSION`.
- **`EncryptMode::Legacy`** otherwise. Blob encryption for organization-vault ciphers is tracked in
  [PM-32430](https://bitwarden.atlassian.net/browse/PM-32430).

The `CompositeEncryptable` impl on `EncryptMode<CipherView>` seals the blob or encrypts each field
under an explicit wrapping key, so key rotation can encrypt under the new key's `Local` slot rather
than the view's `User` / `Organization` slot.

`LoginView.http_authentication_enabled` is stored in both formats. The blob stores it as a `bool`,
with an unset value stored as `false`. The legacy format stores it unencrypted on `Login`, like
`autofill_on_page_load`, and keeps an unset value unset. Re-encrypting a legacy cipher in the blob
format carries it into the blob through the decrypted view. `CipherLoginModel` has no property for
it until the server adds one and the API bindings are regenerated, so it does not yet reach the
server for legacy ciphers.

## Decryption diagnostics

`decryption_report` reports which parts of a cipher fail to decrypt and can remove them, for the
clients' data recovery tool. `CiphersClient::inspect_decryption` returns a `CipherDecryptionReport`
per cipher, and `CiphersClient::remove_undecryptable_fields` saves a cipher without its failing
parts.

- **Independent of the strict flag.** The lenient path drops failing fields silently and the strict
  path fails the whole cipher without naming the field. The report names each failing field the same
  way under both, using the cipher's camelCase JSON paths (`login.password`, `fields.value`, …) plus
  a list index where relevant. It never contains decrypted or encrypted values.
- **Status.** `Undecryptable` when the cipher key can't be decrypted, sealed or restricted data
  can't be opened, or every encrypted value fails. `PartiallyDecryptable` when only some fail.
- **Removal keeps everything else byte-for-byte.** Failing optional values are cleared, list entries
  whose required value fails (URIs, passkeys, password history) are dropped, and a failing name is
  replaced with a caller-supplied localized placeholder; nothing else is re-encrypted. `data` is
  cleared because the server stores it verbatim and it would restore the removed values. The update
  carries `last_known_revision_date`, so the server rejects it if the cipher changed meanwhile.
- **Attachments are out of scope.** They are neither reported nor removed. The client checks
  attachments separately (including their contents) and renames, upgrades or deletes them, so each
  failure has one owner.
- **Not removable.** A failing SSH private key can't be removed without leaving the cipher invalid,
  so such ciphers can only be deleted. Blob and restricted ciphers decrypt all-or-nothing, so they
  are either `Decryptable` or `Undecryptable`.

## Wrapper types

- **`StrictDecrypt<T>(T)`** — transitional `pub(crate)` variant whose `Decryptable` impl propagates
  field decryption errors instead of silently nulling out affected fields. Gated behind
  `PM-34500-strict_cipher_decryption` inside `CiphersClient`; external callers do not see it. Will
  eventually replace the default lenient `Decryptable` impls (tracked in PM-34531). Both this
  wrapper and the bare `Cipher` impl dispatch blob-encrypted ciphers through the blob unseal flow.

## Submodules

- [`blob/`](./blob/) — blob sealing / unsealing, versioned blob format (currently `CipherBlobV1`),
  view ↔ blob conversions, and test vectors pinning the wire format.
- `cipher_client/` — `CiphersClient` and its `create`, `edit`, `delete`, `restore`, `share`, and
  attachment sub-clients.
- `decryption_report` — field-level decryption diagnostics and removal of undecryptable fields.
- `cipher_permissions`, `cipher_view_type`, `field`, `linked_id`, `local_data` — supporting types.
- `attachment`, `attachment_client` — attachments (always encrypted outside the blob / field-level
  payload).
- Per-type modules: `login`, `card`, `identity`, `secure_note`, `ssh_key`.
