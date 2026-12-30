# bitwarden-importers

Internal crate implementing format-specific vault importers for the Bitwarden SDK. Do not use
directly.

Exposes `client.importers()` ([`ImporterClient`]) with:

- `import_kdbx` — parses a KeePass KDBX (`.kdbx`) database (3.1 + 4, via the `keepass` crate),
  encrypts the entries for the user's personal vault or a given organization, and submits them to
  the server's import endpoint. Returns per-type counts.
- `import_onepassword` — signs in to a 1Password account with its email, master password and Secret
  Key, asking a caller-supplied prompt for a TOTP code when the account requires one, downloads and
  decrypts every vault the account can open, and submits them the same way. Each vault becomes a
  folder.
- `open_onepassword_account` and `open_onepassword_account_sso` — the first half of the 1Password
  import: sign in, download, decrypt and convert, without a destination. They return an
  `OnePasswordAccount` handle that reports what could not be imported and how many items of each
  type it holds, and keeps the items inside the SDK.
- `submit_onepassword_account` — the second half: sends a handle to the personal vault or an
  organization. It consumes the handle, so a failed submit needs a new one. A handle that is not
  submitted must be released (`free()` in JavaScript). The downloaded account is overwritten once
  converted, but the converted ciphers the handle holds are not (see the access README).
  `import_onepassword` and `import_onepassword_sso` do not use these: they run the original one-step
  code, unchanged, and the two paths are kept apart on purpose until the one-step import is retired
  (the `v2` modules hold the copies the staged import runs).

## Keeper direct importer

The Keeper "direct" importer logs into Keeper's API and decrypts the vault on-device. Its access
layer is being ported from TypeScript (`clients` repo) into the `keeper` module incrementally
(strangler-fig). The first piece, `keeper::crypto`, implements **Keeper's** formats —
unauthenticated AES-CBC ("aes-v1"), AES-GCM with a prepended nonce ("aes-v2"), an ECDH-P256 →
SHA-256 → AES-GCM scheme, and Keeper's custom `encryptionParams` blob. These are **not** Bitwarden
cryptography and deliberately do not live in `bitwarden-crypto`; they use
`bitwarden-crypto-primitives`. The crypto is currently internal Rust with no WASM / UniFFI bindings
— the low-level primitives are deliberately not exposed across the FFI boundary. Platform bindings
will be created once the structured access layer (records, folders, the `sync-down` protobuf) is
ported, so the exposed surface can be record/folder-level operations rather than raw byte arrays.

## Parsing harness

The crate-internal `parsing` module ports the format-agnostic utilities of the legacy TypeScript
`BaseImporter` so the file-based importers can be ported on top of it. So far only its size limit is
used (by the KDBX importer).

- `parsing::csv` — `parse_csv`, `parse_csv_with_header`, `parse_single_row_csv`, plus
  `*_with_options` variants taking `CsvOptions` (delimiter, escape character, skipping empty lines,
  header transform): papaparse-compatible CSV (delimiter auto-detected unless one is given, line
  endings normalized, input trimmed, empty lines kept by default, ragged rows tolerated, duplicate
  headers renamed `name_1`, `name_2`, …). Input over 10 MiB is rejected (`ImportFileTooLarge`).
- `parsing::xml` — `parse_xml` rejects input over 10 MiB (`MAX_IMPORT_FILE_SIZE`, which the KDBX
  importer also uses; `ImportFileTooLarge`), then any `<!ENTITY` or `SYSTEM`/`PUBLIC` DOCTYPE
  (`UnsafeXml`), then malformed XML (`InvalidXml`), using `roxmltree`. `direct_children` replaces
  `querySelectorAllDirectChild`.
- `parsing::field_names` — the legacy password / username / notes / URI column-name lists.
- `parsing::folders` — `FolderBuilder`, the port of `processFolder`, which produces the `folders`
  and `folder_relationships` of a `ParsedImport`.

## Architecture

The shared "interchange" model (`ImportingCipher`, `CipherType`, `Login`/`Card`/…, and the
`From<ImportingCipher> for CipherView` bridge plus `encrypt_import`) lives in `bitwarden-exporters`
and is reused here — this crate depends on `bitwarden-exporters`. CXF import remains in
`bitwarden-exporters` because it is one half of a bidirectional codec.
