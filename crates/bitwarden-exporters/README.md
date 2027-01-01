# Bitwarden Exporters

Contains the export and import functionality for Bitwarden Password Manager.

## Supported formats

| Format              | Export | Import | Source                  |
| ------------------- | ------ | ------ | ----------------------- |
| CSV                 | Yes    | No     | `src/csv.rs`            |
| JSON                | Yes    | No     | `src/json.rs`           |
| Encrypted JSON      | Yes    | No     | `src/encrypted_json.rs` |
| Credential Exchange | Yes    | Yes    | `src/cxf/`              |

- **CSV** — Flat export of Login and SecureNote items only. Cards, identities, and SSH keys are
  excluded.
- **JSON** — Unencrypted JSON containing all cipher types (Login, SecureNote, Card, Identity,
  SshKey) and folders.
- **Encrypted JSON** — Same structure as JSON, but password-protected using the account's KDF
  settings (PBKDF2 or Argon2id).
- **CXF (Credential Exchange Format)** — [FIDO Alliance standard][cxf-spec] for transferring
  credentials between providers. This is the only format that supports both export and import.

[cxf-spec]: https://fidoalliance.org/specifications-credential-exchange-specifications/

## Crate structure

```text
src/
├── lib.rs                 # Public types and re-exports
├── exporter_client.rs     # ExporterClient + ExporterClientExt trait (entry point)
├── export.rs              # Orchestrates decrypt → format → output
├── repository_export.rs   # State-backed personal export with filtering
├── models.rs              # Conversions between vault models and export types
├── error.rs               # ExportError (aggregates per-format errors)
├── csv.rs                 # CSV formatter
├── json.rs                # JSON formatter
├── encrypted_json.rs      # Password-protected JSON formatter
├── uniffi_support.rs      # UniFFI mobile bindings support
└── cxf/                   # Credential Exchange Format
    ├── mod.rs
    ├── export.rs          # build_cxf()
    ├── import.rs          # parse_cxf()
    └── *.rs               # Per-credential-type converters (login, card, identity, etc.)
```

## Data flow

### Export (CSV & JSON)

[`ExporterClient::export_vault`] decrypts ciphers and folders via the `KeyStore`, passes them
through the chosen format module (`csv`, `json`, or `encrypted_json`), and returns the result as a
`String`.

```rust,no_run
use bitwarden_core::Client;
use bitwarden_exporters::{ExporterClientExt, ExportFormat};
# use bitwarden_vault::{Cipher, Folder};

async fn export(client: &Client, folders: Vec<Folder>, ciphers: Vec<Cipher>) {
    let export = client
        .exporters()
        .export_vault(folders, ciphers, ExportFormat::Json)
        .await
        .unwrap();
}
```

### Personal export from state (CSV & JSON)

[`ExporterClient::export_personal_vault`] takes only the [`ExportFormat`]. It reads the
**encrypted** ciphers, folders, policies, and organizations from the SDK state repositories
(`client.platform().state()`), filters the ciphers on their plaintext metadata, and then hands the
remaining data to the same decrypt → format path as `export_vault`. Excluded ciphers are never
decrypted. The filtering matches the legacy client's individual vault export:

- Deleted ciphers (`deleted_date` set) are skipped.
- Organization-owned ciphers (`organization_id` set) are skipped.
- Cipher types restricted by a Restricted Item Types policy that applies to the user are skipped.
  Applicability uses the shared policy enforcement logic (`PolicyClient::filter_by_type`, with an
  `OrganizationUserPolicyContext` built from each `ProfileOrganization`): the policy and the
  organization must be enabled, the organization must use policies, and the user must be an Accepted
  or Confirmed member who is not a provider user. A policy whose organization is missing from the
  organization repository is enforced. A policy without a `restrictedTypes` list restricts cards;
  the effective set is the union across applicable policies.
- All folders are kept, even when every cipher in them is filtered out.
- CSV still contains only logins and secure notes (applied by the CSV formatter).

Partial (gated) ciphers are not filtered: the legacy client only drops them from its
account-encrypted export, which this crate does not produce. `export_vault` and `export_cxf` are
unchanged and apply none of these rules. This entry point is exposed to WASM only.

**Required state.** The `Cipher`, `Folder`, `Policy`, and `ProfileOrganization` repositories must be
populated. Clients that do not run the SDK sync must register client-managed repositories for all of
them, including `Folder`; otherwise the SDK-managed folder store stays empty. If the folder
repository is empty while at least one exported cipher has a `folder_id`, the export fails with
`ExportError::MissingFolders` rather than producing an export without folders. Filtered-out ciphers
do not count. A non-empty folder repository never triggers the error: an exported cipher whose
folder is not in it exports normally, keeping its `folderId` in JSON and getting an empty `folder`
column in CSV.

```rust,no_run
use bitwarden_core::Client;
use bitwarden_exporters::{ExporterClientExt, ExportFormat};

async fn export(client: &Client) {
    let export = client
        .exporters()
        .export_personal_vault(ExportFormat::Csv)
        .await
        .unwrap();
}
```

### Credential Exchange

#### Import

[`ExporterClient::import_cxf`] parses a CXF JSON string into [`ImportingCipher`] values, encrypts
each one via the `KeyStore`, and returns `Vec<EncryptionContext>` ready for storage. Each entry
pairs the encrypted cipher with the user it was encrypted for and the id of the key it was wrapped
under.

```rust,no_run
use bitwarden_core::Client;
use bitwarden_exporters::ExporterClientExt;

fn import(client: &Client, cxf_payload: String) {
    let encrypted = client
        .exporters()
        .import_cxf(cxf_payload)
        .unwrap();
}
```

#### Export

[`ExporterClient::export_cxf`] decrypts ciphers and converts them to the [Credential Exchange
Format][cxf-spec].

```rust,no_run
use bitwarden_core::Client;
use bitwarden_exporters::{Account, ExporterClientExt};
# use bitwarden_vault::Cipher;

fn export_cxf(client: &Client, account: Account, ciphers: Vec<Cipher>) {
    let cxf_json = client
        .exporters()
        .export_cxf(account, ciphers)
        .unwrap();
}
```

## Testing

Run the crate tests with:

```sh
cargo test -p bitwarden-exporters
```

Test fixtures live in the `resources/` directory (sample JSON exports, CXF payloads from Dashlane,
1Password, and Devolutions).
