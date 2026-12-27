# bitwarden-seeder-server

SDK bindings for the Seeder, the test data tool in the `util/Seeder` folder of the
[server repository](https://github.com/bitwarden/server). The Seeder calls this crate from C# to
create the encrypted data that a client would send to the server.

`SeederClient` wraps a `bitwarden_core::Client`. Create one client for each seeded user.

## Commercial license

The Secrets Manager operations use crates from `bitwarden_license/`, so they are behind the
`bitwarden-license` feature.

## UniFFI version

The C# bindings are generated with
[`uniffi-bindgen-cs`](https://github.com/NordSecurity/uniffi-bindgen-cs), and its latest release
supports UniFFI 0.32. The rest of the workspace uses UniFFI 0.33, so this crate pins its own
version.

The `uniffi` feature of the SDK crates uses the workspace version, and the two versions are not
compatible. As a result, this crate keeps that feature off and exports the SDK types again in
`src/uniffi_support.rs`.

When `uniffi-bindgen-cs` supports the workspace version
([pull request](https://github.com/NordSecurity/uniffi-bindgen-cs/pull/198)):

1. Use the workspace version of UniFFI in `Cargo.toml`.
2. Turn on the `uniffi` feature of the SDK crates.
3. Remove the exports in `src/uniffi_support.rs` that this feature covers. The exports of types from
   crates without a `uniffi` feature, such as `OrganizationKeyPair`, stay.
