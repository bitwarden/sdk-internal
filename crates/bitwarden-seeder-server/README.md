# bitwarden-seeder-server

SDK bindings for the Seeder, the test data tool in the `util/Seeder` folder of the
[server repository](https://github.com/bitwarden/server). The Seeder calls this crate from C# to
create the encrypted data that a client would send to the server.

`SeederClient` wraps a `bitwarden_core::Client`. Create one client for each seeded user.

- The client works offline. Its server URLs point to a host that does not exist.
- The client always uses the cipher suite of the Bitwarden cloud, so seeded accounts do not depend
  on the environment that the Seeder runs in.

## UniFFI version

The C# bindings are generated with
[`uniffi-bindgen-cs`](https://github.com/NordSecurity/uniffi-bindgen-cs), and its latest release
supports UniFFI 0.32. The rest of the workspace uses UniFFI 0.33, so this crate pins its own
version. Remove the pin and the matching rule in `.github/renovate.json5` when `uniffi-bindgen-cs`
supports the workspace version.
