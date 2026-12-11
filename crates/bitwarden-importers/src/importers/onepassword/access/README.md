# 1Password access module

Read access to a 1Password account. Logging in needs the username, master password and Secret Key,
plus a TOTP passcode when the account has 2FA. An SSO account needs the username instead, and the
user signs in with the identity provider. Once authenticated it downloads and decrypts every
accessible vault into a native 1Password model.

A Rust port of the OnePassword module in Bitwarden's C# `password-manager-access` library.

The 1P and BW name things differently. 1P has vaults that are independent, could be shared
separately, could have different access rights, encrypted with different keys. The importer turns
each one into a Bitwarden folder. 1P doesn't have folders, only tags.

## Notes

- Supports TOTP 2FA only ATM
- No service account support (they are not so good for export/import)
- Two entry points, `Client::open_account` and `Client::open_account_sso`, and
  `Client::sign_in_methods` to tell which one an account needs. No vault selection, no random access
- Added `crypto-bigint` and `icu_normalizer` to the workspace, will increase the wasm size.
- SRP uses `crypto-bigint` rather than `num-bigint` for the constant-time `modpow`
- The legacy path is transcribed from the client and cannot be tested end to end. Patching the web
  client to mint a `PBES2-HS256` account fails: the server answers `POST /api/v1/user/auth` with a
  400, so no new account can be created on it. `fixtures/master-key-vectors.json` covers the
  derivation for both algorithms instead
- `v2/` is a copy of the download (types suffixed `V2`) used by the staged import
  (`open_onepassword_account`), with the one-step import's code left as it was. It differs in two
  ways: its decrypted data is zeroed when dropped, and its sign-in asks for the two-step code again
  after a bare 400 or 401. Changes to the download or the conversion must be made in both copies
  until the one-step import is retired
- In `v2/`, the credentials, the keys, the plaintext buffers of the key unwrap and the item
  payloads, the key material parsed out of them (`AesKeyJsonV2`, `RsaKeyJwkV2`, the decoded RSA key
  in `rsa.rs`), the master key and its intermediate values (`kdf.rs`), and the downloaded account
  (vaults and items) are zeroed when dropped; the one-step import zeroes only the credentials and
  the keys. Not zeroed: the session-decrypted response bodies (`rest.rs`), vault attributes (the
  vault name), the converted ciphers the import hands on (`ImportingCipher`, in
  `bitwarden-exporters`), the titles of skipped items, the numbers inside a field's JSON value, the
  scratch buffer serde uses to decode an escaped string, and copies of fixed-size arrays that Rust
  moved on the stack before they reached a `Zeroizing` wrapper
- The replay tests run on an account captured into `fixtures/account`, re-keyed to the fake
  credentials in `replay.rs`. After a recapture, run `node scripts/reencrypt.mjs <keysets|account>`
  from `fixtures` on each response, passing the real account's credentials as `--old-*`

## SSO

- The crypto is pinned by the generated test vectors in `fixtures/sso-vectors.json`, and
  `sso/flow_tests.rs` runs the whole login against a fake server
- `fixtures/sso-1password-exchanges.json` holds two exchanges recorded from 1Password's own CPace
  WASM playing both devices, one with the right code and one with a wrong one
- A wrong verification code shows in `taga`. Like 1Password's web client, the new device still sends
  `tagb`, which tells the enrolled device to show a new code, and asks again once the new `msga`
  says that code is showing. The third wrong code ends the import with
  `OnePasswordVerificationCodeFailed`
- Every import is a new device with a fresh uuid and nothing is kept between imports, so the user
  approves it on an enrolled device and types the verification code shown there. Then a CPace
  exchange (Ristretto255) hands over the credential bundle, the SRP x and the account unlock key
- Added `curve25519-dalek` to the workspace

## TODO

- The client fingerprint lives in `identity.rs`: app version, HTTP library and per-platform strings.
  Question: do we need per-platform impersonation, or is one fixed identity enough?
- There are many tests converted from the C# repo, they became very noisy in Rust. Do we even need
  them? See start_registers_an_unknown_device_then_retries for an example.
- Do we need to import password history?
- Legacy SRP (`SRP-4096`) is rejected, the client derives it differently and ends in SHA-1
- Decide partial-import policy: import valid data; report missing-access or explicitly unsupported
  data as skipped; should unexpected JSON, decryption or internal failures abort or also be skipped?
- The username goes on the wire raw, `v2/auth/methods` and `v3/auth/start` do not get the normalized
  one
- `OnePasswordError::TwoFactorRequired` is never constructed
- SSO: dropping the login future during an enrollment skips `end_enrollment` and the server side
  cancel; only `SsoEnrollmentContext::cancelled()` cleans up
- SSO: no UniFFI bindings for the callbacks yet
