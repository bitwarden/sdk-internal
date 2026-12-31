# bitwarden-enc-string-parser

UniFFI binding that exposes [`EncString`][encstring] parsing to consumers that do not perform
encryption or decryption. Primary user: the Bitwarden server, which validates inbound ciphertexts
without ever holding key material. The server loads this crate as a cdylib through
[uniffi-bindgen-cs](https://github.com/NordSecurity/uniffi-bindgen-cs).

## What this crate does

Given the string form of an `EncString`, it returns a structured [`ParsedEncString`](src/lib.rs)
describing:

- Which on-wire variant it is (type `0`, `2`, `7`, or unparseable).
- For COSE Encrypt0 messages, the protected-header fields the server cares about: `key_id` and
  content-encryption `algorithm`.

That is the complete public surface. The crate holds no keys, performs no cryptography, and never
decrypts.

## Relationship to bitwarden-crypto

`bitwarden-crypto` owns `EncString`, its parser, and the private-use COSE algorithm labels. This
crate is the UniFFI binding on top of them.
