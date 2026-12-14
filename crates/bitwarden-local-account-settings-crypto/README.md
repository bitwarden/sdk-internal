# bitwarden-local-account-settings-crypto

Seals the local account settings: the data of a user's account on one device that features need on
an unlocked account, for example the data of the unlock methods on the device.

`SealedLocalAccountSettings` holds the settings in a `DataEnvelope`, and the content-encryption key
of the envelope in a `SymmetricKeyEnvelope`, sealed with the local user data key. A new wrapping key
needs only a new `SymmetricKeyEnvelope`.

**This is not a client crate** and _shall not_ depend on `bitwarden-core` as a result.
`bitwarden-core` keeps the sealed settings in the key-management state bridge, and records each
unlock in them. `bitwarden-local-account-settings` reads and writes the settings for the other
features.
