# bitwarden-encrypted-migrator

Runs the encrypted migrations of an account. An encrypted migration changes keys or encrypted data
to the current format, so it needs the keys of the unlocked account. A migration upgrades one of:

- the local state of the user on this device, for example the PIN, biometric unlock, or the local
  user data key,
- the account on the server,
- the data of other accounts, for example the members of an organization that the user administers.

Each migration checks whether the account needs it, right before the migration runs. Some migrations
also need the master password.

## The master password and the Key Connector key

An unlock with the master password stores the master password in the local account settings of the
user, and an unlock with Key Connector stores the Key Connector key. A migration that needs one of
them reads it from the settings with `bitwarden-local-account-settings`, so it runs also after an
unlock with another method, for example a PIN. Without a stored master password, a migration that
needs it returns `MigrationNeed::NeedsMasterPassword`, and the run skips it.

## Blocking and background migrations

This crate runs background migrations. Login, unlock, and sync do not wait for them. A migration
that must finish before the vault is usable blocks the unlock or the sync, and is not in this crate:

- after an unlock: `on_unlock_handler` in `bitwarden-core`,
- with the sync data: `handle_crypto_sync` in `bitwarden-crypto-sync-handler`.

Use a blocking migration only when the vault is not usable without it. A blocking migration that
calls a slow server keeps the user on the lock screen.

## When the migrations run

On WASM, the SDK runs the migrations of each user 5 seconds after an unlock or a sync, so that the
data of the unlock or the sync reaches state. A client that the host called
`disable_local_unlock_migrations` on, for example the popup client next to the background client,
and `reinit_user_crypto` do not schedule a run on unlock.

Only one run of a user is in progress at a time. An unlock or a sync during a run schedules another
run when the run ends, because a sync can bring data that the run did not see. A failed migration
runs again after the next unlock or sync.

All SDK clients of a user share one schedule, so that the user's runs do not overlap when the host
has more than one client for the user, for example after it replaces the client.

`setup_encrypted_migrator` sets up a client, and `bitwarden-pm` calls it for each WASM client.
