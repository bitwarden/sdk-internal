# bitwarden-encrypted-migrator

Runs the encrypted migrations of an account. An encrypted migration changes keys or encrypted data
to the current format, so it needs the keys of the unlocked account. A migration upgrades one of:

- the local state of the user on this device, for example the PIN, biometric unlock, or the local
  user data key,
- the account on the server,
- the data of other accounts, for example the members of an organization that the user administers.

Each migration checks whether the account needs it, right before the migration runs. Some migrations
also need the master password. A run without the master password skips them.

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
and `reinit_user_crypto` do not schedule a run on unlock. The host can also schedule a run with
`trigger_background_migrations`.

Only one run of a user is in progress at a time. An unlock or a sync during a run schedules another
run when the run ends, because a sync can bring data that the run did not see. A failed migration
runs again after the next unlock or sync.

All SDK clients of a user share one schedule, so that the user's runs do not overlap when the host
has more than one client for the user, for example after it replaces the client. A scheduled run
uses the client of the last trigger and keeps it in memory, so the run also starts after the host
frees that client. A run does not start when the user is locked.

`setup_encrypted_migrator` sets up a client, and `bitwarden-pm` calls it for each WASM client.
