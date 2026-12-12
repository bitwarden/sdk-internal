# bitwarden-local-account-settings

Reads and writes the local account settings: the settings of a user's account on one device, for
example the master password of the last unlock with the master password, which `bitwarden-core`
stores on unlock. Features that run on an unlocked account use the settings, for example the
encrypted migrations. Unlock does not use them.

The client keeps the settings in the key-management state bridge, sealed with the local user data
key by `bitwarden-local-account-settings-crypto`. So the settings are available only while the
client is unlocked.
