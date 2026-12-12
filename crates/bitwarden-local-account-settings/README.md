# bitwarden-local-account-settings

Reads and writes the local account settings: the data of a user's account on one device that
features need on an unlocked account, for example the data of the unlock methods on the device.
Features such as the encrypted migrations use the settings. Unlock does not use them.

The settings are kept in the key-management state bridge, sealed with the local user data key, so
they are available only while the client is unlocked.
