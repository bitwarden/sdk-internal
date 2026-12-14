# bitwarden-local-account-settings

Reads and writes the local account settings: the data of a user's account on one device that
features need on an unlocked account, for example the data of the unlock methods on the device.
Features such as the encrypted migrations use the settings. Unlock does not use them.

The settings are kept in the key-management state bridge, sealed with the local user data key, so
they are available only while the client is unlocked.

## Unlock data across unlock methods

An unlock records the data of its unlock method that other features need, for example the master
password or the Key Connector key. After a later unlock with another method, for example a PIN, a
feature uses that data without asking the user, for example to wrap a new user key with the master
password.

```mermaid
sequenceDiagram
    actor User
    participant Unlock
    participant Settings as Local account settings
    participant Feature

    User->>Unlock: Unlocks with the master password
    Unlock->>Settings: Records the master password
    Note over User,Feature: Later
    User->>Unlock: Unlocks with a PIN
    Feature->>Settings: Reads the master password
    Feature->>Feature: Uses it without asking the user
```

A feature that finds a recorded value outdated, for example after a master password change on
another device, removes it. The next unlock with that method records the current value.
