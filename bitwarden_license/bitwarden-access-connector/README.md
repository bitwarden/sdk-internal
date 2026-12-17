# Bitwarden Access Connector

`bwac` rotates the passwords of privileged accounts, such as domain admins, service accounts,
appliance root logins and database roles, and saves each new password to your Bitwarden organization
vault.

It runs on your own network. The Bitwarden server decides what to rotate and when, and the connector
does the rotating, since only it can reach your systems. The server never sees a plaintext password.

The access connector is a commercial feature. It needs an active organization license with PAM
enabled.

For the security model and hardening advice, see [SECURITY.md](SECURITY.md).

## Contents

- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Target credentials](#target-credentials)
- [Microsoft Entra ID](#microsoft-entra-id)
- [Active Directory](#active-directory)
- [Databases](#databases)
- [Linux and Unix host accounts](#linux-and-unix-host-accounts)
- [Custom scripts](#custom-scripts)
- [PowerShell scripts](#powershell-scripts)
- [Running in production](#running-in-production)
- [Logs and exit codes](#logs-and-exit-codes)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## How it works

The connector only makes outbound connections and doesn't listen on any port. Run it somewhere that
can reach both your target systems and Bitwarden.

```
   your network                                  Bitwarden server
  ┌──────────────────────────┐                  ┌──────────────────┐
  │  bwac                    │  ── poll ──────▶ │  rotation jobs   │
  │    │                     │  ◀─ job ───────  │                  │
  │    │ rotate              │  ── cipher ────▶ │  org vault       │
  │    ▼                     │  ── report ────▶ │  audit log       │
  │  target systems          │                  └──────────────────┘
  │  (Entra, servers, DBs…)  │
  └──────────────────────────┘
```

Every `poll_interval` seconds (15 by default), the connector asks the server for jobs and tries to
claim one. It first checks that the vault item can be updated, then runs the rotation:

1. Look up the credentials for the target system.
2. Generate a password using the policy set on the target system in Bitwarden.
3. Reset the account's password on the target system.
4. Verify the new password took effect.
5. Encrypt the new password and save it to the vault item.
6. End the account's active sessions, if the job asks for it. A failure here doesn't fail the
   rotation.
7. Report the result to the server.

Temporary failures, such as a network error or rate limit, are retried with exponential backoff, up
to `max_retry_attempts` tries in total. Before each attempt at a step that touches the target, the
connector checks that it still has a valid session and that the job's time window hasn't closed. The
vault write and the report aren't bound by that window, so a rotation that changed the target is
always recorded.

A connector runs one rotation at a time. To rotate more accounts in parallel, run more connectors.
If two connectors try to claim the same job, one gets it and the other moves on. You can also put
connectors in different network segments to reach targets that no single host can reach. Each one
only needs credentials for its own targets.

## Requirements

- Linux (x86-64 or ARM64), macOS (ARM64) or Windows (x86-64).
- On Linux, glibc 2.34 or later on x86-64, such as RHEL 9, Debian 12, Ubuntu 22.04 or Amazon Linux
  2023, and glibc 2.39 or later on ARM64, such as RHEL 10, Debian 13 or Ubuntu 24.04.
  `ldd --version` shows the version. On x86-64 with a glibc older than 2.39, each start prints
  ``weak version `GLIBC_2.39' not found``, which is harmless.
- No root access for the connector itself. Your scripts may need their own privileges.
- No inbound network access.
- A registered access connector that hasn't been revoked, in an organization with an active license
  and PAM enabled.

The connector needs outbound access to:

| Destination                 | Used for                                                |
| --------------------------- | ------------------------------------------------------- |
| Your Bitwarden identity URL | Signing in and renewing the connector's session         |
| Your Bitwarden API URL      | Fetching and claiming jobs, the vault item, reporting   |
| `login.microsoftonline.com` | Getting Graph tokens (Entra targets only)               |
| `graph.microsoft.com`       | Resetting passwords and ending sessions (Entra only)    |
| Your target systems         | Whatever your scripts connect to, or SSH (host targets) |

## Getting started

### 1. Register the connector

An organization admin registers an access connector in the Admin Console and gets a token that looks
like this:

```
0.access-connector.<api-key-id>.<client-secret>:<encryption-key>
```

The token is only shown once. Copy all of it, including the part after the `:`.

### 2. Install the binary

Copy `bwac` to the connector host, for example to `/usr/local/bin/`.

### 3. Write a config file

Create `/etc/bwac/config.toml`:

```toml
script_root = "/opt/bwac/scripts"

[environment]
base = "https://bitwarden.com"
```

Set `base` to your server's URL if you self-host. For the EU cloud, set it to
`https://bitwarden.eu`. For the US cloud, you can leave `[environment]` out.

### 4. Add the token and target credentials

Create `/etc/bwac/env`, owned by root with mode `0400`:

```sh
BWAC_TOKEN=0.access-connector.…:…
```

Target credentials go in the same file. See [Target credentials](#target-credentials).

### 5. Run it

```sh
set -a; . /etc/bwac/env; set +a
bwac run --config /etc/bwac/config.toml
```

You should see:

```
INFO access connector starting api_url=… identity_url=… poll_interval_secs=15 …
INFO session authenticated
```

This is fine for a first test. For a real deployment, use the [systemd unit](#systemd).

## Configuration

| Command                    | Description                                       |
| -------------------------- | ------------------------------------------------- |
| `bwac run`                 | Start the connector                               |
| `bwac run --config <PATH>` | Use this config file. `BWAC_CONFIG` does the same |
| `bwac --version`           | Print the version                                 |
| `bwac --help`              | Print help                                        |

Everything else is set in the config file or the environment.

### Environment variables

| Variable                    | Purpose                                                           |
| --------------------------- | ----------------------------------------------------------------- |
| `BWAC_TOKEN`                | Required. The access connector token                              |
| `BWAC_CONFIG`               | Path to the config file                                           |
| `BWAC_BASE_URL`             | Bitwarden server URL. Overrides `base` in the config file         |
| `BWAC_API_URL`              | Bitwarden API URL. Overrides the config file                      |
| `BWAC_IDENTITY_URL`         | Bitwarden identity URL. Overrides the config file                 |
| `RUST_LOG`                  | Log filter. Defaults to `info`                                    |
| `BWAC_<TARGET_ID>_<SUFFIX>` | Target credentials. See [Target credentials](#target-credentials) |

The token can only be set with `BWAC_TOKEN`. A `token` key in the config file fails at startup.

### Config file

Every key is optional. Unknown keys fail at startup, so a typo doesn't go unnoticed.

```toml
poll_interval      = 15   # seconds between polls
heartbeat_interval = 30   # seconds
offline_grace      = 60   # seconds
max_retry_attempts = 5    # tries per retryable step
retry_base_delay   = 1    # seconds
script_timeout     = 60   # seconds

script_root = "/opt/bwac/scripts"

powershell_execution_policy = "Bypass"
# powershell_path = 'C:\Program Files\PowerShell\7\pwsh.exe'

entra_verify_probe = false

[environment]
base = "https://bitwarden.example.com"
# api      = "https://api.bitwarden.com"
# identity = "https://identity.bitwarden.com"

[targets.85808642-baba-4b8e-8c34-b48000d60a0a]
script = "/opt/bwac/scripts/rotate-appliance.sh"
```

| Key                           | Default  | Notes                                                                                          |
| ----------------------------- | -------- | ---------------------------------------------------------------------------------------------- |
| `poll_interval`               | `15`     | Seconds between polls. The minimum is 15.                                                      |
| `heartbeat_interval`          | `30`     | Seconds between heartbeats during a rotation. Must be between 1 and 119.                       |
| `offline_grace`               | `60`     | Seconds a rotation can continue without reaching the server. Must be at least 1.               |
| `max_retry_attempts`          | `5`      | Tries per retryable step, including the first. `5` means up to 4 retries.                      |
| `retry_base_delay`            | `1`      | Seconds before the first retry. Doubles with each retry, up to 32 times the base.              |
| `script_timeout`              | `60`     | Seconds before a script is killed. Must be at least 1.                                         |
| `script_root`                 | none     | If set, scripts must be inside this directory. Recommended.                                    |
| `powershell_path`             | none     | PowerShell host to use. If unset, `pwsh` and then `powershell.exe` are looked up on `PATH`.    |
| `powershell_execution_policy` | `Bypass` | Passed to the PowerShell host as `-ExecutionPolicy`. Use `AllSigned` if you sign your scripts. |
| `entra_verify_probe`          | `false`  | Also verify Entra rotations by signing in. See [Verification](#verification).                  |

The API and identity URLs are each taken from the first of these that is set:

1. `BWAC_API_URL` and `BWAC_IDENTITY_URL`
2. `api` and `identity` in `[environment]`
3. `BWAC_BASE_URL`, or else `base` in `[environment]`

A base URL of `https://bitwarden.com` or `https://vault.bitwarden.com` means the US cloud, and
`https://bitwarden.eu` or `https://vault.bitwarden.eu` means the EU cloud. Any other base URL is
treated as a self-hosted server, with the URLs `{base}/api` and `{base}/identity`.

If none of these is set, the connector uses the US cloud. If only some are set and one URL is still
missing, for example `api` without `identity`, the connector fails at startup.

## Target credentials

Each target system needs credentials the connector can use to reset passwords on it. They're keyed
by the target system's UUID, which is shown in the Admin Console.

The connector supports Microsoft Entra ID, on-premises Active Directory, PostgreSQL, MySQL and
MariaDB databases, local accounts on Linux and Unix hosts, and custom script targets. Other target
kinds aren't available in this build and fail with `unsupported_kind`. Microsoft SQL Server isn't
supported by the database target; use a [custom script](#custom-scripts) for it.

### Environment variables

Take the UUID, make it uppercase, replace the hyphens with underscores, put `BWAC_` in front, and
add `_` and a suffix:

```
BWAC_85808642_BABA_4B8E_8C34_B48000D60A0A_SCRIPT=/opt/bwac/scripts/rotate.sh
BWAC_85808642_BABA_4B8E_8C34_B48000D60A0A_API_URL=https://appliance.internal/api
BWAC_85808642_BABA_4B8E_8C34_B48000D60A0A_ADMIN_TOKEN=…
```

| Target kind      | Suffix                 | Required     | `[targets]` key        |
| ---------------- | ---------------------- | ------------ | ---------------------- |
| Entra            | `TENANT_ID`            | Yes          | `tenant_id`            |
| Entra            | `CLIENT_ID`            | Yes          | `client_id`            |
| Entra            | `CLIENT_SECRET`        | Yes          | Environment only       |
| Active Directory | `LDAP_HOST`            | Yes          | `ldap_host`            |
| Active Directory | `BIND_DN`              | Yes          | `bind_dn`              |
| Active Directory | `BASE_DN`              | Yes          | `base_dn`              |
| Active Directory | `BIND_PASSWORD`        | Yes          | Environment only       |
| Active Directory | `CA_CERTIFICATE`       | No           | `ca_certificate`       |
| Database         | `DB_ENGINE`            | Yes          | `db_engine`            |
| Database         | `DB_HOST`              | Yes          | `db_host`              |
| Database         | `DB_PORT`              | No           | `db_port`              |
| Database         | `DB_NAME`              | No           | `db_name`              |
| Database         | `DB_ADMIN_USER`        | Yes          | `db_admin_user`        |
| Database         | `DB_ADMIN_PASSWORD`    | Yes          | Environment only       |
| Database         | `DB_TLS`               | No           | `db_tls`               |
| Database         | `CA_CERTIFICATE`       | No           | `ca_certificate`       |
| Host             | `SSH_HOST`             | Yes          | `ssh_host`             |
| Host             | `SSH_USER`             | Yes          | `ssh_user`             |
| Host             | `SSH_HOST_KEY`         | Yes          | `ssh_host_key`         |
| Host             | `SSH_PRIVATE_KEY_FILE` | One of these | `ssh_private_key_file` |
| Host             | `SSH_PASSWORD`         | One of these | Environment only       |
| Host             | `SSH_PASSWORD_COMMAND` | No           | `ssh_password_command` |
| Host             | `HOST_OS`              | No           | `host_os`              |
| Custom script    | `SCRIPT`               | Yes          | `script`               |
| Custom script    | `SCRIPT_TYPE`          | No           | `script_type`          |

Any other variable with the same prefix is passed to the integration. That's how a script gets its
own settings: `…_API_URL` above reaches the script as `credentials.API_URL`.

If a required value is missing, the rotation fails with `credentials_unresolved` and the error names
the environment variable to set.

### The `[targets]` section

Values that aren't secret can go in the config file instead:

```toml
[targets.85808642-baba-4b8e-8c34-b48000d60a0a]
script = "/opt/bwac/scripts/rotate-appliance.sh"

[targets.00000000-0000-0000-0000-000000000001]
tenant_id = "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
client_id = "yyyyyyyy-yyyy-yyyy-yyyy-yyyyyyyyyyyy"

[targets.00000000-0000-0000-0000-000000000002]
ldap_host = "dc01.corp.example"
bind_dn   = "CN=svc-rotate,OU=Service Accounts,DC=corp,DC=example"
base_dn   = "OU=Managed Accounts,DC=corp,DC=example"

[targets.00000000-0000-0000-0000-000000000004]
db_engine     = "postgres"
db_host       = "db01.corp.example"
db_admin_user = "bwac_rotator"

[targets.00000000-0000-0000-0000-000000000005]
ssh_host             = "web01.corp.example"
ssh_user             = "svc-rotate"
# An example key. Replace it with the key of your host, see "Pin the host key".
ssh_host_key         = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIODcO0E9nctMAEf50aqlzesofpwFtYzk8NdBIQvJvOZX"
ssh_private_key_file = "/etc/bwac/rotate_ed25519"
```

The keys accepted here are in the last column of the table under
[Target credentials](#target-credentials). Everything else, including any extra values your script
needs, has to come from the environment. If a key is set in both places, the `[targets]` value wins.

`script_type` is only needed for scripts whose file extension doesn't say how to run them. See
[PowerShell scripts](#powershell-scripts).

## Microsoft Entra ID

The connector resets Entra passwords through Microsoft Graph, signing in as a service principal.

Create an app registration and grant it these application permissions, with admin consent:

| Permission                           | Used for                                                                                     |
| ------------------------------------ | -------------------------------------------------------------------------------------------- |
| `User-PasswordProfile.ReadWrite.All` | Resetting the user's password, and reading `lastPasswordChangeDateTime` to verify the change |
| `User.RevokeSessions.All`            | Ending the user's sessions                                                                   |

Entra won't let the service principal reset a user who holds a higher-privileged directory role. To
limit which accounts it can reach, see
[Scope the target credentials](SECURITY.md#scope-the-target-credentials).

Set `TENANT_ID`, `CLIENT_ID` and `CLIENT_SECRET` for the target. `CLIENT_SECRET` can only come from
the environment.

The account identity on the target system is the user's object ID or user principal name. The user
isn't asked to change the password at next sign-in.

### Verification

Before the reset, the connector reads the user's `lastPasswordChangeDateTime` from Graph. After the
reset, it checks that the value is later than the one it read before. It compares two Entra
timestamps, so clock differences don't matter. It checks every 5 seconds for up to 60 seconds, to
allow for replication delay, and fails with `verification_failed` if the timestamp doesn't change.

Reading the value before the reset is best effort and never fails the rotation. If the read fails or
Entra has no previous value, the connector instead checks that the timestamp is no older than the
start of the rotation, allowing five minutes for clock differences.

With `entra_verify_probe = true`, the connector first tries to sign in as the user with the new
password. It does this through the app registration, using the client secret, so the app can be a
confidential client and doesn't need "Allow public client flows". The result is one of:

- A successful sign-in or an MFA prompt counts as verified.
- A wrong-password response is retried every minute for up to 5 minutes, because Entra can reject a
  password for a few minutes after a reset. If it still fails, verification fails.
- Any other response falls back to the timestamp check. The connector logs the outcome of every
  probe, including the Entra error code when there is one.

Each probe is a real sign-in as the user, so it shows in the tenant's sign-in logs. It appears as a
failure whenever it doesn't succeed, including the retries and the MFA prompt. Sign-in risk
policies, alerts or smart lockout may react to it.

Entra's delay also affects people. Someone who uses the vault item right after a rotation can see
the same delay of a few minutes before the new password works.

The probe is off by default because MFA or Conditional Access blocks this kind of sign-in in most
tenants.

## Active Directory

The `ActiveDirectory` target kind rotates an on-premises domain account by replacing its
`unicodePwd` attribute over LDAPS.

### LDAPS is mandatory

Every connection is made with an `ldaps://` URL (implicit TLS, port 636 by default). There is no
plaintext LDAP path, no StartTLS fallback, and no flag to skip certificate validation.

A domain controller refuses a `unicodePwd` write on an unencrypted connection anyway, answering
`confidentialityRequired` (LDAP result code 13).

The domain controller's certificate is validated by the host's platform verifier, the same one the
connector uses for HTTPS (Security.framework on macOS, CryptoAPI on Windows, the system trust store
with webpki on Linux). On macOS and Windows the OS's trust settings and revocation checks apply. A
deployment whose DC uses a private or self-signed certificate can name a PEM file of extra trust
anchors with `ca_certificate` — see [Trusting a private CA](#trusting-a-private-ca). A validation
failure ends the attempt at once, with no backoff and no second connection inside it; the job itself
is still re-claimed on later polls until its attempt budget is spent.

`ldap_host` is a bare host name, optionally with a `:port` suffix — never a URL. Anything containing
a scheme, a path, userinfo, or whitespace is rejected at rotation time so that a mistyped host
cannot silently downgrade the connection or redirect the bind.

### Trusting a private CA

Most AD deployments issue the LDAPS certificate from an internal enterprise CA, or use the
self-signed certificate the DC generates for itself. Neither chains to a public root, so the
connection fails with `TlsHandshakeFailed` unless that CA is trusted. An untrusted anchor therefore
shows up as a run of identical `target_unreachable` attempts, one per poll, not as a single failure.

Set `ca_certificate` to the path of a PEM file holding the issuing CA certificate (or the DC's own
self-signed certificate):

```toml
[targets.00000000-0000-0000-0000-000000000003]
ldap_host      = "dc01.corp.example"
bind_dn        = "CN=svc-rotate,OU=Service Accounts,DC=corp,DC=example"
base_dn        = "OU=Managed Accounts,DC=corp,DC=example"
ca_certificate = "/etc/bwac/ad-ca.pem"
```

Or set `BWAC_<TARGET_ID>_CA_CERTIFICATE` in the environment.

The file's anchors are trusted in addition to the platform's, for that target's connections only.
The chain and host name are checked as they are for a public certificate, so `ldap_host` must match
a SAN on the DC's certificate. A missing or unreadable file, a malformed PEM, or a PEM with no
certificate fails the rotation with `credentials_unresolved` instead of falling back to the platform
roots. Without `ca_certificate`, the connection trusts the platform alone.

To export a DC's current LDAPS certificate, on the DC:

```powershell
$c = Get-ChildItem Cert:\LocalMachine\My |
  Where-Object { $_.Subject -like "*$env:COMPUTERNAME*" -and $_.EnhancedKeyUsageList.FriendlyName -contains 'Server Authentication' } |
  Select-Object -First 1
@(
  '-----BEGIN CERTIFICATE-----'
  [Convert]::ToBase64String($c.RawData, 'InsertLineBreaks')
  '-----END CERTIFICATE-----'
) | Set-Content -Encoding ascii C:\dc-ldaps.pem
```

### Bind identity: a delegated service account

The account named by `bind_dn` is expected to be a **delegated service account** whose only
privileges on the target OU are:

| Privilege        | Why needed                                           |
| ---------------- | ---------------------------------------------------- |
| `Reset Password` | Replace `unicodePwd` on the target accounts          |
| Read             | Resolve the account identity to a distinguished name |

Delegate these with the Active Directory Users and Computers _Delegate Control_ wizard, scoped to
the OU that holds the managed accounts. **Do not use a Domain Admin account.** A credential held by
a long-running connector should never carry domain-wide authority, and nothing in this integration
needs it.

### How rotation works

1. Connect to `ldap_host` over LDAPS and simple-bind as `bind_dn`.
2. Search below `base_dn` (subtree scope) for exactly one user whose `sAMAccountName` or
   `userPrincipalName` matches the account identity. Zero matches and multiple matches are both
   fatal — rotating the wrong account is worse than not rotating.
3. `replace` the account's `unicodePwd` with the new password, wrapped in ASCII double quotes and
   encoded as little-endian UTF-16 (no BOM), as Active Directory requires.

This is an administrative reset: it never needs the account's current password, which is what allows
a failed attempt to be retried with a freshly generated password.

The account identity is escaped per RFC 4515 before it enters the search filter, so a hostile
identity cannot widen the search.

### Verification

`verify` simple-binds **as the rotated account** using the new password, on the connection the
account lookup already opened. A successful bind is direct proof that the directory accepted the
write — unlike a timestamp read it cannot be stale, and unlike an attribute compare it cannot be
satisfied by some other change. A rejected bind is fatal.

### The previous password stays valid for a grace period

Rotating an AD password does **not** invalidate the previous one immediately. Windows keeps
accepting the immediately-preceding password for NTLM and LDAP simple binds for
`OldPasswordAllowedPeriod` — **60 minutes by default**, configured under
`HKLM\SYSTEM\CurrentControlSet\Control\Lsa`.

This is directory behaviour, not something the connector can override, and it is worth pairing with
the note below: for up to an hour after a rotation, both the old and the new credential
authenticate, and existing Kerberos tickets remain valid on top of that. Deployments that need a
hard cut-off must shorten `OldPasswordAllowedPeriod` and handle ticket lifetime separately.

`verify` is unaffected — it binds with the _new_ password, which is valid immediately.

### Session termination is not supported

`terminate_sessions` always fails with `unsupported_kind`. An LDAP password reset cannot revoke
Kerberos ticket-granting tickets that have already been issued, and LDAP offers no revocation
operation; there is no honest implementation. The Admin Console registers Active Directory targets
without session termination, so the connector should never call it.

Operators who need existing sessions cut off must do it out of band (for example by resetting the
account's `msDS-KeyVersionNumber`, disabling and re-enabling the account, or waiting out the ticket
lifetime).

### Resolver env shape (Active Directory)

| Suffix           | Value                                                            |
| ---------------- | ---------------------------------------------------------------- |
| `LDAP_HOST`      | Domain controller host name, optionally `host:port`              |
| `BIND_DN`        | DN of the delegated service account                              |
| `BASE_DN`        | Search base DN for account lookup                                |
| `BIND_PASSWORD`  | Password of the delegated service account (**environment only**) |
| `CA_CERTIFICATE` | _Optional._ Path to a PEM file of additional TLS trust anchors   |

Example (target id `abc-1234-…`):

```
BWAC_ABC_1234_…_LDAP_HOST=dc01.corp.example
BWAC_ABC_1234_…_BIND_DN=CN=svc-rotate,OU=Service Accounts,DC=corp,DC=example
BWAC_ABC_1234_…_BASE_DN=OU=Managed Accounts,DC=corp,DC=example
BWAC_ABC_1234_…_BIND_PASSWORD=<secret>
```

The admin session sets `synchronous_commit = on` on PostgreSQL, whatever the role or database
default, so a reset the connector reports as done has been flushed to the server's WAL. The session
termination statement qualifies every catalog object with `pg_catalog`, so the admin role's
`search_path` can't redirect it. A `DB_ADMIN_USER` over 63 bytes logs in as its clipped name, and
the connector refuses to rotate that clipped name as it would the admin login itself.

### Error classification

**Retry** applies within a single attempt: `Transient` is retried in place with exponential backoff
up to `max_retry_attempts`, `Permanent` ends the attempt on the spot. Neither ends the job. A
reported failure returns the job to the claimable pool and the connector re-claims it on a later
poll, until the server's attempt budget is spent — so a `Permanent` misconfiguration still reaches
the domain controller once per attempt.

| Condition                                             | Retry     | Sync state                                                  | Failure code             |
| ----------------------------------------------------- | --------- | ----------------------------------------------------------- | ------------------------ |
| Missing or malformed credential                       | Permanent | unchanged                                                   | `credentials_unresolved` |
| TCP failure, reset connection                         | Transient | unchanged                                                   | `target_unreachable`     |
| TLS handshake or certificate rejected                 | Permanent | unchanged before the write is sent, **indeterminate** after | `target_unreachable`     |
| `ca_certificate` missing, unreadable, or malformed    | Permanent | unchanged                                                   | `credentials_unresolved` |
| Bind rejected (rc 49, 50)                             | Permanent | unchanged                                                   | `target_rejected`        |
| Account not found, ambiguous, or malformed            | Permanent | unchanged                                                   | `target_rejected`        |
| Write rejected (rc 13, 19, 32, 53, schema errors)     | Permanent | unchanged, or settled by a rebind after an unanswered write | `target_rejected`        |
| DC busy / unavailable / admin limit (rc 51, 52, 11)   | Transient | unchanged before the write, **indeterminate** after         | `target_unreachable`     |
| Timeout or dropped connection after the write is sent | Transient | **indeterminate**                                           | `target_unreachable`     |
| Rebind with the new password rejected                 | Permanent | updated                                                     | `verification_failed`    |

A permanently rejected write leaves the account on its old password, unless an earlier write in the
same attempt got no answer. That write may have landed, so only then does the connector bind as the
account with the new password to find out. An accepted bind means the new password is live, and
`invalidCredentials` (rc 49) means it isn't. Any other answer is reported as indeterminate. A
locked-out or disabled account also answers rc 49, whatever password is offered. Every failed bind
counts towards the account's `badPwdCount`, which is why the connector doesn't probe every
rejection. A retry that fails before writing, after an earlier write in the attempt got no answer,
is reported as indeterminate, since that earlier write may have landed.

Only the numeric LDAP result code reaches the failure report. The directory's `diagnosticMessage`
and matched DN are never read: both can echo account names and password-policy text.

## Databases

The `Database` target kind rotates the password of a PostgreSQL role or a MySQL or MariaDB account
with the engine's own administrative reset, over a privileged connection:

| Engine     | Reset                                                           | Session termination                |
| ---------- | --------------------------------------------------------------- | ---------------------------------- |
| PostgreSQL | `ALTER ROLE "role" WITH PASSWORD 'SCRAM-SHA-256$…'`             | `pg_terminate_backend` per session |
| MySQL      | `ALTER USER 'user'@'host' IDENTIFIED BY '…'`                    | `KILL CONNECTION` per session      |
| MariaDB    | `ALTER USER 'user'@'host' IDENTIFIED VIA … USING PASSWORD('…')` | `KILL CONNECTION` per session      |

The driver is tested against PostgreSQL 16, MySQL 8.0 and 8.4, and MariaDB 11, with SQL
authentication (a password the database itself checks). Accounts that authenticate through LDAP,
Kerberos, IAM or another external plugin have no password to reset here. Microsoft SQL Server isn't
supported by this target; rotate its logins with a [custom script](#custom-scripts).

The account identity of the rotation config is the role name on PostgreSQL, and `user` or
`user@host` on MySQL and MariaDB. A bare `user` means `'user'@'%'`. An unquoted identity is split at
the last `@`, so `svc@corp` is the user `svc` on host `corp`, and `svc@corp@%` is the user
`svc@corp` on host `%`. To name an account whose user name contains an `@`, always give the host
too. MySQL's quoted notation is read, not quoted again: `'app'@'%'`, `` `app`@`10.%` ``, `"app"`,
`app@'10.%'` and `'a@b'@'host'` name the accounts they quote, with a doubled quote standing for
itself (a backslash is an ordinary character). A user or host that starts or ends with whitespace is
refused (`InvalidAccountIdentity`): MySQL compares account names with PAD SPACE, so `rotator ` would
be the admin's own account to the server and a different string to the connector.

### Older connectors and SDKs

Upgrade every connector before creating a `Database` target. A connector built before this kind
existed cannot read the target's sealed `kind`, so it rejects the claim as `sealed_data_rejected`
(`target_blob_invalid`, the same as for a tampered blob), reports the job failed with the target
unchanged, and touches no cipher. It keeps no memory of the job, so whether the job is offered again
depends on the server. An SDK that cannot read the blob shows the target without its sealed fields,
and refuses to update it rather than overwrite the blob.

### Credentials

| Suffix              | Value                                                                                 |
| ------------------- | ------------------------------------------------------------------------------------- |
| `DB_ENGINE`         | `postgres`, `mysql` or `mariadb`                                                      |
| `DB_HOST`           | Host name or IP address of the server. No scheme, path, port or list.                 |
| `DB_PORT`           | _Optional._ TCP port. Defaults to 5432 for PostgreSQL and 3306 for MySQL and MariaDB. |
| `DB_NAME`           | _Optional._ Database to open. Defaults to `postgres` on PostgreSQL, none on MySQL.    |
| `DB_ADMIN_USER`     | The privileged login that resets passwords                                            |
| `DB_ADMIN_PASSWORD` | Its password (**environment only**)                                                   |
| `DB_TLS`            | _Optional._ `required` (the default) or `disabled`. See [TLS](#tls).                  |
| `CA_CERTIFICATE`    | _Optional._ Path to a PEM file of additional TLS trust anchors                        |

```
BWAC_ABC_1234_…_DB_ENGINE=postgres
BWAC_ABC_1234_…_DB_HOST=db01.corp.example
BWAC_ABC_1234_…_DB_ADMIN_USER=bwac_rotator
BWAC_ABC_1234_…_DB_ADMIN_PASSWORD=<secret>
```

`DB_HOST` is a bare host name or IP address. A value with a path (which a client would take for a
Unix socket and so connect without TLS), a comma-separated list, a scheme, userinfo, a port
(`db01:5432`, set `DB_PORT` instead) or whitespace fails the rotation with `credentials_unresolved`
(`InvalidDbHost`). Only an IPv6 literal such as `::1` may contain a colon. An empty `DB_ADMIN_USER`
or `DB_ADMIN_PASSWORD` is treated as missing, and a blank `DB_NAME` as unset. In a `[targets]` entry
`db_port` may be a number (`db_port = 5433`) or a string. `DB_NAME` is used for the admin connection
and for the verification login. On PostgreSQL the default database is `postgres`. The server checks
the role's right to open the database only after it has accepted the password, so an account that
may not open that database still passes verification: the check proves the password, not database
access.

### TLS

Every connection requires TLS, with the server certificate chain and host name verified, unless the
target sets `DB_TLS=disabled`. There is no mode that encrypts without verifying. A server that
doesn't offer TLS, an untrusted certificate or a host name the certificate doesn't cover fails the
attempt at once with `target_unreachable` (`TlsHandshakeFailed`), with no retry. The handshake comes
before the reset is sent, so a failed `rotate` leaves the account unchanged. A failed `verify` comes
after the reset, so the report says the password was updated.

On PostgreSQL the certificate is checked by the host's platform verifier, as for the connector's
HTTPS (see [Active Directory](#ldaps-is-mandatory)). On MySQL and MariaDB it is checked against the
bundled Mozilla roots. In both cases `CA_CERTIFICATE` adds trust anchors for that target. A server
with a private or self-signed certificate needs it, and `DB_HOST` has to match a name in the
certificate. A missing, unreadable or malformed file fails the rotation with
`credentials_unresolved` instead of falling back.

The host name is checked against the certificate's subject alternative names, so a certificate
without any fails even when its chain is trusted. MySQL 8 generates such a certificate on first
start, and a connection to it fails with `TlsHandshakeFailed` whatever `CA_CERTIFICATE` holds.

On macOS the PostgreSQL certificate check goes through Security.framework, which refuses a server
certificate with an Ed25519 key (`TlsHandshakeFailed`, with the target unchanged). Use an RSA or
ECDSA certificate for a PostgreSQL server that the macOS connector reaches. This limit does not
apply to MySQL and MariaDB, which use the bundled roots. Install a certificate whose subject
alternative names include the `DB_HOST` value, issued by a CA the connector trusts, and set
`CA_CERTIFICATE` to that CA if it is private.

`DB_TLS` is matched without regard to case, like `DB_ENGINE`. Combining `DB_TLS=disabled` with
`CA_CERTIFICATE` is refused with `credentials_unresolved` (`DbTlsDisabledWithCaCertificate`),
because the CA shows the operator expects an encrypted connection and plaintext would silently
ignore it.

`CA_CERTIFICATE` must be a regular file of at most 1 MiB. A FIFO, a device or a directory is refused
(`CaCertificateNotRegularFile`), an oversized file is refused (`CaCertificateTooLarge`), and the
bytes that were checked are the bytes the connection uses.

`DB_TLS=disabled` sends both the admin password and every new password in plaintext. Use it only on
a network you control end to end, such as a loopback or a private link to a database that can't be
given a certificate, and prefer fixing the certificate. The connector logs a warning on every
`rotate`, `verify` and `terminate_sessions` of such a target, with the target's id and nothing else.

### The admin login

Use a dedicated login, not a superuser or `root`, and grant it only what the reset needs:

| Engine     | Reset passwords                                                                                         | Terminate sessions                                                        |
| ---------- | ------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| PostgreSQL | `CREATEROLE`, and on 16 and later `ADMIN OPTION` on each managed role (a role the admin created has it) | Membership in `pg_signal_backend`, which can't end a superuser's sessions |
| MySQL      | `CREATE USER`, or `UPDATE` on `mysql.*`, and `SELECT` on `mysql.user`                                   | `CONNECTION_ADMIN` (or `SUPER`) and `PROCESS`, to see and kill sessions   |
| MariaDB    | `CREATE USER`, and `SELECT` on `mysql.global_priv` (MariaDB 10.4 or later)                              | `CONNECTION ADMIN` (or `SUPER`) and `PROCESS`                             |

`CREATE USER` alone is not enough on MySQL and MariaDB: without `SELECT` on `mysql.user` or
`mysql.global_priv`, `rotate` fails with `target_rejected` (`AdminCannotReadAccounts`) before
anything is written, and the account is unchanged.

`PROCESS` is a global privilege that shows every session's statement text. On MariaDB the text
includes a password being set, so give it only to a login that terminates sessions (see
[keep statement logs protected](#mysql-and-mariadb-keep-statement-logs-protected)).

On MySQL 8, an account that holds `SYSTEM_USER` can be changed or have its sessions killed only by
an admin that holds `SYSTEM_USER` too. Without it, `rotate` and `terminate_sessions` fail with
`PermissionDenied` and the account is unchanged. MariaDB has no such privilege.

The connector knows only its own target's admin, so it can't tell that an account is the admin login
of another target on the same server. Rotating that login cuts the other target off, and its next
rotation fails with `AdminAuthenticationFailed`. Give every target its own admin login and never
list one target's admin as another target's account.

Changing a superuser role's password needs a superuser on PostgreSQL. A login without the privilege
fails with `target_rejected` (`PermissionDenied`). The connector refuses to rotate the login it
connects with, because resetting it would cut off every later rotation. Rotate that password by
hand, or give each managed account to a separate admin login.

The admin must be allowed to connect from the connector's host. On PostgreSQL that is a
`pg_hba.conf` line with `hostssl`, and on MySQL and MariaDB an account whose host pattern matches
it.

### How rotation works

1. Connect to the server over TLS and log in as `DB_ADMIN_USER`.
2. Run the reset statement for the account. The new password replaces the old one at once: the
   previous password stops working, and the reset never needs it, so a failed attempt can be retried
   with a fresh password.
3. `verify` opens a **new** connection as the rotated account with the new password, a direct proof
   that the server accepts it. A refused login fails the rotation with `verification_failed` and the
   target reported as updated. On MySQL and MariaDB a login names no host, so the server picks the
   account whose host pattern fits the connector's address. `verify` reads `CURRENT_USER()` and only
   accepts a login that reached the rotated account. When another account of the same user name fits
   the connector better, or none fits, the password can't be proven from this host and the rotation
   fails with `verification_failed` (`LoginAccountNotReachable`), target updated, instead of a
   refused password. In practice the identity has to name the account that the connector's own host
   matches: with `app@%` and `app@10.0.0.5` both present, rotating `app@%` from `10.0.0.5` resets
   the right account but `verify` reaches the other one and fails. Give the identity the host the
   connector connects from, or keep one account per user name.
4. When the job asks for it, `terminate_sessions` runs after verification. It ends the account's
   sessions other than the admin connection's own. A failure here never fails the rotation. On MySQL
   and MariaDB:
   - The admin needs the global `PROCESS` privilege (directly or through a role), or the session
     list holds only its own sessions. The connector checks the admin's grants first and fails with
     `PermissionDenied` instead of reporting success.
   - Sessions are matched on the exact user name (case, accents and trailing spaces count) and on
     the host pattern of the account. A session that a more specific account of the same user name
     would have taken is left alone. Accounts with a netmask host (`10.0.0.0/255.0.0.0`) are refused
     (`UnsupportedHostPattern`).
   - A refused `KILL` doesn't stop the others. If some sessions ended and some didn't, the report is
     `SessionsPartiallyTerminated`.
   - `KILL` reaches only the node the connector is connected to. On a Galera cluster or a Group
     Replication group the account's sessions on other nodes stay open, so the report is
     `OtherClusterNodesNotReached` even when the local sessions ended. Terminate them on each node.
     Rotate against the primary: the connector refuses a server with `read_only` on.

`ALTER ROLE` and `ALTER USER` accept no bind parameters, so the account name and the new password
(on PostgreSQL, its verifier) are quoted into the statement: PostgreSQL identifiers in double quotes
with embedded quotes doubled, and values as `E'…'` strings on PostgreSQL and `'…'` strings on MySQL,
with backslashes and quotes escaped. The MySQL admin session first clears `NO_BACKSLASH_ESCAPES`,
which would otherwise read the escaping literally. A name or password containing a NUL byte can't be
quoted and is refused. The session lookups use bind parameters.

The MySQL and MariaDB admin session also runs `SET NAMES utf8mb4` before anything else. A server can
force a multibyte client charset such as gbk, big5 or sjis on a session (`init_connect`, or ignoring
the client's charset), and in those a backslash can be the second byte of a character, which would
let a password end its own quoted literal and add clauses to the statement.

An empty new password is refused with `target_rejected` (`EmptyPassword`) before anything is sent,
since every engine would take it as removing the password.

#### MySQL and MariaDB: the account keeps how it logs in

Before writing, the connector reads the account's authentication from `mysql.user` (MySQL) or
`mysql.global_priv` (MariaDB) and keeps it:

- MySQL accounts that use `mysql_native_password`, `caching_sha2_password` or `sha256_password` keep
  their plugin. An account with any other plugin, such as `auth_socket` or an LDAP plugin, has no
  password to set and is refused with `target_rejected` (`UnsupportedAccountAuthentication`).
- MariaDB's `ALTER USER ... IDENTIFIED BY` would turn every account into `mysql_native_password` and
  drop `OR` alternatives, so the connector spells out each mechanism again, for example
  `IDENTIFIED VIA unix_socket OR ed25519 USING PASSWORD('…')`. `mysql_native_password`, `ed25519`,
  `parsec` and `unix_socket` are supported. Every password mechanism of the account gets the new
  password. An account with no password mechanism, or with another plugin such as `pam` or `gssapi`,
  is refused (`AccountHasNoPassword`, `UnsupportedAccountAuthentication`) and left unchanged.
- On MySQL 8.0.14 and later, a secondary password kept with `RETAIN CURRENT PASSWORD` would stay
  valid, so the connector runs `ALTER USER ... DISCARD OLD PASSWORD` first.
- A server with `read_only` on is refused (`ServerReadOnly`), even though an admin with `SUPER`
  could write to it. On a replica the change would be overwritten by replication. Rotate against the
  primary.
- The client library can't carry a `caching_sha2_password` password of 214 bytes or more through the
  RSA exchange of a login without TLS, and `verify` needs that login. With `DB_TLS=disabled`, such a
  rotation is refused before the write (`PasswordTooLongForPlaintextLogin`). An admin login that
  hits the same limit fails with `ClientPanic`, and the connector logs a warning with the location
  of the panic instead of the library's message. TLS has no such limit.

MySQL 8.4 disables `mysql_native_password` by default. An account that still uses it can't be
changed (`MySQL error 1524`, target unchanged); enable the plugin or move the account to
`caching_sha2_password`. A `sha256_password` account can have its password reset, but `verify` can't
log in to it (`UnsupportedAuthPlugin`), so the rotation is reported as a failure although the new
password is live. A MariaDB `parsec` account keeps `parsec`, as `ed25519` does. A MariaDB
`unix_socket` alternative is kept as it is. A secondary password on MySQL is discarded, so the old
password stops working.

#### PostgreSQL: the server never sees the password

On PostgreSQL the connector computes the SCRAM-SHA-256 verifier itself and sends only that:
`SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`, with a random 16-byte salt, the
password prepared with SASLprep as PostgreSQL does, and the server's `scram_iterations` (4096 by
default, and always 4096 before PostgreSQL 16). The server stores the verifier as it is, so the
plaintext reaches neither the server log (with any `log_statement`, and in the `STATEMENT` line of a
rejected reset), nor `pg_stat_activity` while the reset runs, nor `pg_stat_statements`. A verifier
in those places is as sensitive as a password hash: it can be attacked offline, so keep the logs
protected anyway.

This has consequences for the target:

- The role always gets a SCRAM-SHA-256 password, whatever `password_encryption` says. `pg_hba.conf`
  lines with `md5` keep working, because the server then authenticates the role with SCRAM, but
  every client of the account must support SCRAM (libpq from PostgreSQL 10, and current drivers).
- An extension such as `passwordcheck` sees only the verifier, so it can refuse a password equal to
  the role name but can't judge its length or strength. Password strength comes from the vault
  item's generator settings.
- A new password that looks like a stored hash, such as `md5` followed by 32 hex digits or a
  `SCRAM-SHA-256$…` string, is hashed like any other password instead of being taken as a hash.

#### MySQL and MariaDB: keep statement logs protected

On MySQL and MariaDB the new password travels inside `ALTER USER ... IDENTIFIED BY`. MySQL 8
rewrites the statement in its general, slow and binary logs so that they hold no password, unless
the server runs with `--log-raw`, which keeps it in the general log. MariaDB doesn't: the password
is visible in its general log, slow log, binary log in `STATEMENT` or `MIXED` format, and the
process list while the reset runs, including for a rejected reset. On MariaDB, keep those logs off
for the admin login, or protect them like the password itself, and limit `PROCESS` to logins that
need it.

The probe login (see below) and `verify` are real logins, so a refused one counts towards the
account's `FAILED_LOGIN_ATTEMPTS` on MySQL, and `PASSWORD_LOCK_TIME` can then lock the account
(`LoginAccountLockedOrExpired`). With a low limit, an unanswered write followed by retries can lock
the rotated account itself. Raise the limit for the rotated accounts or exempt them.

### Error classification

| Condition                                                    | Retry     | Sync state                                          | Failure code             |
| ------------------------------------------------------------ | --------- | --------------------------------------------------- | ------------------------ |
| Missing or malformed setting, unreadable `CA_CERTIFICATE`    | Permanent | unchanged                                           | `credentials_unresolved` |
| TCP failure, reset connection                                | Transient | unchanged before the write, **indeterminate** after | `target_unreachable`     |
| TLS refused, untrusted certificate, no TLS offered           | Permanent | unchanged before the write, **indeterminate** after | `target_unreachable`     |
| Server busy, out of connections, lock conflict, deadlock     | Transient | unchanged                                           | `target_unreachable`     |
| Server stopped the reset at its time limit (see below)       | Transient | unchanged                                           | `target_unreachable`     |
| Server shutting down or dropping sessions                    | Transient | unchanged before the write, **indeterminate** after | `target_unreachable`     |
| Admin login refused                                          | Permanent | unchanged                                           | `target_rejected`        |
| Permission denied                                            | Permanent | unchanged                                           | `target_rejected`        |
| Account doesn't exist                                        | Permanent | unchanged                                           | `target_rejected`        |
| Password policy or complexity check refused the password     | Permanent | unchanged                                           | `target_rejected`        |
| Read-only server (a replica), even for an admin with `SUPER` | Permanent | unchanged                                           | `target_rejected`        |
| Timeout or dropped connection after the reset is sent        | Transient | **indeterminate**                                   | `target_unreachable`     |
| Any other error code from the server (`SQLSTATE` shown)      | Permanent | unchanged                                           | `target_rejected`        |
| Login with the new password refused                          | Permanent | updated                                             | `verification_failed`    |

MySQL answers error 1396 for a missing account, and MariaDB also for a password a policy plugin such
as `simple_password_check` refused. The connector reads the account before writing, so on MariaDB it
reports a 1396 from the write as `PasswordPolicyRejected`, and elsewhere
`AccountMissingOrPasswordRejected`. MySQL error 3638, a password found in the account's
`PASSWORD HISTORY`, counts as a policy refusal.

The connector gives up on a reset after 30 seconds. So that a reset blocked behind a lock doesn't
stay queued on the server and land later, the admin session tells the server to stop the statement
after 20 seconds: `statement_timeout` on PostgreSQL, `lock_wait_timeout` on MySQL, and
`lock_wait_timeout` plus `max_statement_time` on MariaDB, whose backup lock ignores
`lock_wait_timeout`. A reset stopped this way rolls back and is reported as a busy server, target
unchanged, and the next try sends it again.

A reset that still gets no answer, because the connection dropped or stalled, may have landed. Such
a failure is reported as **indeterminate**, never as unchanged. Once a reset in an attempt has gone
unanswered, a later try of the same attempt that is permanently rejected logs in as the account with
the new password to find out. No one else knows that password, so an accepted login proves the
earlier reset landed: the try counts as a successful rotation, and the attempt goes on to verify and
store the password in the vault. A refused login proves nothing, because the server refuses a
correct password the same way when the role has `NOLOGIN` or an expired `VALID UNTIL`, a
`pg_hba.conf` or host rule turns the connection away, the account requires TLS or a client
certificate, or a more specific MySQL account matches the connector's host. A refused login, or any
other answer, is therefore reported as indeterminate. A retry that fails before writing, or fails
with a temporary error, is reported as indeterminate too. Only a permanently rejected retry logs in,
and only once per try; on MySQL an account with `FAILED_LOGIN_ATTEMPTS` counts a refused login.

The record of an unanswered reset belongs to the attempt and its account, and is kept in memory
only. It ends with the attempt, together with the new password it would be checked against, so it
never carries over to another account on the same server or to a later attempt. If the connector
stops or restarts during an attempt, the attempt is abandoned unreported and the server hands the
job out again. The new attempt generates a fresh password and resets the account without needing the
old one, so the account and the vault converge on the new password. The abandoned attempt's reset
can't land on top of it, because the server stopped that statement within 20 seconds.

The connector runs one rotation at a time, and stores the password through the attempt it was
claimed for, with the vault item's revision date, so a vault write from an earlier attempt can't
silently replace a later one. Two vault items that rotate the same database account, or two
connectors given the same item, are not supported: their rotations can interleave, and the vault can
end up holding a password the account no longer has.

Further MySQL and MariaDB conditions have their own report:

| Server answer                                                         | Report                                                                                         |
| --------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| 1129, the host is blocked after too many aborted connections          | `ClientHostBlocked`, permanent, until `FLUSH HOSTS`                                            |
| 1130, or MySQL 8's switch to `sha256_password` for an unknown account | admin: `AdminHostNotAllowed` or `AdminAuthenticationFailed`; rotated account: see verify above |
| 1226, an account's `MAX_USER_CONNECTIONS` is used up                  | `ServerBusy`, transient                                                                        |
| 1317, the statement was interrupted (a restart, `KILL QUERY`)         | `QueryInterrupted`, transient, **indeterminate** after the write                               |
| 1862, 1820, 3118, 3955, 4150, 4151: expired, locked account           | admin: `AdminAccountLockedOrExpired`; rotated: `LoginAccountLockedOrExpired`                   |
| 1792, a read-only transaction                                         | `ServerReadOnly`                                                                               |
| A host name that doesn't resolve                                      | `HostNotFound`, transient                                                                      |

The connector's own aborted handshakes (a refused certificate, a wrong CA, a timeout) each count
towards `max_connect_errors` on the server, and enough of them block the connector's host for every
target on that server (1129). Fix the TLS setting before retrying, and run `FLUSH HOSTS` to lift the
block.

Only a fixed kind, an SQLSTATE or a numeric MySQL error code reaches the failure report. The
server's message is never read, because it can echo role names and statement text.

## Linux and Unix host accounts

The connector resets the password of a local account on a Linux or Unix host over SSH, then checks
it by logging in as that account. It logs in to the host as a privileged account and runs
`chpasswd`. The target system's account identity is the name of the local account to rotate, such as
`jane` or `svc-app`. Only accounts in the host's local `/etc/passwd` and `/etc/shadow` are
supported. A directory account (LDAP, SSSD, `libnss-extrausers`) fails with nothing changed and is
reported as `AccountNotLocal`.

The connector refuses to rotate some accounts, before anything changes:

- `root` and any other account with uid 0, such as `toor` (`RootAccountNotRotatable`).
- `SSH_USER` itself and any other account with its uid (`AdminAccountNotRotatable`). Resetting the
  login the connector uses would cut off every later rotation.
- A locked account, whose password field starts with `!` or `*` (`passwd -l`, `usermod -L`, `*`,
  `!!`), is refused with `AccountLocked`: a reset would unlock it. An account with an empty password
  field is refused with `AccountHasNoPassword`. Unlock the account or set a password on the host
  first if it should be rotated.
- An account past its expiry date (`usermod -e`, `chage -E`) is refused with `AccountExpired`, since
  it couldn't log in with any password. That includes an expiry of day 0 (`chage -E 0`,
  `usermod -e 1970-01-01`), which `pam_unix` treats as expired; only an empty field or `-1` means no
  expiry. An expired password (`chage -d 0`) is no obstacle: the reset replaces it.
- An all-digit name such as `1000`, which the host's tools would read as a uid, is refused before
  connecting.

### Not included

Two things are not supported, and each is a follow-up ticket rather than a gap in this release:

- **Bastion or jump host (PAM-635).** The connector connects straight to `SSH_HOST` and ignores any
  `ProxyJump` or `ProxyCommand`. There is no setting for a jump host. A host that is reachable only
  through a bastion fails with `HostUnreachable` and nothing changed. Run a connector that can reach
  the host directly (see [Which host runs it](#which-host-runs-it)).
- **PAM check for hosts that don't allow password login over SSH (PAM-633).** `verify` only checks
  the new password with an SSH login as the account, and has no fallback such as `pamtester` or
  `su`. On a host whose `sshd` has password authentication off for the account, `rotate` succeeds
  and changes the password, then `verify` fails with `verification_failed`
  (`PasswordLoginNotOffered`). The sync state then says the password changed, so the vault holds the
  new password. Don't seal such a host for rotation until the fallback exists, or allow password
  login for the account with a `Match User` block in `sshd_config`.

The connector uses the system `ssh` client rather than an SSH library of its own. It needs OpenSSH
8.4 or later, and the connector has to run on Linux or macOS. The client is looked up in `/usr/bin`,
`/bin`, `/usr/local/bin` and `/opt/homebrew/bin`, in that order, never through the connector's
`PATH`, and it runs with a fixed `PATH` of its own. The host's `sshd` has to offer a host key of a
type you pin: `ssh-ed25519` needs OpenSSH 6.5 or later, `ecdsa-sha2-*` 5.7, and `ssh-rsa` pins need
7.2 or later, because the connector accepts only the SHA-2 signatures for RSA (`rsa-sha2-256` or
`rsa-sha2-512`). A host older than that fails with `HostKeyTypeNotOffered` or `SshNegotiationFailed`
and nothing changed. An older client, which ignores the askpass helper, fails with `internal`
(`error kind: SshClientTooOld`) before any password is sent. Every connection ignores the user's SSH
configuration and agent, forwards nothing, and trusts only the host key you pin.

### Pin the host key

The connector never trusts a host on first use. `SSH_HOST_KEY` is required, and a host that presents
a different key fails the connection with `target_rejected`, with nothing changed. Take the key from
the host or from a console you trust, not from the network path the connector uses:

```sh
ssh-keyscan -t ed25519 web01.corp.example
# web01.corp.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA…
```

Set `SSH_HOST_KEY` to the key type and base64 blob only (`ssh-ed25519 AAAAC3…`), without the host
name. The key types `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`,
`ecdsa-sha2-nistp521` and `ssh-rsa` (used with the SHA-2 signatures) are accepted. To accept more
than one key, for example during a host key rollover, put one entry per line or separate them with
`;`. An entry with a host pattern, marker or option is refused. When the host's key changes
legitimately, update the pin before the next rotation.

### Credentials

| Suffix                 | Required     | Meaning                                                                                                                                                                  |
| ---------------------- | ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `SSH_HOST`             | Yes          | Host name, IPv4 address or IPv6 address (`[::1]:2222` with a port), with an optional `:port` (default 22). A port is plain decimal digits without a sign or leading zero |
| `SSH_USER`             | Yes          | The privileged account the connector logs in as                                                                                                                          |
| `SSH_HOST_KEY`         | Yes          | The pinned host public key or keys                                                                                                                                       |
| `SSH_PRIVATE_KEY_FILE` | One of these | Path to the privileged account's private key, with no passphrase                                                                                                         |
| `SSH_PASSWORD`         | One of these | The privileged account's password, environment only                                                                                                                      |
| `HOST_OS`              | No           | `linux` or `unix` (the default), ignoring case and surrounding whitespace. `windows` is not supported, see below                                                         |

If both a key file and a password are set, the key file is used. An empty or blank
`SSH_PRIVATE_KEY_FILE` counts as unset, so it doesn't hide a password. A password with a line break
or longer than 1023 bytes is refused before connecting, because `ssh` would read it back changed.
Keep the key file readable only by the connector's user. A password login passes the password to
`ssh` through a temporary askpass helper and the environment variable `BWAC_SSH_SECRET` of that
`ssh` process. That covers the administrator's password when `SSH_PASSWORD` is used, and also the
**new password of every rotated account**, because `verify` always logs in with it. The variable is
visible for the length of the connection to the connector's own user and to root (`ps -E` or
`/proc/<pid>/environ`, depending on the platform), and it never reaches a command line or the host.
Run the connector under a dedicated user on a host nobody else logs in to, and prefer a key for the
administrator.

The helper runs from the connector's temporary directory. If that directory is mounted `noexec`,
every password login fails with `internal` (`error kind: SshAskpassNotExecutable`) before it
connects. That affects the administrator only when `SSH_PASSWORD` is used. With a key, `rotate`
doesn't need the helper and changes the password; `verify`, which always logs in with a password,
then fails, and the sync state says the password changed. Mount the temporary directory executable
(see [Docker image](#docker-image)) before sealing a host for rotation.

The key file has to be readable by the connector's user and not readable by anyone else, as `ssh`
requires. A key file that can't be read, or that `ssh` refuses for its permissions, fails with
`credentials_unresolved` before or instead of a login. For a mounted secret that means the file is
owned by the connector's user with mode `0400` or `0600`; a root-owned file the connector can't read
is not usable. Paths with spaces, `%` or `${` work.

The connector's temporary directory has to be private to it: a directory that other users can write
to without the sticky bit is refused with `internal` (`error kind: SshTempDirUnsafe`). The per-call
working directory inside it is always created with mode `0700`.

`SSH_USER` is a dedicated account with only the rights below, not `root`. If it is `root`, the
connector runs `chpasswd` directly instead of through `sudo`.

`SSH_PASSWORD_COMMAND` replaces `chpasswd` with an allowlisting wrapper, see
[Using a wrapper instead of `chpasswd`](#using-a-wrapper-instead-of-chpasswd). It must be an
absolute path with no arguments. An empty value counts as unset, and a relative path or one with a
control character fails with `credentials_unresolved` before connecting.

### Privileges on the host

For a non-root `SSH_USER`, the connector runs `sudo -n chpasswd`, `sudo -n getent -s files shadow`
and, only when a target is sealed with session termination, `sudo -n loginctl terminate-session` and
`sudo -n pkill`. `-n` makes `sudo` fail instead of asking for a password, so each needs a `NOPASSWD`
entry. The shadow read is pinned to the accounts you rotate; the session-termination entries can't
be pinned as tightly (see below):

```
svc-rotate ALL=(root) NOPASSWD: /usr/sbin/chpasswd, /usr/bin/getent -s files shadow jane
```

Add these only for targets sealed with session termination (one `pkill` pair per account):

```
svc-rotate ALL=(root) NOPASSWD: /usr/bin/loginctl terminate-session *, /usr/bin/pkill -KILL -u jane -x sshd|sshd-session, /usr/bin/pkill -KILL -u jane -s *
```

These entries are not pinned to `jane`. A `*` in sudoers matches any further arguments, spaces
included, so `pkill -KILL -u jane -s *` also allows `pkill -KILL -u jane -s 1 -u root` and lets the
key kill any process on the host, root's included. `loginctl terminate-session *` lets it end any
user's login session, root's included. Grant them only if a stolen key ending processes and sessions
is acceptable; the wrapper below, which leaves session termination out, is the tighter option.

`getent` reads the account's `/etc/shadow` entry to check that it is neither locked nor expired
before the reset, and which scheme the new password was stored with after it. Only a one-word state
leaves the host's `awk`, never the hash. The host needs a `getent` that reads `shadow` from local
files, as glibc's does; on a musl or BusyBox host such as Alpine every rotation fails with
`AccountStateUnknown` and nothing changed.

`sudo` can record a command's input. With `Defaults log_input` (or `iolog`/`log_output`, which keep
the terminal stream), the `account:newpassword` line sent to `chpasswd` lands in `sudo`'s I/O log on
the host, in clear text. Exclude the reset from it:

```
Defaults!/usr/sbin/chpasswd !log_input, !log_output
```

(for a wrapper, name its path instead), and keep `sudo`'s I/O logs and any session recorder away
from this command.

`sudo` must not require a terminal: a `Defaults requiretty` that applies to the account makes every
command fail with `SudoDenied`. A refusal from `sudo-rs` or a `doas` shim is reported the same way.
The paths vary by distribution (`command -v chpasswd getent loginctl pkill`). `sudo` finds the
commands through its `secure_path`, so the connector doesn't need them on the login `PATH`. Drop the
`loginctl` and `pkill` entries if no target is sealed with session termination.

A `chpasswd` entry lets the account reset the password of any local account, `root` included, so it
is as powerful as `root`. The session-termination entries already let the key kill any process.
Don't widen the `getent` entry: `getent -s files shadow *` reads every password hash. Protect the
key accordingly, limit where it can log in from with `from=` in `authorized_keys`, and prefer the
wrapper below, which keeps the account to a list.

The host decides what counts as an acceptable password, not the connector. The connector runs
`chpasswd` as root, and a PAM password-quality module such as `pam_pwquality` skips its checks for
root unless it has `enforce_for_root`: on Debian and Ubuntu, a weak password is stored and both
`rotate` and `verify` succeed. Add `enforce_for_root` to the `pam_pwquality.so` line in
`/etc/pam.d/common-password` (or `/etc/pam.d/system-auth` on the RHEL family) to make the host
reject it, and rotation then reports `PasswordPolicyRejected` with nothing changed. On the RHEL
family `chpasswd` doesn't run the PAM quality checks at all, so a policy there is not enforced for a
connector reset whatever the setting. Generate passwords that satisfy the host's policy in the
rotation role instead of relying on the host to refuse them.

### Using a wrapper instead of `chpasswd`

Set `SSH_PASSWORD_COMMAND` (`ssh_password_command`) to the absolute path of a script on the host.
The connector then runs `sudo -n '<path>' <account>` where it would run `sudo -n chpasswd`. The
account name is the only argument, and the script reads the same `account:newpassword` line on its
standard input as `chpasswd` does. The checks before and after the reset are unchanged. The path is
quoted as one word, so spaces and quotes in it are safe. The default stays `sudo -n chpasswd`.

`sudo` can pin the argument but cannot see standard input, so the script has to refuse a line whose
account differs from its argument. Without that check, an entry for `bwac-chpasswd jane` still lets
the account change `root` by writing `root:...` on stdin. A sample `/usr/local/sbin/bwac-chpasswd`,
owned by root and not writable by anyone else:

```sh
#!/bin/sh
set -eu
account=${1:?usage: bwac-chpasswd ACCOUNT}
case "$account" in
  jane|svc-app) ;;
  *) echo "account not allowed" >&2; exit 1 ;;
esac
IFS= read -r line
[ "${line%%:*}" = "$account" ] || { echo "stdin account differs" >&2; exit 1; }
printf '%s\n' "$line" | exec /usr/sbin/chpasswd
```

The matching sudoers entry names the wrapper once per account, and reads the shadow entry of those
accounts only. It grants no `pkill`, no `loginctl` and no `chpasswd`:

```
Defaults:svc-rotate secure_path="/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"
svc-rotate ALL=(root) NOPASSWD: /usr/local/sbin/bwac-chpasswd jane, /usr/local/sbin/bwac-chpasswd svc-app, /usr/bin/getent -s files shadow jane, /usr/bin/getent -s files shadow svc-app
```

The `secure_path` line is for hosts that don't set one, because `sudo` then finds `getent` through
the invoking user's `PATH`; without it a bare `getent` can fail with `command not found`. A rotation
of an account that isn't in the sudoers entry fails with `SudoDenied` and nothing changed.

Session termination is not covered by the wrapper. It still runs
`sudo -n loginctl terminate-session` and `sudo -n pkill`. Leave those entries out and don't seal
targets with session termination if you want the account to hold no more than the above. If you do
need it, grant `/usr/bin/pkill -KILL -u jane -x sshd|sshd-session`, which has no wildcard and so
stays pinned to one account and one match. `loginctl terminate-session *` and
`pkill -KILL -u jane -s *` can't be pinned: their `*` lets the key end any user's session and kill
any process, root's included (see above). Without the `pkill -s` entry, the step that ends processes
in an `sshd` session fails on a host without `logind` and the failure is reported.

Verification logs in to the host as the rotated account with its new password, so `sshd` has to
allow password authentication for that account (`PasswordAuthentication yes`, which can be limited
with a `Match User` or `Match Address` block). A host that only offers keys can't be verified, and
the rotation fails with `verification_failed` after the password has changed
(`PasswordLoginNotOffered`, see [Not included](#not-included)).

The verification login is never retried once it may have reached authentication, since a failed
login counts towards lockouts such as `pam_faillock`. Only a connection that failed before the host
saw any credentials (refused, unresolvable, no SSH banner) is tried again. An account that `sshd` or
PAM won't let log in at all (`DenyUsers`, `AllowGroups`, `pam_access`) still costs one failed login
per rotation, which can lock it under `pam_faillock`, so don't rotate such accounts with
verification by login. An expired account is refused before the reset instead.

### How rotation works

1. `rotate` checks the account on the host as listed above, then runs `chpasswd`, writing
   `account:newpassword` to its standard input. The password never appears in a command line, an
   environment variable on the host, or the connector's logs. A password that contains a line break
   is refused before connecting with `UnsupportedPasswordCharacters`, and one longer than 1023 bytes
   with `PasswordTooLong`, since verification couldn't log in with it (see the askpass limit above).
   `chpasswd` hashes the password the way the host's PAM password stack or `login.defs` says; the
   connector doesn't pass `-c`, which would bypass PAM and its password policy. If the new password
   ends up stored as DES, which keeps only its first 8 characters, or MD5, the rotation fails with
   `WeakPasswordHash` and the sync state says the password changed. A login can't tell a truncated
   password from the full one, so verification alone would pass. Configure the host to hash with
   yescrypt or SHA-512 (`pam_unix.so yescrypt` or `sha512`, `ENCRYPT_METHOD` in `login.defs`) before
   rotating its accounts.
2. `verify` opens a new connection as the account and authenticates with the new password. Reaching
   the shell isn't required: a login that succeeds and then runs into a `nologin` shell still
   counts, since the password was accepted.
3. `terminate_sessions` ends the account's login sessions and nothing else. It runs
   `loginctl terminate-session` for each `logind` session of the account that has a user class and
   is remote or on a terminal or seat. Then, for hosts without `logind`, it kills the account's
   processes in the Unix sessions its `sshd` processes started, and those `sshd` processes. The
   account's system services (`User=`), lingering `systemd --user` units, cron jobs and other
   processes outside a login are left running; a process started with `nohup` inside a login is part
   of it and ends with it. It refuses `root`, the account the connector is logged in as, any other
   name that resolves to the uid of either, and system accounts below `UID_MIN` in `/etc/login.defs`
   (1000 if unset), which the host checks before ending anything. Finding no session is a success; a
   missing `pkill` or any `sudo` message other than its warning that the host name doesn't resolve
   is a failure. A failure doesn't fail the rotation.

A reset needs no current password, so a retry sends the same new password again.

### Windows hosts

Local accounts on Windows aren't supported. A target with `HOST_OS=windows` fails before any
connection with `unsupported_kind`. WinRM over HTTPS would need an HTTP client with NTLM or Kerberos
authentication, and nothing like that is already vetted in this workspace. Until then, rotate
Windows local accounts with a [PowerShell script](#powershell-scripts).

### Error classification

| Condition                                                                                                               | Retry     | Sync state                                                                                                              | Failure code             |
| ----------------------------------------------------------------------------------------------------------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------ |
| Missing or malformed credential, key file not found                                                                     | Permanent | unchanged                                                                                                               | `credentials_unresolved` |
| Account name or password that can't be sent safely                                                                      | Permanent | unchanged                                                                                                               | `target_rejected`        |
| Key file unreadable or refused for its permissions                                                                      | Permanent | unchanged                                                                                                               | `credentials_unresolved` |
| Host unreachable, connection refused, DNS failure                                                                       | Transient | unchanged                                                                                                               | `target_unreachable`     |
| Host key differs from the pin (`HostKeyMismatch`)                                                                       | Permanent | unchanged                                                                                                               | `target_rejected`        |
| Host offers no pinned key type (`HostKeyTypeNotOffered`)                                                                | Permanent | unchanged                                                                                                               | `target_rejected`        |
| No common key exchange, cipher or MAC (`SshNegotiationFailed`)                                                          | Permanent | unchanged                                                                                                               | `target_rejected`        |
| The privileged login is rejected                                                                                        | Permanent | unchanged                                                                                                               | `target_rejected`        |
| The host closes the connection during the login (`LoginConnectionClosed`)                                               | Permanent | unchanged                                                                                                               | `target_rejected`        |
| `sudo` refuses (no entry, password required, `requiretty`)                                                              | Permanent | unchanged                                                                                                               | `target_rejected`        |
| Password policy rejects the password (only if the host enforces it for root, see [Privileges](#privileges-on-the-host)) | Permanent | unchanged                                                                                                               | `target_rejected`        |
| PAM fails the change without a policy message (`PasswordChangeFailed`)                                                  | Permanent | unchanged                                                                                                               | `target_rejected`        |
| The password files are locked (`PasswordFileLocked`)                                                                    | Transient | unchanged                                                                                                               | `target_rejected`        |
| Account or command not found on the host                                                                                | Permanent | unchanged                                                                                                               | `target_rejected`        |
| Account refused before the reset (see the list above)                                                                   | Permanent | unchanged                                                                                                               | `target_rejected`        |
| The account's shadow entry can't be read (`AccountStateUnknown`)                                                        | Permanent | unchanged                                                                                                               | `target_rejected`        |
| The new password is stored as DES or MD5 (`WeakPasswordHash`)                                                           | Permanent | updated                                                                                                                 | `target_rejected`        |
| Connection lost, or timeout, after the command started                                                                  | Transient | **indeterminate**                                                                                                       | `target_unreachable`     |
| `chpasswd` exits with a status that explains nothing                                                                    | Permanent | **indeterminate**, unchanged for exit 1 and 10                                                                          | `target_rejected`        |
| The host refuses the new password at login (`PasswordLoginRefused`)                                                     | Permanent | updated                                                                                                                 | `verification_failed`    |
| The host closes the verification login (`LoginConnectionClosed`)                                                        | Permanent | updated                                                                                                                 | `verification_failed`    |
| Verification connection lost or timed out                                                                               | Permanent | updated                                                                                                                 | `target_unreachable`     |
| `ssh` missing or misconfigured on the connector                                                                         | Permanent | unchanged for `rotate`, updated for `verify`                                                                            | `internal`               |
| The temporary directory is `noexec` (`SshAskpassNotExecutable`)                                                         | Permanent | unchanged with a password administrator; with a key administrator `rotate` succeeds and `verify` fails with it, updated | `internal`               |

"Unchanged" describes `rotate`. A failure of `verify` always reports the password as updated,
because the reset has already happened.

The report names the condition only, such as `HostKeyMismatch`, `SudoDenied` or
`PasswordPolicyRejected`, plus an exit status or a timeout. What the host or the `ssh` client
printed is matched against known phrases and then dropped, since it can name accounts and addresses.
`ssh` messages are matched in the `C` locale, which the connector sets.

The exit status decides first. A `chpasswd` run that ends with a status other than 1 or 10 is
indeterminate whatever was printed, since the administrator's shell startup files and the host's
login banner can print anything. The one exception is status 3 from the hash check that runs after a
successful `chpasswd`, together with its own message, which reports the password as changed. Within
those statuses, only lines in the form `ssh`, `sudo`, `chpasswd` or the connector's own checks print
them name the reason. `PasswordLoginRefused` covers a wrong password and an account that `sshd`
refuses by policy (`DenyUsers`, `AllowGroups`): `sshd` answers both the same way.
`PasswordChangeFailed` is what PAM reports for a read-only, immutable or full password store, as
well as other failures of its password stack.

After a send that gets no answer, a later try in the same attempt that fails before sending is also
reported as indeterminate, since the earlier send may have landed.

## Custom scripts

For anything else, such as Windows servers, network appliances, databases or SaaS admin APIs, write
a script.

The connector runs the script once per operation. It passes the operation name as the only argument,
writes a JSON document to stdin, and reads the result from the exit code:

| Operation   | When it runs                                    |
| ----------- | ----------------------------------------------- |
| `rotate`    | After the new password is generated             |
| `verify`    | After `rotate` succeeds. Always runs            |
| `terminate` | After `verify`, if the job asks to end sessions |

The script runs with:

- an empty environment, with no `PATH` or `HOME`
- stdout and stderr discarded
- a time limit of `script_timeout` seconds, after which it's killed without a chance to clean up

`SCRIPT` must be the path to a single file, with no arguments. The file must be executable with a
shebang line, or a `.ps1` file.

### Input

```json
{
  "operation": "rotate",
  "targetSystemId": "85808642-baba-4b8e-8c34-b48000d60a0a",
  "accountIdentity": "svc-backup@corp.example.com",
  "newPassword": "hK9$mQ2vTx8pLw4nZr6E",
  "credentials": {
    "API_URL": "https://appliance.internal/api",
    "ADMIN_TOKEN": "…"
  }
}
```

- `newPassword` isn't included for `terminate`.
- `credentials` has every value configured for the target except `SCRIPT` and `SCRIPT_TYPE`.
- The account's current password is never included. The script has to reset the password as an admin
  rather than change it. See
  [Rotation is an administrative reset](SECURITY.md#rotation-is-an-administrative-reset).
- `accountIdentity` is untrusted input. Check that it names an account the script should manage, and
  don't put it unescaped into a shell command, SQL query or API path.
- Read stdin to the end for every operation, even if the script doesn't need the input. If the
  script exits before the connector has written all of it, the run fails with `internal` and
  `ScriptStdinWriteFailed`, and a `rotate` is reported as `indeterminate`.

### Exit codes

The exit code tells the connector whether to retry and whether the target's password changed. If it
reports the wrong state, the vault and the target can end up with different passwords and nothing
will flag it.

| Code   | Retried | Target password | Use when                                            |
| ------ | ------- | --------------- | --------------------------------------------------- |
| `0`    |         |                 | The operation succeeded                             |
| `1`    | No      | Unchanged       | It was rejected before anything changed             |
| `2`    | No      | Changed         | The password was set, then a later step failed      |
| `3`    | No      | Unknown         | You can't tell whether it was set                   |
| `4`    | Yes     | Unchanged       | A retry might work: network error, rate limit, 5xx  |
| other  | No      | Unknown         | Anything unexpected                                 |
| signal | No      | Unknown         | The script was killed. The failure names the signal |

The target password column is for `rotate`, and a `rotate` that times out counts as unknown. Once
`rotate` has succeeded, the password has already changed: if `verify` then fails for any reason, the
rotation fails with `target_updated`. If `terminate` fails, the rotation still succeeds.

### Example

```sh
#!/bin/sh
# Rotate a service account on an appliance admin API.
set -eu

# The environment is empty, so set PATH or use absolute paths.
PATH=/usr/local/bin:/usr/bin:/bin
export PATH

operation="$1"
payload="$(cat)"

field() { printf '%s' "$payload" | jq -r "$1 // empty"; }

account="$(field '.accountIdentity')"
api="$(field '.credentials.API_URL')"
token="$(field '.credentials.ADMIN_TOKEN')"
new_password="$(field '.newPassword')"   # empty for terminate

# Keep secrets out of curl's arguments: the token goes in a header file, the body on stdin.
hdr="$(mktemp)"; trap 'rm -f "$hdr"' EXIT
printf 'Authorization: Bearer %s\n' "$token" > "$hdr"

call() {  # call METHOD PATH [send-body-from-stdin]
    curl -sS -o /dev/null -w '%{http_code}' \
        -X "$1" -H @"$hdr" -H 'Content-Type: application/json' \
        ${3:+--data @-} "$api$2" 2>/dev/null || echo 000
}

case "$operation" in
  rotate)
    # An admin reset, which doesn't need the current password.
    body="$(jq -nc --arg p "$new_password" '{password: $p, mustChange: false}')"
    status="$(printf '%s' "$body" | call PUT "/users/$account/password" body)"
    case "$status" in
      2??)     exit 0 ;;
      000|5??) exit 4 ;;   # try again
      409)     exit 3 ;;   # unclear whether it applied
      *)       exit 1 ;;   # rejected, nothing changed
    esac
    ;;

  verify)
    # Sign in as the account with the new password.
    body="$(jq -nc --arg u "$account" --arg p "$new_password" \
              '{username: $u, password: $p}')"
    status="$(printf '%s' "$body" | call POST "/auth/token" body)"
    case "$status" in
      2??)     exit 0 ;;
      000|5??) exit 4 ;;
      *)       exit 1 ;;
    esac
    ;;

  terminate)
    status="$(call DELETE "/users/$account/sessions")"
    case "$status" in
      2??|404) exit 0 ;;
      000|5??) exit 4 ;;
      *)       exit 1 ;;
    esac
    ;;

  *) exit 1 ;;
esac
```

### Checklist

- [ ] `PATH` is set, or every tool is called by its full path.
- [ ] The script reads stdin to the end, even for operations that don't need the input.
- [ ] `rotate` resets the password without needing the current one.
- [ ] Running `rotate` twice with the same password succeeds. Retries reuse the password.
- [ ] `verify` really checks. If you can't sign in as the account, check a last-changed timestamp or
      similar.
- [ ] Secrets aren't passed as command-line arguments inside the script either.
- [ ] Nothing logs `newPassword`, and there's no `set -x`.
- [ ] The script finishes well within `script_timeout`.

There are minimal shell and PowerShell examples in `bundle/examples/`. `always-succeeds` and
`succeeds-half-the-time` don't rotate anything, so you can use them to test the connector's setup
before writing a real script.

### Testing a script

Run the script the way the connector does: as the connector's user, with an empty environment and
the input on stdin. `verify` changes nothing, so it's a safe first test:

```sh
jq -nc '{operation: "verify",
         targetSystemId: "85808642-baba-4b8e-8c34-b48000d60a0a",
         accountIdentity: "svc-backup@corp.example.com",
         newPassword: "not-the-real-password",
         credentials: {API_URL: "https://appliance.internal/api", ADMIN_TOKEN: "…"}}' |
  sudo -u bwac env -i /opt/bwac/scripts/rotate-appliance.sh verify
echo "exit $?"
```

With a wrong password, this should print `exit 1`. Unlike the connector, it also shows the script's
output. On macOS the connector's user is `_bwac`. When the script works, rotate a non-production
account by hand before setting a schedule.

## PowerShell scripts

A `.ps1` script runs through a PowerShell host. Everything in [Custom scripts](#custom-scripts)
still applies.

The file extension decides how a script runs, not the operating system. A `.ps1` runs through
PowerShell, including on Linux or macOS with PowerShell 7, and anything else runs directly. No extra
configuration is needed:

```toml
[targets.85808642-baba-4b8e-8c34-b48000d60a0a]
script = 'C:\bwac\rotate-sqlsa.ps1'
```

If the extension doesn't match how the script should run, set `script_type` to `powershell` or
`direct`:

```toml
[targets.00000000-0000-0000-0000-000000000003]
script      = "/opt/bwac/rotate-appliance"
script_type = "powershell"
```

Any other `script_type` value fails the rotation. Windows PowerShell 5.1 can only run files ending
in `.ps1`, so an extensionless PowerShell script needs `pwsh`.

### Which host runs it

The connector uses `powershell_path` if it's set. Otherwise it looks for `pwsh` on `PATH`, then
`powershell.exe`. If `powershell_path` is set but wrong, the rotation fails rather than falling back
to another host. If there's no host at all, PowerShell rotations fail with `credentials_unresolved`,
but the connector still runs your other targets.

The host is started as:

```
<host> -NoProfile -NonInteractive -ExecutionPolicy <policy> -File <script> <operation>
```

`powershell_execution_policy` defaults to `Bypass`. Windows Server defaults to `RemoteSigned`, which
won't run unsigned scripts, and the rotation would fail with just `exit code 1`. If you sign your
scripts, set it to `AllSigned`.

### What the script inherits

A PowerShell host can't start with an empty environment, so it gets these variables from the
connector's environment, where set: `SystemRoot`, `windir`, `PATH`, `PATHEXT`, `COMSPEC`,
`PSModulePath`, `PROGRAMFILES`, `PROGRAMFILES(X86)`, `PROGRAMDATA`, `APPDATA`, `LOCALAPPDATA`,
`USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`, `TEMP`, `TMP`, `HOME`, `TMPDIR` and `LANG`. Nothing else is
passed, and secrets still only arrive on stdin.

### Getting the exit code right

Set `$ErrorActionPreference = 'Stop'` at the top of the script. With the default, `Continue`, a
failing cmdlet writes an error and the script carries on to `exit 0`. The connector would record a
failed rotation as a success.

An uncaught exception exits with `1`, which tells the connector the password didn't change. If the
reset succeeded and something after it fails, exit with `2` instead:

```powershell
Reset-MyAccountPassword -Identity $account -NewPassword $password
try {
    Confirm-MyReset -Identity $account
} catch {
    exit 2      # the password was changed
}
```

Exit with `4` for anything worth retrying, such as throttling, a timeout, or an endpoint that's
briefly unreachable.

### Example

```powershell
# rotate.ps1 <rotate|verify|terminate>
param([Parameter(Mandatory)][string]$Operation)

$ErrorActionPreference = 'Stop'

$payload  = [Console]::In.ReadToEnd() | ConvertFrom-Json
$account  = $payload.accountIdentity
$password = $payload.newPassword          # not set for 'terminate'

switch ($Operation) {
    'rotate' {
        Reset-MyAccountPassword -Identity $account -NewPassword $password
    }
    'verify' {
        if (-not (Test-MyAccountPassword -Identity $account -Password $password)) {
            exit 1
        }
    }
    'terminate' {
        Revoke-MySessions -Identity $account
    }
}

exit 0
```

## Running in production

### systemd

Create `/etc/systemd/system/bwac.service`:

```ini
[Unit]
Description=Bitwarden PAM access connector
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=bwac
Group=bwac

EnvironmentFile=/etc/bwac/env
ExecStart=/usr/local/bin/bwac run --config /etc/bwac/config.toml

Restart=always
RestartSec=10s

# Hardening. Check each line against what your scripts need.
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
# ReadWritePaths=/var/lib/bwac   # only if your scripts write there
RestrictSUIDSGID=yes
# NoNewPrivileges=yes            # leave out if your scripts use sudo

[Install]
WantedBy=multi-user.target
```

`/etc/bwac/env` holds `BWAC_TOKEN` and the target credentials, owned by root with mode `0400`.

`ProtectSystem=strict` makes the whole file system read-only for the connector and its scripts. If a
script writes to a file, such as an `htpasswd` file or a local config, add that path to
`ReadWritePaths=`, then run `systemctl daemon-reload` and restart the service.

`Restart=always` is fine to use. If the token is refused or the connector isn't eligible, it keeps
restarting and logging the reason until someone fixes it.

### Stopping and restarting

On `SIGTERM` or Ctrl-C, the connector stops taking new jobs, closes its session and exits with `0`.
A rotation in progress is abandoned without a report, and the server deals with the unreported
attempt. Where you can, restart between rotations. The logs show when one is running.

Apart from an empty lock file, in `%ProgramData%` on Windows and `/var/tmp` on macOS, the connector
keeps no state on disk and writes no log file.

### More than one organization

An access connector token belongs to one organization, so a host that rotates for several
organizations runs one connector per organization. Give each one its own:

- environment file with its token and target credentials
- config file, passed with `--config`, for example `/etc/bwac/acme/config.toml`
- systemd unit, for example `bwac-acme.service`, pointing at those two files

If the connectors need their own scripts, point each `script_root` at a different directory. They
can share the binary. Each unit's logs are separate in the journal.

A token runs in one process per host. A second `bwac` started with the same token logs an error and
exits with `5`.

## Logs and exit codes

Logs go to stderr. Set the level with `RUST_LOG`, which defaults to `info`:

```sh
RUST_LOG=debug bwac run --config /etc/bwac/config.toml
RUST_LOG=bitwarden_access_connector=trace,info bwac run --config /etc/bwac/config.toml
```

At `info` you get a line for each step of a rotation. `debug` adds poll ticks with the number of
available jobs, heartbeats, jobs another connector claimed first, and more detail per step. The
database client libraries (`tokio_postgres`, `mysql_async`) and the TLS stack under them (`rustls`,
`tokio_rustls`, `tokio_postgres_rustls`) stay at `warn` whatever `RUST_LOG` says. The clients log
the statements they send, which carry the new password, and a PostgreSQL server notice, which can
echo a statement. `rustls` logs the host it connects to.

| Level   | Event                                                        | Fields                                                                                           |
| ------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| `info`  | Access connector starting                                    | `api_url`, `identity_url`, `poll_interval_secs`, `heartbeat_interval_secs`, `configured_targets` |
| `info`  | Session authenticated                                        | `retry`                                                                                          |
| `info`  | Rotation job claimed                                         | `job_id`, `target_system_name`                                                                   |
| `info`  | Starting rotation execution                                  | `attempt_id`, `job_id`, `cipher_id`, `target_system_name`                                        |
| `info`  | Pre-flight cipher check passed, steps 1–7                    | `attempt_id`, and `kind`, `cipher_id` or `termination`                                           |
| `info`  | Shutdown signal received, access connector shut down cleanly |                                                                                                  |
| `warn`  | Session renewal failed                                       | `retry`, `sleep_ms`                                                                              |
| `warn`  | Session revoked                                              |                                                                                                  |
| `warn`  | Rotation failed                                              | `attempt_id`, `failure_code`, `sync_state`, `detail`                                             |
| `warn`  | Session termination aborted or failed                        | `attempt_id`, `abort_reason`                                                                     |
| `warn`  | Success report rejected or unknown                           | `attempt_id`                                                                                     |
| `warn`  | Transient poll error                                         | backoff duration                                                                                 |
| `warn`  | Could not check for another bwac process                     |                                                                                                  |
| `error` | Another bwac process is already running with this token      |                                                                                                  |
| `error` | Access connector credential refused                          |                                                                                                  |
| `error` | Access connector could not authenticate at startup           |                                                                                                  |
| `error` | Access connector not eligible for rotation endpoints         |                                                                                                  |

Logs never contain passwords, tokens or other credential values.

### Exit codes

| Code | Meaning                                                                      | What to do                                                                              |
| ---- | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- |
| `0`  | Clean shutdown                                                               | Nothing                                                                                 |
| `1`  | Startup error, such as bad config, arguments or a missing token              | Fix what the log line names                                                             |
| `2`  | The token was refused                                                        | Have an admin issue a new token, then restart with it                                   |
| `3`  | The connector isn't allowed to rotate                                        | Check the connector isn't revoked or disabled, the license is active and PAM is enabled |
| `4`  | Couldn't sign in at startup, for example the identity server was unreachable | Check the network and the identity URL, then restart                                    |
| `5`  | Another `bwac` on this host is running with the same token                   | Stop the other process. A service restarts on its own and takes over                    |

## Troubleshooting

### The connector won't start

| Log message                                                                       | Cause                                                                 |
| --------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `access connector token must be supplied via the BWAC_TOKEN environment variable` | `BWAC_TOKEN` is missing or empty                                      |
| `Has the wrong number of parts` or `Has the wrong prefix`                         | The token was cut off when copied. Include the part after the `:`     |
| `api URL must be supplied via …`                                                  | `identity` or `BWAC_IDENTITY_URL` is set without an API URL or `base` |
| `config file … is invalid TOML: unknown field`                                    | A typo, or `client_secret` in a `[targets]` block                     |
| `poll_interval must be >= 15 seconds`                                             | `poll_interval` is below 15                                           |
| `Another bwac process is already running with this access connector token`        | A second `bwac` uses the same token, often one started from a console |
| `no trusted CA certificates could be loaded`                                      | No CA bundle, or `SSL_CERT_FILE` or `SSL_CERT_DIR` is wrong           |
| ``version `GLIBC_…' not found``                                                   | glibc is too old for this build. See [Requirements](#requirements)    |

### Nothing gets rotated

Set `RUST_LOG=debug` and watch the poll ticks. If every tick shows `claimable_jobs=0`, the server
has no work for the connector, so check the rotation schedule on the target system in the Admin
Console. Frequent `claim race lost (409)` lines mean another connector is claiming the jobs first,
which is normal when you run several.

### Rotations fail

Each failure is logged at `warn` with a `failure_code` and a `sync_state`, and the same pair is
recorded in Bitwarden.

| `failure_code`           | Meaning                                                                        | Where to look                                                    |
| ------------------------ | ------------------------------------------------------------------------------ | ---------------------------------------------------------------- |
| `credentials_unresolved` | A required value is missing, or the script is missing or outside `script_root` | `detail` names the variable or the reason                        |
| `unsupported_kind`       | This build doesn't support the target kind                                     | [Target credentials](#target-credentials)                        |
| `target_rejected`        | The target system refused the reset                                            | The rotation identity's permissions, or Entra role hierarchy     |
| `target_unreachable`     | The connector couldn't reach the target                                        | Firewall, DNS or TLS from the connector host                     |
| `verification_failed`    | The reset seemed to work, but verification didn't confirm it                   | Replication delay, or a `rotate` that silently does nothing      |
| `script_failed`          | The script exited with a non-zero code                                         | `detail` has the exit code                                       |
| `script_timeout`         | The script ran longer than `script_timeout`                                    | Raise the timeout or speed up the script                         |
| `cipher_write_rejected`  | The vault item changed while the connector was updating it                     | Usually fixes itself on the next attempt                         |
| `cipher_encrypt_failed`  | The updated vault item couldn't be encrypted                                   | The item must be a login that fully decrypts and has an item key |
| `sealed_data_rejected`   | The job's sealed settings failed a check, and nothing was changed              | `detail` names the check                                         |
| `no_active_session`      | The connector's session had already ended when the job started                 | An earlier credential-refused warning in the log                 |
| `invalid_policy`         | The password policy can't be satisfied                                         | The policy on the target system                                  |
| `internal`               | An unexpected error in the connector                                           | `detail`                                                         |

`sync_state` tells you whether the target and the vault still agree:

- `target_unchanged`: nothing changed.
- `target_updated`: the target has a new password that the vault doesn't. Fix this by hand.
- `indeterminate`: the connector can't tell. Check the target by hand.

### Debugging scripts

These failures happen before the script runs, so the target is unchanged:

| `failure_code`           | `detail`                             | Cause                                                                                               |
| ------------------------ | ------------------------------------ | --------------------------------------------------------------------------------------------------- |
| `credentials_unresolved` | The missing variable's name          | `SCRIPT` isn't set for the target                                                                   |
| `credentials_unresolved` | `error kind: ScriptNotFound`         | The `SCRIPT` path doesn't exist                                                                     |
| `credentials_unresolved` | `error kind: ScriptOutsideRoot`      | The script isn't inside `script_root`, after following symlinks                                     |
| `credentials_unresolved` | `error kind: ScriptRootInvalid`      | `script_root` can't be resolved, for example because it doesn't exist                               |
| `credentials_unresolved` | `error kind: UnknownScriptType`      | `script_type` isn't `direct` or `powershell`                                                        |
| `credentials_unresolved` | `error kind: PowerShellHostNotFound` | `powershell_path` isn't set and there's no PowerShell host on `PATH`                                |
| `internal`               | `error kind: ScriptSpawnError`       | The script isn't executable, its shebang names a missing interpreter, or `powershell_path` is wrong |

While the script runs, `internal` with `ScriptStdinWriteFailed` usually means the script exited
without reading all of stdin, and `ScriptWaitFailed` means waiting for the process failed. During
`rotate`, both are reported as `indeterminate`.

Script output is thrown away, so have the script write to its own log file instead, without logging
`newPassword`. You can also point a test target at `tests/fixtures/copy_stdin.sh` (or
`copy_stdin.ps1`), which saves the payload it receives to a file.

The most common script problem is `PATH`. The environment is empty, so tools in `/usr/local/bin` or
`/opt/homebrew/bin` aren't found unless the script sets `PATH`.

For a PowerShell script, `script_failed` with `exit code 1` and nothing else usually means the host
failed before your code ran. Common causes are an execution policy block, an unsigned script, a
syntax error, or a module that won't load. To see the error, run the script by hand as the
connector's user:

```
runas /user:svc_bwac "pwsh -NoProfile -NonInteractive -File C:\bwac\rotate-sqlsa.ps1 rotate"
```

## Development

```sh
cargo test -p bitwarden-access-connector --all-features

# Run against a local server through the dev proxy on https://localhost:8080
BWAC_TOKEN="…" cargo run -p bitwarden-access-connector -- run \
  --config bitwarden_license/bitwarden-access-connector/dev-config.toml
```

### End-to-end tests

The `e2e` tests run the connector against a live server, seeding state through the Seeder API.
`cargo test` skips them. To run them:

1. Start the server stack and the SeederApi, with the `pm-42354-rotation-daemon` feature flag on.
2. Point the tests at it:

   ```sh
   export BITWARDEN_API_URL=https://localhost:8080/api
   export BITWARDEN_IDENTITY_URL=https://localhost:8080/identity
   export BITWARDEN_SEEDER_URL=http://localhost:5047
   export BITWARDEN_SEEDER_USERNAME=<the SeederApi's seederSettings account username>
   export BITWARDEN_SEEDER_PASSWORD=<the SeederApi's seederSettings account password>
   ```

3. Run `cargo test -p bitwarden-access-connector --test e2e`.

The server needs IP rate limiting off for localhost: set `globalSettings:selfHosted` to true, or set
`IpRateLimitOptions:IpWhitelist` to contain `127.0.0.1` and `::1` on both the Api and Identity. The
tests run in parallel from one IP, and each starts its own connector, which requests its own token.
That exceeds the cloud's per-IP limits of 10 token requests and 200 API GETs a minute.

The failure tests assume the default `globalSettings:pam:rotation` retry options (`MaxAttempts` 5,
`RetryBaseDelay` 1 s). Don't override them on the server under test.

Test scripts used by the integration tests are in `tests/fixtures/`. The build workflow in
`.github/workflows/build-access-connector.yml` produces release binaries for each supported
platform.

See also the [SDK architecture](https://contributing.bitwarden.com/architecture/sdk/) and
[security definitions](https://contributing.bitwarden.com/architecture/security/definitions).

### Docker image

The image runs `bwac` on Wolfi as an unprivileged user with UID `10001`. `tini` runs as process 1
and reaps the processes a killed script leaves behind. Scripts get `bash`, plus BusyBox for `sh` and
the usual command-line tools.

The Dockerfile packages a Linux `bwac` built elsewhere, such as the `bwac-x86_64-unknown-linux-gnu`
or `bwac-aarch64-unknown-linux-gnu` artifact of the build workflow. Put it at
`dist/linux/amd64/bwac` or `dist/linux/arm64/bwac`, to match the platform Docker builds for, then
run:

```sh
docker build -f bitwarden_license/bitwarden-access-connector/Dockerfile -t bwac dist
```

Start it with the environment file, and with the config file, any key files it names and the scripts
mounted read-only:

```sh
docker run -d --name bwac --restart unless-stopped \
  --env-file /etc/bwac/env \
  -e BWAC_CONFIG=/etc/bwac/config.toml \
  -v /etc/bwac/config.toml:/etc/bwac/config.toml:ro \
  -v /etc/bwac/rotate_ed25519:/etc/bwac/rotate_ed25519:ro \
  -v /opt/bwac/scripts:/opt/bwac/scripts:ro \
  --read-only --tmpfs /tmp:rw,exec,nosuid --cap-drop ALL --security-opt no-new-privileges \
  bwac
```

The container uses these paths:

| Path                | Holds                                                                         | Mount                                            |
| ------------------- | ----------------------------------------------------------------------------- | ------------------------------------------------ |
| `/etc/bwac`         | `config.toml` and any files it names, such as the host `ssh_private_key_file` | Read-only. UID `10001` must be able to read them |
| `/opt/bwac/scripts` | Rotation scripts. Set `script_root` to this path                              | Read-only. UID `10001` must be able to run them  |
| `/tmp`              | Scratch files for scripts and the SSH askpass helper                          | `--tmpfs /tmp:rw,exec,nosuid`                    |

The mount of the SSH key is only for host targets that use `ssh_private_key_file`; without it the
target fails with `credentials_unresolved`. The key file has to belong to UID `10001` with mode
`0400` or `0600` (`chown 10001 /etc/bwac/rotate_ed25519 && chmod 0400 /etc/bwac/rotate_ed25519`). A
root-owned `0600` file is unreadable inside the container, so the administrator login fails and
nothing changes.

`docker run` reads the environment file on the host, which is why it isn't mounted. The connector
writes only to `/tmp`, so the root filesystem can be read-only. `/tmp` must allow execution, because
host rotation runs its askpass helper from there; Docker mounts a bare `--tmpfs` as `noexec`.
`docker logs bwac` shows the log.
