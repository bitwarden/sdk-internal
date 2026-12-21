# Bitwarden Organization Account Recovery

Operations for an organization's account recovery, split into two clients reached from the password
manager client:

- `AccountRecoveryMemberClient`, via `account_recovery_member()`, for a member to manage their own
  enrollment.
- `AccountRecoveryAdministratorClient`, via `account_recovery_administrator()`, for an account
  recovery administrator to manage the account recovery of the organization's members.

Members enroll themselves into their organization's account recovery. Enrolling hands the
organization a copy of the member's user key, encapsulated to the organization's public key, so the
member must trust that key before it is used: the member is shown its fingerprint phrase and
confirms it, and that confirmed phrase is passed back as
`AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint`. `Untrusted` skips the check and is
reserved for V1 flows that can show the member no prompt.

An owner or admin recovers an enrolled member's account with
`AccountRecoveryAdministratorClient::recover_account`, choosing an `AccountRecoveryAction`: reset
the master password, reset two-step login, or both. Resetting the master password opens the member's
user key with the organization's private key and wraps it with the new password, all inside the key
store, so the member's user key never leaves the SDK. For a member who upgraded to a V2 user key
since enrolling, the membership's V2 upgrade token opens the V2 user key from the V1 one, and the
new password wraps the V2 user key.

Owners and Admins keep the organization's account recovery keys current: a member who upgrades to a
V2 user key leaves behind an account recovery key that no longer opens their vault, and only an
Owner or an Admin can replace it.

The account recovery cryptography lives in `bitwarden-organization-crypto`, which is not a client
crate.
