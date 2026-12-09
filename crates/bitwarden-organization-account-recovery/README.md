# Bitwarden Organization Account Recovery

Operations for an organization's account recovery, split into two clients reached from the password
manager client:

- `AccountRecoveryMemberClient`, via `account_recovery_member()`, for the signed-in member's own
  enrollment.
- `AccountRecoveryAdministratorClient`, via `account_recovery_administrator()`, for operations an
  account recovery administrator runs on the account recovery keys of the organization's members.

Members enroll themselves into their organization's account recovery. Enrolling hands the
organization a copy of the member's user key, encapsulated to the organization's public key, so the
member must trust that key before it is used: the member is shown its fingerprint phrase and
confirms it, and that confirmed phrase is passed back as
`AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint`. `Untrusted` skips the check and is
reserved for V1 flows that can show the member no prompt.

Owners and Admins keep the organization's account recovery keys current: a member who upgrades to a
V2 user key leaves behind an account recovery key that no longer opens their vault, and only an
Owner or an Admin can replace it.

The account recovery cryptography lives in `bitwarden-organization-crypto`, which is not a client
crate.
