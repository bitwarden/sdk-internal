# Bitwarden Member Administration

Operations for administering an organization's members, such as inviting staged members and
re-sending invitations. Exposes `OrganizationUsersManagementClient`, reached from the password
manager client via `organization_users_management()`.

Admins also keep the organization's account recovery keys current: a member who upgrades to a V2
user key leaves behind an account recovery key that no longer opens their vault, and only an admin
can replace it.

Members, in turn, enroll themselves into their organization's account recovery through this same
client. Enrolling hands the organization a copy of the member's user key, encapsulated to the
organization's public key, so the member must trust that key before it is used: the member is shown
its fingerprint phrase and confirms it, and that confirmed phrase is passed back as
`AccountRecoveryEnrollmentTrust::ManuallyTrustedFingerprint`. `Untrusted` skips the check and is
reserved for V1 flows that can show the member no prompt.

An owner or admin recovers an enrolled member's account with `recover_account`, choosing an
`AccountRecoveryAction`: reset the master password, reset two-step login, or both. Resetting the
master password opens the member's user key with the organization's private key and wraps it with
the new password, all inside the key store, so the member's user key never leaves the SDK.

Shared organization types such as `OrganizationUserId` and the membership status and role enums live
in `bitwarden-organizations`.
