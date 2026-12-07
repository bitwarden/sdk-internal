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

Shared organization types such as `OrganizationUserId` and the membership status and role enums live
in `bitwarden-organizations`.
