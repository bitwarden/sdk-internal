// The request and response models of the organization keys endpoints.

import type { V2UpgradeTokenResponse } from "./sync";

/** The body of `POST /organizations/{orgId}/keys/organization-key-id`. */
export class OrganizationKeyIdRequest {
  organizationKeyId!: string;
}

/**
 * The body of `PUT /organizations/{orgId}/users/{userId}/reset-password-enrollment`.
 *
 * Every field is optional, and absence is meaningful: a request with no `resetPasswordKey`
 * withdraws the member rather than enrolling it, `masterPasswordHash` carries either a master
 * password hash or a one-time code and is absent on withdrawal, and a request with no
 * `resetPasswordKeyContainedKeyId` skips the server's check of which user key the key contains.
 *
 * Enrolling verifies `masterPasswordHash` against the account's stored hash, since enrollment
 * shares the member's user key. The one-time code a member without a master password would send
 * instead is not modelled here, so an account with no stored hash enrolls without the check.
 */
export class ResetPasswordEnrollmentRequest {
  resetPasswordKey?: string | null;
  /** The id of the user key that `resetPasswordKey` contains. */
  resetPasswordKeyContainedKeyId?: string | null;
  masterPasswordHash?: string | null;
}

/** `OrganizationPrivateKeyResponseModel`: the private key wrapped by the organization key. */
export class OrganizationPrivateKeyResponse {
  object!: "organizationPrivateKey";
  privateKey!: string | null;
}

/** `OrganizationUserPendingV2UpgradeResponseModel`: a membership pending an admin upgrade. */
export class OrganizationUserPendingV2UpgradeResponse {
  object!: "organizationUserPendingV2Upgrade";
  organizationUserId!: string;
  /** The member's current user key id, which the admin posts back. */
  userKeyId!: string;
  accountRecoveryKey!: string;
  v2UpgradeToken!: V2UpgradeTokenResponse;
}

/** `OrganizationUserV2UpgradeRequestModel`. Without `accountRecoveryKey`, it unenrolls the member. */
export class OrganizationUserV2UpgradeRequest {
  organizationUserId!: string;
  userKeyId!: string;
  accountRecoveryKey?: string | null;
}

/** The body of `POST /organizations/{orgId}/users/keys/v2-upgrades`. */
export class OrganizationUserV2UpgradesRequest {
  upgrades!: OrganizationUserV2UpgradeRequest[];
}

/** `OrganizationPublicKeyResponseModel`. */
export class OrganizationPublicKeyResponse {
  object!: "organizationPublicKey";
  publicKey!: string | null;
}
