// The request and response models of the organization keys endpoints.

import type { KdfTypeValue } from "./kdf";
import type {
  MasterPasswordAuthenticationDataModel,
  MasterPasswordUnlockDataModel,
} from "./master-password";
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
 * shares the member's user key. The server skips this check in an organization that uses trusted
 * device encryption. The one-time code a member without a master password would send instead is not
 * modelled here, so an account with no stored hash also enrolls without the check.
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

/**
 * `OrganizationUserResetPasswordDetailsResponseModel`: what an account recovery administrator
 * recovers an organization member's account with.
 */
export class OrganizationUserResetPasswordDetailsResponse {
  object!: "organizationUserResetPasswordDetails";
  organizationUserId!: string;
  kdf!: KdfTypeValue;
  kdfIterations!: number;
  kdfMemory!: number | null;
  kdfParallelism!: number | null;
  masterPasswordSalt!: string;
  /** The member's account recovery key. */
  resetPasswordKey!: string | null;
  /** The organization's private key, wrapped with the organization key. */
  encryptedPrivateKey!: string | null;
  isMemberOfOtherOrganizations!: boolean;
  /**
   * The membership's V2 upgrade token. Set while `resetPasswordKey` holds the member's V1 user key
   * after the member upgraded to user encryption V2.
   */
  v2UpgradeToken!: V2UpgradeTokenResponse | null;
}

/**
 * The body of `PUT /organizations/{orgId}/users/{id}/recover-account`: the server's
 * `OrganizationUserResetPasswordRequestModel` without the legacy `newMasterPasswordHash` and `key`.
 */
export class OrganizationUserResetPasswordRequest {
  resetMasterPassword!: boolean;
  resetTwoFactor!: boolean;
  authenticationData?: MasterPasswordAuthenticationDataModel | null;
  unlockData?: MasterPasswordUnlockDataModel | null;
}
