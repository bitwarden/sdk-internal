// The request and response models of the organization keys endpoints.

import type { StoredMasterPasswordUnlock } from "../entities";
import { KdfModel, type KdfTypeValue } from "./kdf";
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
 * Both fields are optional, and their absence is meaningful: a request with no
 * `resetPasswordKey` withdraws the member rather than enrolling it, and `masterPasswordHash`
 * carries either a master password hash or a one-time code, and is absent on withdrawal.
 *
 * Enrolling verifies `masterPasswordHash` against the account's stored hash, since enrollment
 * shares the member's user key. The one-time code a member without a master password would send
 * instead is not modelled here, so an account with no stored hash enrolls without the check.
 */
export class ResetPasswordEnrollmentRequest {
  resetPasswordKey?: string | null;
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
 * `OrganizationUserResetPasswordDetailsResponseModel`: what an admin needs to set a member a new
 * master password. The member's account recovery key, the organization's wrapped private key that
 * opens it, and the member's KDF settings and salt.
 *
 * `resetPasswordKey` is `null` for a member who is not enrolled, as the real server returns it.
 */
export class OrganizationUserResetPasswordDetailsResponse {
  object!: "organizationUserResetPasswordDetails";
  organizationUserId!: string;
  kdf!: KdfTypeValue;
  kdfIterations!: number;
  kdfMemory?: number;
  kdfParallelism?: number;
  masterPasswordSalt!: string;
  resetPasswordKey!: string | null;
  encryptedPrivateKey!: string | null;

  static from(
    organizationUserId: string,
    unlock: StoredMasterPasswordUnlock,
    resetPasswordKey: string | undefined,
    encryptedPrivateKey: string | undefined,
  ): OrganizationUserResetPasswordDetailsResponse {
    const kdf = KdfModel.fromKdf(unlock.kdf);

    return {
      object: "organizationUserResetPasswordDetails",
      organizationUserId,
      kdf: kdf.kdfType,
      kdfIterations: kdf.iterations,
      kdfMemory: kdf.memory,
      kdfParallelism: kdf.parallelism,
      masterPasswordSalt: unlock.salt,
      resetPasswordKey: resetPasswordKey ?? null,
      encryptedPrivateKey: encryptedPrivateKey ?? null,
    };
  }
}

/**
 * The body of `PUT /organizations/{orgId}/users/{id}/recover-account`.
 *
 * `newMasterPasswordHash` and `key` are the legacy form of the new password, which the SDK never
 * sends; it sends the unlock and authentication data instead.
 */
export class OrganizationUserResetPasswordRequest {
  resetMasterPassword?: boolean;
  resetTwoFactor?: boolean;
  newMasterPasswordHash?: string | null;
  key?: string | null;
  authenticationData?: MasterPasswordAuthenticationDataModel | null;
  unlockData?: MasterPasswordUnlockDataModel | null;
}
