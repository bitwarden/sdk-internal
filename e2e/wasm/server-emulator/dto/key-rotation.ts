// The request and response models of user-key rotation, KDF changes and key ids.

import {
  PublicKeyEncryptionKeyPairRequest,
  SecurityStateRequest,
  SignatureKeyPairRequest,
  WrappedAccountCryptographicStateRequest,
} from "./account-keys";
import { KdfModel, type KdfTypeValue } from "./kdf";
import {
  MasterPasswordAuthenticationDataModel,
  MasterPasswordUnlockDataModel,
} from "./master-password";
import type { OrganizationEntity, TrustedDeviceEntity } from "../entities";
import { V2UpgradeTokenResponse } from "./sync";
import { CipherRequest } from "./vault";

/** The server's numeric `UnlockMethod`. */
export const UnlockMethod = { tde: 0, masterPassword: 1, keyConnector: 2 } as const;
export type UnlockMethodValue = (typeof UnlockMethod)[keyof typeof UnlockMethod];

/** `UnlockMethodRequestModel` — how the rotated user key is wrapped for the primary unlock. */
export class UnlockMethodRequest {
  unlockMethod!: UnlockMethodValue;
  masterPasswordUnlockData?: MasterPasswordUnlockDataModel;
  keyConnectorKeyWrappedUserKey?: string;
}

/** `CommonUnlockDataRequestModel` — the unlock paths a rotation re-wraps for. */
export class CommonUnlockDataRequest {
  emergencyAccessUnlockData!: unknown[] | null;
  organizationAccountRecoveryUnlockData!: OrganizationAccountRecoveryRequest[] | null;
  passkeyUnlockData!: unknown[] | null;
  deviceKeyUnlockData!: OtherDeviceKeysUpdateRequest[] | null;
  v2UpgradeToken?: V2UpgradeTokenResponse;
}

/**
 * `OrganizationUserAccountRecoveryRequestModel` — the account recovery key of one membership.
 *
 * A V1 to V2 rotation sends no `resetPasswordKey`, and an admin upgrades the stored one.
 */
export class OrganizationAccountRecoveryRequest {
  organizationId!: string;
  resetPasswordKey?: string | null;
}

/**
 * `OtherDeviceKeysUpdateRequestModel` — the enrollment of one trusted device, for the new user key.
 *
 * The device's private key is not part of it: it is encrypted with the device key, which a rotation
 * does not change.
 */
export class OtherDeviceKeysUpdateRequest {
  deviceId!: string;
  encryptedPublicKey!: string;
  encryptedUserKey!: string;
}

/** `AccountDataRequestModel` — the vault, re-encrypted under the new user key. */
export class AccountDataRequest {
  ciphers?: (CipherRequest & { id: string })[] | null;
  folders?: { id: string; name: string }[] | null;
  sends?: unknown[] | null;
}

/**
 * `KeyRegenerationRequestModel` — the body of `POST /accounts/key-management/regenerate-keys`.
 */
export class KeyRegenerationRequest {
  userPublicKey!: string;
  userKeyEncryptedUserPrivateKey!: string;
}

/** `RotateUserKeysRequestModel` — the body of `POST /accounts/key-management/rotate-user-keys`. */
export class RotateUserKeysRequest {
  wrappedAccountCryptographicState!: WrappedAccountCryptographicStateRequest;
  unlockData!: CommonUnlockDataRequest;
  accountData!: AccountDataRequest;
  unlockMethodData!: UnlockMethodRequest;
  newUserKeyId?: string;
}

/** `AccountKeysRequestModel` — a V1 account omits the signature key pair and security state. */
export class AccountKeysRequest {
  publicKeyEncryptionKeyPair!: PublicKeyEncryptionKeyPairRequest;
  signatureKeyPair?: SignatureKeyPairRequest | null;
  securityState?: SecurityStateRequest | null;
}

/** `MasterPasswordUnlockAndAuthenticationDataModel` — the new password, KDF fields flattened. */
export class MasterPasswordUnlockAndAuthenticationDataModel {
  kdfType!: KdfTypeValue;
  kdfIterations!: number;
  kdfMemory?: number | null;
  kdfParallelism?: number | null;
  masterKeyAuthenticationHash!: string;
  masterKeyEncryptedUserKey!: string;
  masterPasswordHint?: string | null;
  masterPasswordSalt!: string;
  containedKeyId?: string | null;

  /** The KDF the new password is derived with. */
  static kdfOf(posted: MasterPasswordUnlockAndAuthenticationDataModel): KdfModel {
    return {
      kdfType: posted.kdfType,
      iterations: posted.kdfIterations,
      memory: posted.kdfMemory ?? undefined,
      parallelism: posted.kdfParallelism ?? undefined,
    };
  }
}

/** `UnlockDataRequestModel` — {@link CommonUnlockDataRequest} plus the new master password. */
export class UnlockDataRequest extends CommonUnlockDataRequest {
  masterPasswordUnlockData!: MasterPasswordUnlockAndAuthenticationDataModel;
}

/**
 * `RotateUserAccountKeysAndDataRequestModel` — the body of
 * `POST /accounts/key-management/rotate-user-account-keys`, a rotation bundled with a password
 * change.
 */
export class RotateUserAccountKeysAndDataRequest {
  oldMasterKeyAuthenticationHash!: string;
  accountUnlockData!: UnlockDataRequest;
  accountKeys!: AccountKeysRequest;
  accountData!: AccountDataRequest;
  newUserKeyId?: string | null;
}

/**
 * `KeyRotationDataResponseModel` — everything a rotation has to re-wrap the new user key for.
 *
 * Every array is required: `key_rotation/sync.rs` maps an absent one to `SyncError::Data`, so an
 * omitted field fails the rotation rather than reading as "none".
 */
export class KeyRotationDataResponse {
  organizationPasswordResetKeyData!: OrganizationPasswordResetKeyDataResponse[];
  emergencyAccessKeyData!: unknown[];
  trustedDeviceKeyData!: TrustedDeviceKeyDataResponse[];
  passkeyKeyData!: unknown[];

  /** An account with no organizations, grantees, trusted devices or passkeys. */
  static empty(): KeyRotationDataResponse {
    return {
      organizationPasswordResetKeyData: [],
      emergencyAccessKeyData: [],
      trustedDeviceKeyData: [],
      passkeyKeyData: [],
    };
  }

  /** An account enrolled in account recovery in `organizations`, with these trusted devices. */
  static forAccount(
    organizations: OrganizationEntity[],
    trustedDevices: TrustedDeviceEntity[],
  ): KeyRotationDataResponse {
    return {
      ...KeyRotationDataResponse.empty(),
      trustedDeviceKeyData: trustedDevices.map((device) => ({
        object: "trustedDeviceKeyData" as const,
        id: device.id,
        encryptedPublicKey: String(device.encryptedPublicKey),
        encryptedUserKey: String(device.encryptedUserKey),
      })),
      organizationPasswordResetKeyData: organizations.flatMap((organization) =>
        organization.publicKey === undefined
          ? []
          : [
              {
                object: "organizationPasswordResetKeyData" as const,
                organizationId: organization.organizationId,
                organizationName: organization.name,
                organizationPublicKey: organization.publicKey,
              },
            ],
      ),
    };
  }
}

/** `OrganizationPasswordResetKeyDataResponseModel` — an organization the account is enrolled in. */
export class OrganizationPasswordResetKeyDataResponse {
  object!: "organizationPasswordResetKeyData";
  organizationId!: string;
  organizationName!: string;
  organizationPublicKey!: string;
}

/** `TrustedDeviceKeyDataResponseModel` — a trusted device of the account. */
export class TrustedDeviceKeyDataResponse {
  object!: "trustedDeviceKeyData";
  id!: string;
  encryptedPublicKey!: string;
  encryptedUserKey!: string;
}

/** The body of `POST /accounts/key-management/user-key-id`. */
export class UserKeyIdRequest {
  userKeyId!: string;
}

export class ChangeKdfRequest {
  /** Proof of possession, hashed under the *old* KDF. */
  masterPasswordHash!: string;
  authenticationData!: MasterPasswordAuthenticationDataModel;
  unlockData!: MasterPasswordUnlockDataModel;
}
