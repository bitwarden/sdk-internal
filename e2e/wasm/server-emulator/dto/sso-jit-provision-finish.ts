// The request models of `POST /sso-jit-provision-finish/*`, which register the keys of an account
// that SSO provisioned without any.

import type { DeviceKeysRequest } from "./devices";
import type { AccountKeysRequest } from "./key-rotation";
import type {
  MasterPasswordAuthenticationDataModel,
  MasterPasswordUnlockDataModel,
} from "./master-password";

/** `SsoJitProvisionFinishPasswordRequestModel`. */
export class SsoJitProvisionFinishPasswordRequest {
  masterPasswordAuthentication!: MasterPasswordAuthenticationDataModel;
  masterPasswordUnlock!: MasterPasswordUnlockDataModel;
  accountKeys?: AccountKeysRequest | null;
  masterPasswordHint?: string | null;
  /** The SSO identifier of the organization that provisioned the account. */
  orgIdentifier!: string;
  /** Whether the server moves the invited membership on to Accepted. */
  acceptOrganizationInvite!: boolean;
}

/** `KeysRequestModel`. A V2 account sends {@link accountKeys} and the id of its user key. */
export class KeysRequest {
  publicKey!: string;
  encryptedPrivateKey!: string;
  accountKeys?: AccountKeysRequest | null;
  userKeyId?: string | null;
}

/** `SsoJitProvisionFinishTrustedDeviceRequestModel`. */
export class SsoJitProvisionFinishTrustedDeviceRequest {
  keys!: KeysRequest;
  organizationId!: string;
  /** Required when {@link acceptOrganizationInvite} is set, since accepting enrolls the account. */
  accountRecoveryKey?: string | null;
  /** The keys that make the device the request came from trusted. */
  deviceKeys?: DeviceKeysRequest | null;
  acceptOrganizationInvite!: boolean;
}
