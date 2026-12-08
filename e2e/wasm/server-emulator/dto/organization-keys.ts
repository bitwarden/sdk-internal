// The request and response models of the organization keys endpoints.

import type { V2UpgradeTokenResponse } from "./sync";

/** The body of `POST /organizations/{orgId}/keys/organization-key-id`. */
export class OrganizationKeyIdRequest {
  organizationKeyId!: string;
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
