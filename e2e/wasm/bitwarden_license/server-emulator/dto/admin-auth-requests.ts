// Wire models for the routes an organization's admins answer auth requests with.

import type { AuthRequestEntity } from "../../../server-emulator/entities";

/** `AdminAuthRequestUpdateRequestModel`: an admin's answer to one request. */
export class AdminAuthRequestUpdateRequest {
  /** The member's user key, encapsulated to the device's public key. Absent on a denial. */
  encryptedUserKey!: string | null;
  requestApproved!: boolean;
}

/** `PendingOrganizationAuthRequestResponseModel`. */
export class PendingOrganizationAuthRequestResponse {
  object!: "pending-org-auth-request";
  id!: string;
  userId!: string;
  organizationUserId!: string;
  email!: string;
  publicKey!: string;
  requestDeviceIdentifier!: string;
  requestDeviceType!: string;
  requestIpAddress!: string;
  requestCountryName!: string | null;
  creationDate!: string;

  static from(
    request: AuthRequestEntity,
    email: string,
    organizationUserId: string,
  ): PendingOrganizationAuthRequestResponse {
    return {
      object: "pending-org-auth-request",
      id: request.id,
      userId: request.userId,
      organizationUserId,
      email,
      publicKey: request.publicKey,
      requestDeviceIdentifier: request.requestDeviceIdentifier,
      requestDeviceType: request.requestDeviceType,
      requestIpAddress: request.requestIpAddress,
      requestCountryName: request.requestCountryName,
      creationDate: request.creationDate,
    };
  }
}
