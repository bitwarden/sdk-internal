// Wire models for the admin auth request routes.

import type { AdminAuthRequestEntity } from "../admin-auth-request-server";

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
    request: AdminAuthRequestEntity,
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

/** `AuthRequestType.AdminApproval`, the only type the admin request route accepts. */
export const AUTH_REQUEST_TYPE_ADMIN_APPROVAL = 2;

/** `AuthRequestCreateRequestModel`. */
export class AuthRequestCreateRequest {
  email!: string;
  /** The requesting device's public key: base64, SPKI DER. */
  publicKey!: string;
  deviceIdentifier!: string;
  accessCode!: string;
  /** `AuthRequestType`, as its number. */
  type!: number;
}

/** `AuthRequestResponseModel`, for a request that no one has answered yet. */
export class AuthRequestResponse {
  object!: "auth-request";
  id!: string;
  publicKey!: string;
  requestDeviceIdentifier!: string;
  requestDeviceTypeValue!: number;
  requestDeviceType!: string;
  requestIpAddress!: string;
  requestCountryName!: string | null;
  key!: null;
  masterPasswordHash!: null;
  creationDate!: string;
  responseDate!: null;
  requestApproved!: false;
  origin!: string;

  static from(request: AdminAuthRequestEntity): AuthRequestResponse {
    return {
      object: "auth-request",
      id: request.id,
      publicKey: request.publicKey,
      requestDeviceIdentifier: request.requestDeviceIdentifier,
      requestDeviceTypeValue: request.requestDeviceTypeValue,
      requestDeviceType: request.requestDeviceType,
      requestIpAddress: request.requestIpAddress,
      requestCountryName: request.requestCountryName,
      key: null,
      masterPasswordHash: null,
      creationDate: request.creationDate,
      responseDate: null,
      requestApproved: false,
      origin: "localhost",
    };
  }
}
