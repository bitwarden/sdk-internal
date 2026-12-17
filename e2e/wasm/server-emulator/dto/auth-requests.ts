// Wire models for the auth request routes a member's device calls.

import type { AuthRequestEntity } from "../entities";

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

/** `AuthRequestResponseModel`. */
export class AuthRequestResponse {
  object!: "auth-request";
  id!: string;
  publicKey!: string;
  requestDeviceIdentifier!: string;
  requestDeviceTypeValue!: number;
  requestDeviceType!: string;
  requestIpAddress!: string;
  requestCountryName!: string | null;
  key!: string | null;
  masterPasswordHash!: null;
  creationDate!: string;
  responseDate!: string | null;
  requestApproved!: boolean;
  origin!: string;

  static from(request: AuthRequestEntity): AuthRequestResponse {
    return {
      object: "auth-request",
      id: request.id,
      publicKey: request.publicKey,
      requestDeviceIdentifier: request.requestDeviceIdentifier,
      requestDeviceTypeValue: request.requestDeviceTypeValue,
      requestDeviceType: request.requestDeviceType,
      requestIpAddress: request.requestIpAddress,
      requestCountryName: request.requestCountryName,
      key: request.key,
      masterPasswordHash: null,
      creationDate: request.creationDate,
      responseDate: request.responseDate,
      requestApproved: request.approved ?? false,
      origin: "localhost",
    };
  }
}
