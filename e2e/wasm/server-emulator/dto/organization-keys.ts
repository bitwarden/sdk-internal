// The request and response models of the organization keys endpoints.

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

/** `OrganizationPublicKeyResponseModel`. */
export class OrganizationPublicKeyResponse {
  object!: "organizationPublicKey";
  publicKey!: string | null;
}
