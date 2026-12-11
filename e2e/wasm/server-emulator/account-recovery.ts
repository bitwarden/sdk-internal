// How the server checks and stores an account recovery key, for every route that enrolls a member.

import type { KeyId } from "@bitwarden/sdk-internal";
import { MemberDecryptionType, PolicyType } from "@bitwarden/sdk-internal";

import type { Database } from "./database";
import type { OrganizationEntity, OrganizationMember, UserEntity } from "./entities";
import type { MockReply } from "./http-mock";
import { enabledPolicyOf, isAccountRecoveryAutoEnrollEnabled } from "./policies";
import { error, HTTP_BAD_REQUEST, HTTP_UNPROCESSABLE_ENTITY } from "./replies";

/** Key ids travel as a lowercase hex encoding of 16 bytes. */
const KEY_ID_PATTERN = /^[0-9a-f]{32}$/;

/** The real server's message for {@link ContainedKeyIdCheck} `notCurrent`. */
export const USER_KEY_NOT_CURRENT =
  "The account recovery key does not contain the current user key.";

/**
 * What the server makes of the id of the user key that a posted account recovery key contains:
 * the id to store, or why the key is refused.
 */
export type ContainedKeyIdCheck =
  | { outcome: "store"; keyId: KeyId | undefined }
  | { outcome: "malformed" }
  | { outcome: "notCurrent" };

/**
 * Compares the id of the user key that a posted account recovery key contains with the id of the
 * user's current user key.
 *
 * The server compares only when both ids are known. A client that sends no id, or an account with
 * no user key id yet, skips the check, and the server then stores no id.
 */
export function checkContainedKeyId(
  user: UserEntity,
  posted: string | null | undefined,
): ContainedKeyIdCheck {
  if (posted === null || posted === undefined) {
    return { outcome: "store", keyId: undefined };
  }
  if (!KEY_ID_PATTERN.test(posted)) {
    return { outcome: "malformed" };
  }
  if (user.userKeyId === undefined) {
    return { outcome: "store", keyId: undefined };
  }
  if (posted !== user.userKeyId) {
    return { outcome: "notCurrent" };
  }

  return { outcome: "store", keyId: user.userKeyId };
}

/**
 * Stores an account recovery key on `member`, with the contained key id the server compared.
 *
 * The new key wraps the member's current user key, so an admin no longer needs the V2 upgrade
 * token to upgrade it.
 */
export function storeAccountRecoveryKey(
  member: OrganizationMember,
  accountRecoveryKey: string,
  containedKeyId: KeyId | undefined,
): void {
  member.accountRecoveryKey = accountRecoveryKey;
  if (containedKeyId === undefined) {
    delete member.accountRecoveryKeyContainedKeyId;
  } else {
    member.accountRecoveryKeyContainedKeyId = containedKeyId;
  }
  delete member.v2UpgradeToken;
}

/**
 * Enrolls `member` into account recovery with `accountRecoveryKey`, or withdraws it when the key is
 * `null`, as the server's `UpdateUserResetPasswordEnrollmentCommand` does for every route that
 * enrolls. Returns the refusal, or `undefined` once the enrollment is stored.
 *
 * The real server's messages (`Organizations/Errors.cs`), so a test reads what a client would.
 */
export function updateResetPasswordEnrollment(
  db: Database,
  organization: OrganizationEntity,
  member: OrganizationMember,
  user: UserEntity,
  accountRecoveryKey: string | null,
  containedKeyId: string | null | undefined,
): MockReply | undefined {
  if (!organization.useResetPassword) {
    return error(HTTP_BAD_REQUEST, "Organization does not allow password reset enrollment.");
  }
  if (enabledPolicyOf(db, organization.organizationId, PolicyType.ResetPassword) === undefined) {
    return error(HTTP_BAD_REQUEST, "Organization does not have the password reset policy enabled.");
  }

  if (accountRecoveryKey === null) {
    if (isAccountRecoveryAutoEnrollEnabled(db, organization.organizationId)) {
      return error(
        HTTP_BAD_REQUEST,
        "Due to an Enterprise policy, you are not allowed to withdraw from account recovery.",
      );
    }

    delete member.accountRecoveryKey;
    delete member.accountRecoveryKeyContainedKeyId;
    delete member.v2UpgradeToken;
    return undefined;
  }

  const checked = checkContainedKeyId(user, containedKeyId);
  if (checked.outcome === "malformed") {
    return error(HTTP_BAD_REQUEST, `malformed key id ${containedKeyId}`);
  }
  if (checked.outcome === "notCurrent") {
    return error(HTTP_UNPROCESSABLE_ENTITY, USER_KEY_NOT_CURRENT);
  }

  storeAccountRecoveryKey(member, accountRecoveryKey, checked.keyId);
  return undefined;
}

/** Whether members of `organization` decrypt with trusted devices after an SSO login. */
export function usesTrustedDeviceEncryption(organization: OrganizationEntity): boolean {
  return (
    organization.sso?.enabled === true &&
    organization.sso.memberDecryptionType === MemberDecryptionType.TrustedDeviceEncryption
  );
}
