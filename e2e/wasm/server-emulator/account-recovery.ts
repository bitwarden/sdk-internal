// How the server checks and stores an account recovery key, for every route that enrolls a member.

import type { KeyId } from "@bitwarden/sdk-internal";

import type { OrganizationMember, UserEntity } from "./entities";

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
