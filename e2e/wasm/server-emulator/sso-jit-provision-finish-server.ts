// An in-memory model of the api server's SSO JIT provisioning routes.
//
// An SSO login provisions an account the first time a member logs in, with no keys and an invited
// membership in the organization. The member's client then generates the account's keys and
// registers them here, for the unlock method the organization uses:
//
//   SSO login ──► account, no keys ──┬──► password       ──► master password unlock
//   (provisioned, member Invited)    └──► trusted-device ──► device unlock, enrolled in account recovery
//
// Either route can also move the membership on to Accepted. Only V2 accounts are modelled, since a
// new registration always creates one.

import { OrganizationUserStatusType } from "@bitwarden/sdk-internal";

import { updateResetPasswordEnrollment, usesTrustedDeviceEncryption } from "./account-recovery";
import { authenticatedRoute } from "./authentication";
import type { Database } from "./database";
import type { AccountKeysRequest } from "./dto/key-rotation";
import { MasterPasswordUnlockDataModel } from "./dto/master-password";
import type {
  SsoJitProvisionFinishPasswordRequest,
  SsoJitProvisionFinishTrustedDeviceRequest,
} from "./dto/sso-jit-provision-finish";
import type { OrganizationMember, SessionEntity, UserEntity } from "./entities";
import type { MockReply, Routes } from "./http-mock";
import { error, HTTP_BAD_REQUEST, HTTP_NOT_FOUND } from "./replies";

import {
  asEncString,
  asKeyId,
  asSignedPublicKey,
  asSignedSecurityState,
} from "../tests/type-assertion-helpers";

export class SsoJitProvisionFinishServer {
  constructor(private readonly db: Database) {}

  routes(): Routes {
    return {
      "POST /sso-jit-provision-finish/password": authenticatedRoute(this.db, (user, request) =>
        this.finishPassword(user, request.json<SsoJitProvisionFinishPasswordRequest>()),
      ),
      "POST /sso-jit-provision-finish/trusted-device": authenticatedRoute(
        this.db,
        (user, request, session) =>
          this.finishTrustedDevice(
            user,
            session,
            request.json<SsoJitProvisionFinishTrustedDeviceRequest>(),
          ),
      ),
    };
  }

  /**
   * Registers the account's keys and master password, as `FinishSsoJitProvisionMasterPasswordCommand`
   * does. The client enrolls into account recovery in a request of its own.
   */
  private finishPassword(
    user: UserEntity,
    posted: SsoJitProvisionFinishPasswordRequest,
  ): MockReply {
    if (user.masterPasswordUnlock !== null) {
      return error(HTTP_BAD_REQUEST, "User already has a master password set.");
    }
    if (user.publicKey !== null) {
      return error(HTTP_BAD_REQUEST, "User account keys are already initialized.");
    }
    if (posted.accountKeys === null || posted.accountKeys === undefined) {
      return error(HTTP_BAD_REQUEST, "Account keys are required.");
    }

    const [organization] = this.db.organizations.filter(
      (candidate) => candidate.sso?.identifier === posted.orgIdentifier,
    );
    if (organization === undefined) {
      return error(HTTP_BAD_REQUEST, "Organization SSO identifier is invalid.");
    }
    const member = this.memberOf(organization.members, user);
    if (member === undefined) {
      return error(HTTP_BAD_REQUEST, "User not found within organization.");
    }

    const refused = storeV2AccountKeys(user, posted.accountKeys);
    if (refused !== undefined) {
      return refused;
    }
    user.masterPasswordUnlock = MasterPasswordUnlockDataModel.toStored(posted.masterPasswordUnlock);
    user.kdf = user.masterPasswordUnlock.kdf;
    user.masterPasswordAuthenticationHash =
      posted.masterPasswordAuthentication.masterPasswordAuthenticationHash;
    // The master password unlock data names the user key it wraps, which is the account's key id.
    const containedKeyId = posted.masterPasswordUnlock.containedKeyId;
    if (containedKeyId !== undefined && containedKeyId !== null) {
      user.userKeyId = asKeyId(containedKeyId);
    }
    this.db.revisions.next();

    if (posted.acceptOrganizationInvite) {
      accept(member);
    }

    return {};
  }

  /**
   * Registers the account's keys, trusts the device the request came from, and enrolls the account
   * into account recovery, as `FinishSsoJitProvisionTrustedDeviceCommand` does.
   *
   * The request's own checks run before the first write. The enrollment runs after the keys are
   * stored, as on the server, so it compares the account recovery key against the user key id this
   * request registered, and a refused enrollment leaves the keys stored.
   */
  private finishTrustedDevice(
    user: UserEntity,
    session: SessionEntity,
    posted: SsoJitProvisionFinishTrustedDeviceRequest,
  ): MockReply {
    if (user.publicKey !== null) {
      return error(HTTP_BAD_REQUEST, "User has existing keypair");
    }

    const organization = this.db.organizations.get(posted.organizationId);
    if (organization === undefined || !usesTrustedDeviceEncryption(organization)) {
      return error(HTTP_BAD_REQUEST, "Organization does not use trusted device encryption.");
    }
    const member = this.memberOf(organization.members, user);
    if (member === undefined) {
      return error(HTTP_BAD_REQUEST, "User not found within organization.");
    }

    const accountRecoveryKey = posted.accountRecoveryKey?.trim() ?? "";
    if (posted.acceptOrganizationInvite && accountRecoveryKey === "") {
      return error(
        HTTP_BAD_REQUEST,
        "A reset password key is required to accept the organization invite.",
      );
    }

    const [device] = this.db.devices.filter(
      (candidate) =>
        candidate.userId === user.userId && candidate.identifier === session.deviceIdentifier,
    );
    if (posted.deviceKeys !== null && posted.deviceKeys !== undefined && device === undefined) {
      return error(HTTP_NOT_FOUND, `no device ${session.deviceIdentifier}`);
    }

    const accountKeys = posted.keys.accountKeys;
    if (accountKeys === null || accountKeys === undefined) {
      return error(HTTP_BAD_REQUEST, "only V2 account keys are modelled");
    }
    const refused = storeV2AccountKeys(user, accountKeys);
    if (refused !== undefined) {
      return refused;
    }
    const userKeyId = posted.keys.userKeyId;
    if (userKeyId !== undefined && userKeyId !== null) {
      user.userKeyId = asKeyId(userKeyId);
    }

    if (posted.deviceKeys !== null && posted.deviceKeys !== undefined) {
      device!.encryptedUserKey = posted.deviceKeys.encryptedUserKey;
      device!.encryptedPublicKey = posted.deviceKeys.encryptedPublicKey;
      device!.encryptedPrivateKey = posted.deviceKeys.encryptedPrivateKey;
    }
    this.db.revisions.next();

    if (!posted.acceptOrganizationInvite) {
      return {};
    }

    const enrollmentRefused = updateResetPasswordEnrollment(
      this.db,
      organization,
      member,
      user,
      posted.accountRecoveryKey!,
      userKeyId,
    );
    if (enrollmentRefused !== undefined) {
      return enrollmentRefused;
    }
    accept(member);

    return {};
  }

  private memberOf(
    members: OrganizationMember[],
    user: UserEntity,
  ): OrganizationMember | undefined {
    return members.find((candidate) => candidate.userId === user.userId);
  }
}

/** Moves an invited membership on to Accepted. An admin still has to confirm it. */
function accept(member: OrganizationMember): void {
  if (member.status === OrganizationUserStatusType.Invited) {
    member.status = OrganizationUserStatusType.Accepted;
  }
}

/** Stores a V2 account's keys on `user`, or the refusal when `posted` does not carry V2 keys. */
function storeV2AccountKeys(user: UserEntity, posted: AccountKeysRequest): MockReply | undefined {
  const { publicKeyEncryptionKeyPair: pair, signatureKeyPair, securityState } = posted;
  if (
    signatureKeyPair === null ||
    signatureKeyPair === undefined ||
    securityState === null ||
    securityState === undefined ||
    pair.signedPublicKey === undefined
  ) {
    return error(HTTP_BAD_REQUEST, "Account keys are only supported for V2 encryption.");
  }

  user.accountCryptographicState = {
    V2: {
      private_key: asEncString(pair.wrappedPrivateKey),
      signing_key: asEncString(signatureKeyPair.wrappedSigningKey),
      security_state: asSignedSecurityState(securityState.securityState),
      signed_public_key: asSignedPublicKey(pair.signedPublicKey),
    },
  };
  user.publicKey = pair.publicKey;
  user.verifyingKey = signatureKeyPair.verifyingKey;
  user.securityVersion = securityState.securityVersion;

  return undefined;
}
