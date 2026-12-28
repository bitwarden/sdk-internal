// An in-memory model of the Bitwarden's api server

import type { Cipher, Folder } from "@bitwarden/sdk-internal";
import {
  OrganizationUserStatusType,
  OrganizationUserType,
  PolicyType,
} from "@bitwarden/sdk-internal";

import { AttachmentStorage } from "./attachment-storage";
import type { MockReply, Routes } from "./http-mock";

import {
  asEncString,
  asKeyId,
  asSignedPublicKey,
  asSignedSecurityState,
  asString,
  asUnsignedSharedKey,
} from "../tests/type-assertion-helpers";

import {
  checkContainedKeyId,
  storeAccountRecoveryKey,
  USER_KEY_NOT_CURRENT,
} from "./account-recovery";
import { authenticatedRoute } from "./authentication";

/**
 * The floor the server puts under PBKDF2, which is stricter than the SDK's own.
 *
 * An account seeded with fewer iterations predates the rule, as a real one can; the rule only
 * applies to a KDF a client asks to change *to*.
 */
const PBKDF2_MIN_ITERATIONS = 600_000;

/** Key ids travel as a lowercase hex encoding of 16 bytes. */
const KEY_ID_PATTERN = /^[0-9a-f]{32}$/;
import { Database } from "./database";
import { deviceOf, trustedDevicesOf } from "./devices";
import { DeviceKeysRequest, DeviceResponse } from "./dto/devices";
import { KdfModel, KdfType } from "./dto/kdf";
import {
  type AccountDataRequest,
  KeyRegenerationRequest,
  KeyRotationDataResponse,
  MasterPasswordUnlockAndAuthenticationDataModel,
  RotateUserAccountKeysAndDataRequest,
  RotateUserKeysRequest,
  UnlockMethod,
  UserKeyIdRequest,
  type ChangeKdfRequest,
  type OrganizationAccountRecoveryRequest,
  type OtherDeviceKeysUpdateRequest,
} from "./dto/key-rotation";
import { MasterPasswordUnlockDataModel } from "./dto/master-password";
import { ListResponse } from "./dto/common";
import type {
  OrganizationKeyIdRequest,
  OrganizationUserPendingV2UpgradeResponse,
  OrganizationUserResetPasswordDetailsResponse,
  OrganizationUserResetPasswordRequest,
  OrganizationUserV2UpgradesRequest,
  ResetPasswordEnrollmentRequest,
} from "./dto/organization-keys";
import {
  KeysResponse,
  ProfileOrganizationResponse,
  SyncResponse,
  type V2UpgradeTokenResponse,
} from "./dto/sync";
import {
  type CipherCreateRequest,
  CipherRequest,
  CipherResponse,
  FolderRequest,
  FolderResponse,
} from "./dto/vault";
import type {
  CipherEntity,
  ConfirmedMember,
  FolderEntity,
  OrganizationEntity,
  OrganizationMember,
  PolicyEntity,
  TrustedDeviceEntity,
  UserEntity,
} from "./entities";
import { enabledPolicyOf, isAccountRecoveryAutoEnrollEnabled } from "./policies";
import {
  error,
  HTTP_BAD_REQUEST,
  HTTP_CONFLICT,
  HTTP_FORBIDDEN,
  HTTP_NOT_FOUND,
  HTTP_UNPROCESSABLE_ENTITY,
} from "./replies";

/** The items a rotation re-encrypts, each paired with what is stored for it. */
interface ResolvedAccountData {
  ciphers: { posted: CipherRequest & { id: string }; stored: CipherEntity }[];
  folders: { posted: { id: string; name: string }; stored: FolderEntity }[];
}

/** A trusted device, paired with the enrollment a rotation posted for it. */
interface ResolvedTrustedDevice {
  posted: OtherDeviceKeysUpdateRequest;
  stored: TrustedDeviceEntity;
}

export class ApiServer {
  constructor(readonly db: Database) {}

  routes(): Routes {
    return {
      "GET /sync": authenticatedRoute(this.db, (user) => ({
        json: SyncResponse.forUser(
          user,
          this.vaultFor(user),
          this.organizationsFor(user),
          this.policiesFor(user),
        ),
      })),
      "GET /accounts/keys": authenticatedRoute(this.db, (user) => ({
        json: KeysResponse.fromUser(user),
      })),

      "POST /accounts/kdf": authenticatedRoute(this.db, (user, request) =>
        this.changeKdf(user, request.json<ChangeKdfRequest>()),
      ),

      "POST /accounts/key-management/user-key-id": authenticatedRoute(this.db, (user, request) =>
        this.recordUserKeyId(user, request.json<UserKeyIdRequest>()),
      ),

      "POST /accounts/key-management/regenerate-keys": authenticatedRoute(
        this.db,
        (user, request) => this.regenerateKeys(user, request.json<KeyRegenerationRequest>()),
      ),

      "GET /accounts/key-management/key-rotation-data": authenticatedRoute(this.db, (user) => ({
        json: KeyRotationDataResponse.forAccount(
          this.enrolledOrganizations(user),
          trustedDevicesOf(this.db, user),
        ),
      })),

      "POST /accounts/key-management/rotate-user-keys": authenticatedRoute(
        this.db,
        (user, request) => this.rotateUserKeys(user, request.json<RotateUserKeysRequest>()),
      ),

      "POST /organizations/:orgId/keys/organization-key-id": authenticatedRoute(
        this.db,
        (user, request) =>
          this.recordOrganizationKeyId(
            user,
            request.params.orgId,
            request.json<OrganizationKeyIdRequest>(),
          ),
      ),

      "PUT /organizations/:orgId/users/:userId/reset-password-enrollment": authenticatedRoute(
        this.db,
        (user, request) =>
          this.setResetPasswordEnrollment(
            user,
            request.params.orgId,
            request.params.userId,
            request.json<ResetPasswordEnrollmentRequest>(),
          ),
      ),

      "GET /organizations/:orgId/users/keys/pending-v2-upgrades": authenticatedRoute(
        this.db,
        (user, request) => this.pendingV2Upgrades(user, request.params.orgId),
      ),
      "POST /organizations/:orgId/users/keys/v2-upgrades": authenticatedRoute(
        this.db,
        (user, request) =>
          this.applyV2Upgrades(
            user,
            request.params.orgId,
            request.json<OrganizationUserV2UpgradesRequest>(),
          ),
      ),
      "GET /organizations/:orgId/users/:id/reset-password-details": authenticatedRoute(
        this.db,
        (user, request) => this.resetPasswordDetails(user, request.params.orgId, request.params.id),
      ),
      "PUT /organizations/:orgId/users/:id/recover-account": authenticatedRoute(
        this.db,
        (user, request) =>
          this.recoverAccount(
            user,
            request.params.orgId,
            request.params.id,
            request.json<OrganizationUserResetPasswordRequest>(),
          ),
      ),

      "POST /accounts/key-management/rotate-user-account-keys": authenticatedRoute(
        this.db,
        (user, request) =>
          this.passwordChangeAndRotateUserKeys(
            user,
            request.json<RotateUserAccountKeysAndDataRequest>(),
          ),
      ),

      "GET /devices/identifier/:identifier": authenticatedRoute(this.db, (user, request) =>
        this.getDeviceByIdentifier(user, request.params.identifier),
      ),
      "PUT /devices/:identifier/keys": authenticatedRoute(this.db, (user, request) =>
        this.putDeviceKeys(user, request.params.identifier, request.json<DeviceKeysRequest>()),
      ),

      "POST /ciphers": authenticatedRoute(this.db, (user, request) =>
        this.createCipher(user, request.json<CipherRequest>(), []),
      ),
      // A create into collections posts a different body: the cipher nested under the ids.
      "POST /ciphers/create": authenticatedRoute(this.db, (user, request) => {
        const posted = request.json<CipherCreateRequest>();
        return this.createCipher(user, posted.cipher, posted.collectionIds ?? []);
      }),
      "PUT /ciphers/:id": authenticatedRoute(this.db, (user, request) =>
        this.updateCipher(user, request.params.id, request.json<CipherRequest>()),
      ),
      "DELETE /ciphers/:id": authenticatedRoute(this.db, (user, request) =>
        this.deleteCipher(user, request.params.id),
      ),
      "PUT /ciphers/:id/delete": authenticatedRoute(this.db, (user, request) =>
        this.restamp(user, request.params.id, this.db.revisions.next()),
      ),
      "PUT /ciphers/:id/restore": authenticatedRoute(this.db, (user, request) =>
        this.restamp(user, request.params.id, null),
      ),
      "GET /ciphers/:id/attachment/:attachmentId": authenticatedRoute(this.db, (user, request) =>
        this.attachmentData(user, request.params.id, request.params.attachmentId),
      ),

      "POST /folders": authenticatedRoute(this.db, (user, request) =>
        this.createFolder(user, request.json<FolderRequest>()),
      ),
      "PUT /folders/:id": authenticatedRoute(this.db, (user, request) =>
        this.updateFolder(user, request.params.id, request.json<FolderRequest>()),
      ),
    };
  }

  /** The whole database, for byte-stability checks and debugging. */
  dump(): unknown {
    return {
      users: this.db.users.all(),
      organizations: this.db.organizations.all(),
      ciphers: this.db.ciphers.all(),
      folders: this.db.folders.all(),
    };
  }

  /**
   * The vault `user` can reach: their own items, plus the ciphers of every organization they are a
   * member of. Folders are personal, so only their own.
   */
  vaultFor(user: UserEntity): { ciphers: Cipher[]; folders: Folder[] } {
    return {
      ciphers: this.db.ciphers
        .filter((entity) => this.canReach(user, entity))
        .map((entity) => entity.cipher),
      folders: this.db.folders
        .filter((entity) => entity.userId === user.userId)
        .map((entity) => entity.folder),
    };
  }

  /**
   * The organizations `user` is a confirmed member of, each with the organization key sealed to
   * them. An accepted member holds no key yet, so it is left out.
   *
   * Two seeding styles reach the same place: a vector may record the sealed keys on the account
   * itself, or {@link ServerEmulator.seedOrganization} may record a membership row. A membership
   * row wins, since it is the organization's own record of what it sealed.
   */
  private organizationsFor(user: UserEntity): ProfileOrganizationResponse[] {
    const organizations = new Map(
      Object.entries(user.organizationKeys).map(([id, key]) => [
        id,
        ProfileOrganizationResponse.fromSealedKey(id, key),
      ]),
    );

    for (const organization of this.db.organizations.all()) {
      const member = organization.members.find(
        (candidate): candidate is ConfirmedMember =>
          candidate.userId === user.userId &&
          candidate.status === OrganizationUserStatusType.Confirmed &&
          candidate.organizationKeySealedToMember !== null,
      );
      if (member === undefined) {
        continue;
      }

      organizations.set(
        organization.organizationId,
        ProfileOrganizationResponse.fromMembership(organization, member),
      );
    }

    return [...organizations.values()];
  }

  /** The policies of the organizations `user` is a confirmed member of. */
  private policiesFor(user: UserEntity): PolicyEntity[] {
    return this.db.policies.filter((policy) => this.isMember(user, policy.organizationId));
  }

  /** Whether `user` owns the cipher or is a member of the organization that does. */
  private canReach(user: UserEntity, entity: CipherEntity): boolean {
    if (entity.userId !== null) {
      return entity.userId === user.userId;
    }

    const organization =
      entity.organizationId === null ? undefined : this.db.organizations.get(entity.organizationId);

    return organization !== undefined && this.isMember(user, organization.organizationId);
  }

  /** A cipher `user` can reach, or `undefined` — which a handler answers 404 for. */
  private reachableCipher(user: UserEntity, id: string): CipherEntity | undefined {
    const entity = this.db.ciphers.get(id);

    return entity !== undefined && this.canReach(user, entity) ? entity : undefined;
  }

  private changeKdf(user: UserEntity, posted: ChangeKdfRequest): MockReply {
    if (posted.masterPasswordHash === "") {
      return error(HTTP_BAD_REQUEST, "master password hash required");
    }

    // Proof of possession: the posted hash is under the old KDF, as is the stored one until the
    // assignment below. Accounts seeded without a hash skip the check.
    if (
      user.masterPasswordAuthenticationHash !== null &&
      posted.masterPasswordHash !== user.masterPasswordAuthenticationHash
    ) {
      return error(HTTP_BAD_REQUEST, "invalid master password hash");
    }

    if (user.masterPasswordUnlock === null) {
      return error(HTTP_BAD_REQUEST, "account has no master password");
    }

    const { kdf } = posted.unlockData;
    if (kdf.kdfType === KdfType.pbkdf2Sha256 && kdf.iterations < PBKDF2_MIN_ITERATIONS) {
      return error(HTTP_BAD_REQUEST, `pbkdf2 iterations must be at least ${PBKDF2_MIN_ITERATIONS}`);
    }

    user.masterPasswordUnlock = MasterPasswordUnlockDataModel.toStored(posted.unlockData);
    user.kdf = user.masterPasswordUnlock.kdf;
    user.masterPasswordAuthenticationHash =
      posted.authenticationData.masterPasswordAuthenticationHash;
    this.db.revisions.next();
    return {};
  }

  /**
   * Replaces a V1 account's public key encryption key pair.
   *
   * Only V1 accounts regenerate: a V2 account's public key is bound into its signed security
   * state, so it cannot be swapped out on its own.
   */
  private regenerateKeys(user: UserEntity, posted: KeyRegenerationRequest): MockReply {
    if (!("V1" in user.accountCryptographicState)) {
      return error(HTTP_BAD_REQUEST, "only a V1 account regenerates its key pair");
    }

    user.accountCryptographicState = {
      V1: { private_key: asEncString(posted.userKeyEncryptedUserPrivateKey) },
    };
    user.publicKey = posted.userPublicKey;
    this.db.revisions.next();

    return {};
  }

  private rotateUserKeys(user: UserEntity, posted: RotateUserKeysRequest): MockReply {
    const newUserKeyId = posted.newUserKeyId;
    if (newUserKeyId === undefined || !KEY_ID_PATTERN.test(newUserKeyId)) {
      return error(HTTP_BAD_REQUEST, `malformed new key id ${newUserKeyId}`);
    }

    const state = posted.wrappedAccountCryptographicState;
    const { unlockMethod, masterPasswordUnlockData } = posted.unlockMethodData;
    if (unlockMethod === UnlockMethod.masterPassword && masterPasswordUnlockData === undefined) {
      return error(HTTP_BAD_REQUEST, "master password unlock data required");
    }

    // A V2 account state requires the public key signed by the signing key.
    const signedPublicKey = state.publicKeyEncryptionKeyPair.signedPublicKey;
    if (signedPublicKey === undefined) {
      return error(HTTP_BAD_REQUEST, "signed public key required");
    }

    // Every referenced item is resolved before a single write lands: a rejected rotation must not
    // leave the account rotated on top of a half re-encrypted vault.
    const accountData = this.resolveAccountData(user, posted.accountData);
    if ("reply" in accountData) {
      return accountData.reply;
    }
    const trustedDevices = this.resolveTrustedDevices(user, posted.unlockData.deviceKeyUnlockData);
    if ("reply" in trustedDevices) {
      return trustedDevices.reply;
    }

    user.accountCryptographicState = {
      V2: {
        private_key: asEncString(state.publicKeyEncryptionKeyPair.wrappedPrivateKey),
        signing_key: asEncString(state.signatureKeyPair.wrappedSigningKey),
        security_state: asSignedSecurityState(state.securityState.securityState),
        signed_public_key: asSignedPublicKey(signedPublicKey),
      },
    };
    user.publicKey = state.publicKeyEncryptionKeyPair.publicKey;
    user.verifyingKey = state.signatureKeyPair.verifyingKey;
    user.securityVersion = state.securityState.securityVersion;
    user.userKeyId = asKeyId(newUserKeyId);

    if (masterPasswordUnlockData !== undefined) {
      user.masterPasswordUnlock = MasterPasswordUnlockDataModel.toStored(masterPasswordUnlockData);
    }

    // An upgrade token is only produced by a V1 to V2 rotation; a later rotation clears it.
    const token = posted.unlockData.v2UpgradeToken;
    if (token === undefined) {
      delete user.upgradeToken;
    } else {
      user.upgradeToken = {
        wrapped_user_key_1: asEncString(token.wrappedUserKey1),
        wrapped_user_key_2: asEncString(token.wrappedUserKey2),
      };
    }

    this.storeAccountRecoveryKeys(
      user,
      posted.unlockData.organizationAccountRecoveryUnlockData ?? [],
      token,
    );

    this.writeTrustedDevices(trustedDevices);
    this.writeAccountData(accountData);

    return {};
  }

  /**
   * Stores the account recovery keys that a rotation sends for the memberships of `user`.
   *
   * A key replaces the stored one, and contains the new user key. An entry without a key, from a V1
   * to V2 rotation, keeps the stored key and the id of the old user key it contains, and stores
   * `token` on the membership. An admin then upgrades the key.
   */
  private storeAccountRecoveryKeys(
    user: UserEntity,
    posted: OrganizationAccountRecoveryRequest[],
    token: V2UpgradeTokenResponse | undefined,
  ): void {
    for (const entry of posted) {
      const member = this.db.organizations
        .get(entry.organizationId)
        ?.members.find((candidate) => candidate.userId === user.userId);
      if (member == null) {
        continue;
      }

      if (entry.resetPasswordKey != null) {
        storeAccountRecoveryKey(member, entry.resetPasswordKey, user.userKeyId);
      } else if (token != null && member.accountRecoveryKey != null) {
        member.v2UpgradeToken = {
          wrapped_user_key_1: asEncString(token.wrappedUserKey1),
          wrapped_user_key_2: asEncString(token.wrappedUserKey2),
        };
      }
    }
  }

  /** The organizations in which `user` is enrolled in account recovery. */
  private enrolledOrganizations(user: UserEntity): OrganizationEntity[] {
    return this.db.organizations.filter((organization) =>
      organization.members.some(
        (member) => member.userId === user.userId && member.accountRecoveryKey !== undefined,
      ),
    );
  }

  /** The confirmed Owner or Admin membership of `user` in `organization`, which may upgrade keys. */
  private accountRecoveryAdministrator(
    user: UserEntity,
    organization: OrganizationEntity,
  ): OrganizationMember | undefined {
    const member = organization.members.find((candidate) => candidate.userId === user.userId);
    if (
      member?.status !== OrganizationUserStatusType.Confirmed ||
      (member.type !== OrganizationUserType.Owner && member.type !== OrganizationUserType.Admin)
    ) {
      return undefined;
    }

    return member;
  }

  /** The memberships whose account recovery key still wraps the member's V1 user key. */
  private pendingV2Upgrades(user: UserEntity, organizationId: string): MockReply {
    const organization = this.db.organizations.get(organizationId);
    if (
      organization === undefined ||
      this.accountRecoveryAdministrator(user, organization) === undefined
    ) {
      return error(HTTP_FORBIDDEN, `not an owner or admin of organization ${organizationId}`);
    }

    const pending: OrganizationUserPendingV2UpgradeResponse[] = [];
    for (const member of organization.members) {
      const userKeyId = this.db.users.get(member.userId)?.userKeyId;
      if (
        member.v2UpgradeToken === undefined ||
        member.accountRecoveryKey === undefined ||
        userKeyId === undefined
      ) {
        continue;
      }

      pending.push({
        object: "organizationUserPendingV2Upgrade",
        organizationUserId: member.organizationUserId,
        userKeyId,
        accountRecoveryKey: member.accountRecoveryKey,
        v2UpgradeToken: {
          wrappedUserKey1: String(member.v2UpgradeToken.wrapped_user_key_1),
          wrappedUserKey2: String(member.v2UpgradeToken.wrapped_user_key_2),
        },
      });
    }

    return { json: ListResponse.of(pending) };
  }

  /**
   * Stores the upgraded account recovery keys, and removes the upgrade tokens.
   *
   * An upgrade applies only while `userKeyId` names the member's current user key, so a member who
   * rotated again stays pending. An upgrade without a key unenrolls the member.
   */
  private applyV2Upgrades(
    user: UserEntity,
    organizationId: string,
    posted: OrganizationUserV2UpgradesRequest,
  ): MockReply {
    const organization = this.db.organizations.get(organizationId);
    if (
      organization === undefined ||
      this.accountRecoveryAdministrator(user, organization) === undefined
    ) {
      return error(HTTP_FORBIDDEN, `not an owner or admin of organization ${organizationId}`);
    }

    for (const upgrade of posted.upgrades) {
      const member = organization.members.find(
        (candidate) => candidate.organizationUserId === upgrade.organizationUserId,
      );
      if (
        member?.v2UpgradeToken === undefined ||
        this.db.users.get(member.userId)?.userKeyId !== upgrade.userKeyId
      ) {
        continue;
      }

      if (upgrade.accountRecoveryKey === null || upgrade.accountRecoveryKey === undefined) {
        delete member.accountRecoveryKey;
        delete member.accountRecoveryKeyContainedKeyId;
      } else {
        member.accountRecoveryKey = upgrade.accountRecoveryKey;
        // The upgrade applies only to the member's current user key, so that is the key it holds.
        member.accountRecoveryKeyContainedKeyId = asKeyId(upgrade.userKeyId);
      }
      delete member.v2UpgradeToken;
    }
    this.db.revisions.next();

    return {};
  }

  /** Finds a member of `organization` by its organization user id, and the member's account. */
  private organizationUser(
    organization: OrganizationEntity,
    organizationUserId: string,
  ): { member: OrganizationMember; account: UserEntity } | undefined {
    const member = organization.members.find(
      (candidate) => candidate.organizationUserId === organizationUserId,
    );
    const account = member === undefined ? undefined : this.db.users.get(member.userId);

    return member === undefined || account === undefined ? undefined : { member, account };
  }

  /**
   * Whether `administrator` may recover the account of `member`, as the server's
   * `RecoverAccountAuthorizationHandler` decides: a user cannot recover the account of a member
   * with a higher role. Providers are not modelled.
   */
  private canRecoverAccount(
    administrator: OrganizationMember,
    member: OrganizationMember,
  ): boolean {
    return (
      member.type !== OrganizationUserType.Owner ||
      administrator.type === OrganizationUserType.Owner
    );
  }

  /**
   * What an account recovery administrator needs to recover the account of the organization member
   * `organizationUserId`.
   */
  private resetPasswordDetails(
    user: UserEntity,
    organizationId: string,
    organizationUserId: string,
  ): MockReply {
    const organization = this.db.organizations.get(organizationId);
    const administrator =
      organization === undefined
        ? undefined
        : this.accountRecoveryAdministrator(user, organization);
    if (organization === undefined || administrator === undefined) {
      return error(HTTP_FORBIDDEN, `not an owner or admin of organization ${organizationId}`);
    }

    const target = this.organizationUser(organization, organizationUserId);
    if (target === undefined || !this.canRecoverAccount(administrator, target.member)) {
      return error(HTTP_NOT_FOUND, `no member ${organizationUserId}`);
    }

    const { member, account } = target;
    const kdf = KdfModel.fromKdf(account.kdf);
    const details: OrganizationUserResetPasswordDetailsResponse = {
      object: "organizationUserResetPasswordDetails",
      organizationUserId: member.organizationUserId,
      kdf: kdf.kdfType,
      kdfIterations: kdf.iterations,
      kdfMemory: kdf.memory ?? null,
      kdfParallelism: kdf.parallelism ?? null,
      masterPasswordSalt: account.masterPasswordUnlock?.salt ?? account.email,
      resetPasswordKey: member.accountRecoveryKey ?? null,
      encryptedPrivateKey: organization.wrappedPrivateKey ?? null,
      isMemberOfOtherOrganizations:
        this.db.organizations.filter(
          (other) =>
            other.organizationId !== organization.organizationId &&
            other.members.some((candidate) => candidate.userId === account.userId),
        ).length > 0,
      v2UpgradeToken:
        member.v2UpgradeToken === undefined
          ? null
          : {
              wrappedUserKey1: String(member.v2UpgradeToken.wrapped_user_key_1),
              wrappedUserKey2: String(member.v2UpgradeToken.wrapped_user_key_2),
            },
    };

    return { json: details };
  }

  /**
   * Sets the master password of the account of the organization member `organizationUserId`.
   *
   * The account recovery key and the membership's V2 upgrade token stay as they are. The server
   * refuses a failed authorization with 400 rather than 403, because a 403 logs out the client
   * apps.
   */
  private recoverAccount(
    user: UserEntity,
    organizationId: string,
    organizationUserId: string,
    posted: OrganizationUserResetPasswordRequest,
  ): MockReply {
    const organization = this.db.organizations.get(organizationId);
    const administrator =
      organization === undefined
        ? undefined
        : this.accountRecoveryAdministrator(user, organization);
    if (organization === undefined || administrator === undefined) {
      return error(HTTP_FORBIDDEN, `not an owner or admin of organization ${organizationId}`);
    }

    const target = this.organizationUser(organization, organizationUserId);
    if (target === undefined) {
      return error(HTTP_NOT_FOUND, `no member ${organizationUserId}`);
    }

    const { member, account } = target;
    if (!this.canRecoverAccount(administrator, member)) {
      return error(HTTP_BAD_REQUEST, "You are not permitted to recover this user's account.");
    }

    if (member.accountRecoveryKey === undefined) {
      return error(HTTP_BAD_REQUEST, "the organization member is not enrolled in account recovery");
    }

    if (!posted.resetMasterPassword) {
      return error(HTTP_BAD_REQUEST, "no master password reset requested");
    }

    const { authenticationData, unlockData } = posted;
    if (
      authenticationData === undefined ||
      authenticationData === null ||
      unlockData === undefined ||
      unlockData === null
    ) {
      return error(HTTP_BAD_REQUEST, "authentication data and unlock data required");
    }

    if (
      authenticationData.salt !== unlockData.salt ||
      JSON.stringify(authenticationData.kdf) !== JSON.stringify(unlockData.kdf)
    ) {
      return error(HTTP_BAD_REQUEST, "authentication data and unlock data disagree on kdf or salt");
    }

    account.masterPasswordUnlock = MasterPasswordUnlockDataModel.toStored(unlockData);
    account.kdf = account.masterPasswordUnlock.kdf;
    account.masterPasswordAuthenticationHash = authenticationData.masterPasswordAuthenticationHash;
    this.db.revisions.next();

    return {};
  }

  /**
   * Rotates the user key together with a password change.
   *
   * Unlike {@link rotateUserKeys}, this takes a V1 account state too: a V1 account that is not
   * upgraded keeps a V1 user key. No upgrade token is issued, so any pending one is cleared.
   */
  private passwordChangeAndRotateUserKeys(
    user: UserEntity,
    posted: RotateUserAccountKeysAndDataRequest,
  ): MockReply {
    // Proof of possession of the old password. Accounts seeded without a hash skip the check.
    if (
      user.masterPasswordAuthenticationHash !== null &&
      posted.oldMasterKeyAuthenticationHash !== user.masterPasswordAuthenticationHash
    ) {
      return error(HTTP_BAD_REQUEST, "invalid master password hash");
    }

    const newUserKeyId = posted.newUserKeyId ?? undefined;
    if (newUserKeyId !== undefined && !KEY_ID_PATTERN.test(newUserKeyId)) {
      return error(HTTP_BAD_REQUEST, `malformed new key id ${newUserKeyId}`);
    }

    const {
      publicKeyEncryptionKeyPair: pair,
      signatureKeyPair,
      securityState,
    } = posted.accountKeys;
    const isV2 = signatureKeyPair != null && securityState != null;
    if (isV2 && pair.signedPublicKey === undefined) {
      return error(HTTP_BAD_REQUEST, "signed public key required");
    }

    const accountData = this.resolveAccountData(user, posted.accountData);
    if ("reply" in accountData) {
      return accountData.reply;
    }
    const trustedDevices = this.resolveTrustedDevices(
      user,
      posted.accountUnlockData.deviceKeyUnlockData,
    );
    if ("reply" in trustedDevices) {
      return trustedDevices.reply;
    }

    if (isV2) {
      user.accountCryptographicState = {
        V2: {
          private_key: asEncString(pair.wrappedPrivateKey),
          signing_key: asEncString(signatureKeyPair.wrappedSigningKey),
          security_state: asSignedSecurityState(securityState.securityState),
          signed_public_key: asSignedPublicKey(pair.signedPublicKey!),
        },
      };
      user.verifyingKey = signatureKeyPair.verifyingKey;
      user.securityVersion = securityState.securityVersion;
    } else {
      user.accountCryptographicState = { V1: { private_key: asEncString(pair.wrappedPrivateKey) } };
    }
    user.publicKey = pair.publicKey;
    user.userKeyId = newUserKeyId === undefined ? undefined : asKeyId(newUserKeyId);
    delete user.upgradeToken;

    const password = posted.accountUnlockData.masterPasswordUnlockData;
    user.masterPasswordUnlock = MasterPasswordUnlockDataModel.toStored({
      kdf: MasterPasswordUnlockAndAuthenticationDataModel.kdfOf(password),
      masterKeyWrappedUserKey: password.masterKeyEncryptedUserKey,
      salt: password.masterPasswordSalt,
      containedKeyId: password.containedKeyId ?? undefined,
    });
    user.kdf = user.masterPasswordUnlock.kdf;
    user.masterPasswordAuthenticationHash = password.masterKeyAuthenticationHash;

    this.writeTrustedDevices(trustedDevices);
    this.writeAccountData(accountData);

    return {};
  }

  private getDeviceByIdentifier(user: UserEntity, identifier: string): MockReply {
    const device = deviceOf(this.db, user, identifier);
    if (device === undefined) {
      return error(HTTP_NOT_FOUND, `no device ${identifier}`);
    }

    return { json: DeviceResponse.fromDevice(device) };
  }

  /**
   * Stores the TDE enrollment of a device.
   *
   * Like the server, accepts an enrollment for any user key, and for a device that is not trusted.
   */
  private putDeviceKeys(
    user: UserEntity,
    identifier: string,
    posted: DeviceKeysRequest,
  ): MockReply {
    const device = deviceOf(this.db, user, identifier);
    if (device === undefined) {
      return error(HTTP_NOT_FOUND, `no device ${identifier}`);
    }

    if (!posted.encryptedUserKey || !posted.encryptedPublicKey || !posted.encryptedPrivateKey) {
      return error(HTTP_BAD_REQUEST, "all three device keys are required");
    }

    device.encryptedUserKey = asUnsignedSharedKey(posted.encryptedUserKey);
    device.encryptedPublicKey = asEncString(posted.encryptedPublicKey);
    device.encryptedPrivateKey = asEncString(posted.encryptedPrivateKey);
    this.db.revisions.next();

    return { json: DeviceResponse.fromDevice(device) };
  }

  /**
   * Pairs every trusted device of the user with the enrollment a rotation posted for it, or the
   * reply that rejects the rotation. A rotation has to include all of them: a device left out would
   * keep an enrollment for the previous user key.
   */
  private resolveTrustedDevices(
    user: UserEntity,
    posted: OtherDeviceKeysUpdateRequest[] | null,
  ): ResolvedTrustedDevice[] | { reply: MockReply } {
    const resolved: ResolvedTrustedDevice[] = [];
    for (const stored of trustedDevicesOf(this.db, user)) {
      const update = posted?.find((candidate) => candidate.deviceId === stored.id);
      if (update === undefined) {
        return {
          reply: error(
            HTTP_BAD_REQUEST,
            "All existing trusted devices must be included in the rotation.",
          ),
        };
      }
      if (!update.encryptedUserKey || !update.encryptedPublicKey) {
        return {
          reply: error(
            HTTP_BAD_REQUEST,
            "Rotated encryption keys must be provided for all devices that are trusted.",
          ),
        };
      }
      resolved.push({ posted: update, stored });
    }

    return resolved;
  }

  private writeTrustedDevices(trustedDevices: ResolvedTrustedDevice[]): void {
    for (const { posted, stored } of trustedDevices) {
      stored.encryptedPublicKey = asEncString(posted.encryptedPublicKey);
      stored.encryptedUserKey = asUnsignedSharedKey(posted.encryptedUserKey);
    }
  }

  /**
   * Resolves every item a rotation re-encrypts against what the user owns, or the reply that
   * rejects the rotation.
   */
  private resolveAccountData(
    user: UserEntity,
    posted: AccountDataRequest,
  ): ResolvedAccountData | { reply: MockReply } {
    const ciphers: ResolvedAccountData["ciphers"] = [];
    for (const cipher of posted.ciphers ?? []) {
      const stored = this.reachableCipher(user, cipher.id);
      // A rotation re-encrypts under the new user key, so only the user's own ciphers belong
      // here — an organization cipher stays under the organization key.
      if (stored === undefined || stored.userId !== user.userId) {
        return { reply: error(HTTP_NOT_FOUND, `no cipher ${cipher.id} to re-encrypt`) };
      }

      ciphers.push({ posted: cipher, stored });
    }

    const folders: ResolvedAccountData["folders"] = [];
    for (const folder of posted.folders ?? []) {
      const stored = this.db.folders.get(folder.id);
      if (stored === undefined || stored.userId !== user.userId) {
        return { reply: error(HTTP_NOT_FOUND, `no folder ${folder.id} to re-encrypt`) };
      }

      folders.push({ posted: folder, stored });
    }

    return { ciphers, folders };
  }

  /** Stores the re-encrypted items of a rotation under one new revision. */
  private writeAccountData({ ciphers, folders }: ResolvedAccountData): void {
    const now = this.db.revisions.next();
    for (const { posted: cipher, stored } of ciphers) {
      this.db.ciphers.update(cipher.id, {
        ...stored,
        cipher: CipherRequest.toCipher(cipher, stored.cipher, {
          id: cipher.id,
          organizationId: stored.organizationId,
          creationDate: stored.cipher.creationDate,
          revisionDate: now,
          deletedDate: stored.cipher.deletedDate ?? null,
          collectionIds: stored.cipher.collectionIds.map(asString),
        }),
      });
    }

    for (const { posted: folder, stored } of folders) {
      this.db.folders.update(folder.id, {
        ...stored,
        folder: FolderRequest.toFolder(folder, folder.id, now),
      });
    }
  }

  /**
   * Records the key id of an account's user key, which a backfill supplies once.
   *
   * A second attempt is refused: the id describes key material the server cannot re-read, so
   * overwriting it would leave the account pointing at a key nobody holds.
   */
  private recordUserKeyId(user: UserEntity, posted: UserKeyIdRequest): MockReply {
    if (!KEY_ID_PATTERN.test(posted.userKeyId)) {
      return error(HTTP_BAD_REQUEST, `malformed key id ${posted.userKeyId}`);
    }
    if (user.userKeyId !== undefined) {
      return error(HTTP_BAD_REQUEST, `account already has key id ${user.userKeyId}`);
    }

    user.userKeyId = asKeyId(posted.userKeyId);
    this.db.revisions.next();

    return {};
  }

  /**
   * Records the id of an organization's key, which only an Owner or Admin holding the key may do.
   *
   * The server never sees the key, so it cannot check the id: it keeps the first one it is given.
   * The same id again is accepted, and a different one is refused.
   */
  private recordOrganizationKeyId(
    user: UserEntity,
    organizationId: string,
    posted: OrganizationKeyIdRequest,
  ): MockReply {
    const organization = this.db.organizations.get(organizationId);
    const member = organization?.members.find((candidate) => candidate.userId === user.userId);
    if (
      organization === undefined ||
      member === undefined ||
      (member.type !== OrganizationUserType.Owner && member.type !== OrganizationUserType.Admin)
    ) {
      return error(HTTP_FORBIDDEN, `not an owner or admin of organization ${organizationId}`);
    }
    if (!KEY_ID_PATTERN.test(posted.organizationKeyId)) {
      return error(HTTP_BAD_REQUEST, `malformed key id ${posted.organizationKeyId}`);
    }
    if (member.organizationKeySealedToMember === "") {
      return error(HTTP_BAD_REQUEST, "Organization key is not available.");
    }

    if (organization.organizationKeyId !== null) {
      if (organization.organizationKeyId === posted.organizationKeyId) {
        return {};
      }
      return error(
        HTTP_CONFLICT,
        `organization already has key id ${organization.organizationKeyId}`,
      );
    }

    organization.organizationKeyId = posted.organizationKeyId;
    this.db.revisions.next();

    return {};
  }

  /**
   * Enrolls the member in account recovery, or withdraws it.
   *
   * The single endpoint does both: a request carrying a key stores it, and a request with none
   * clears it. That is the server's own shape, so the emulator keeps it rather than splitting it
   * into two routes the SDK would never call.
   *
   * A member may only change its own enrollment through this route, which is what makes the
   * SDK's use of the signed-in user's id rather than a caller-supplied one observable here.
   */
  private setResetPasswordEnrollment(
    user: UserEntity,
    organizationId: string,
    userId: string,
    posted: ResetPasswordEnrollmentRequest,
  ): MockReply {
    if (userId !== user.userId) {
      return error(HTTP_FORBIDDEN, "cannot change another member's account recovery enrollment");
    }

    const organization = this.db.organizations.get(organizationId);
    const member = organization?.members.find((candidate) => candidate.userId === user.userId);
    if (organization === undefined || member === undefined) {
      return error(HTTP_NOT_FOUND, `not a member of organization ${organizationId}`);
    }

    // The real server's messages (`Organizations/Errors.cs`), so a test reads what a client would.
    if (!organization.useResetPassword) {
      return error(HTTP_BAD_REQUEST, "Organization does not allow password reset enrollment.");
    }
    if (enabledPolicyOf(this.db, organizationId, PolicyType.ResetPassword) == null) {
      return error(
        HTTP_BAD_REQUEST,
        "Organization does not have the password reset policy enabled.",
      );
    }

    // An absent key is a withdrawal; the stored key is removed rather than set to an empty one.
    if (posted.resetPasswordKey === undefined || posted.resetPasswordKey === null) {
      if (isAccountRecoveryAutoEnrollEnabled(this.db, organizationId)) {
        return error(
          HTTP_BAD_REQUEST,
          "Due to an Enterprise policy, you are not allowed to withdraw from account recovery.",
        );
      }

      delete member.accountRecoveryKey;
      delete member.accountRecoveryKeyContainedKeyId;
      delete member.v2UpgradeToken;
      return {};
    }

    // Proof of possession: enrolling shares the member's user key, so the server checks the
    // member proved who they are before storing it. The same field carries a one-time code for
    // a member with no master password, which this emulator does not model — so the check is
    // scoped to accounts that have a hash to compare against, as `changeKdf` does.
    if (
      user.masterPasswordAuthenticationHash !== null &&
      posted.masterPasswordHash !== user.masterPasswordAuthenticationHash
    ) {
      return error(HTTP_BAD_REQUEST, "invalid master password hash");
    }

    const containedKeyId = checkContainedKeyId(user, posted.resetPasswordKeyContainedKeyId);
    if (containedKeyId.outcome === "malformed") {
      return error(HTTP_BAD_REQUEST, `malformed key id ${posted.resetPasswordKeyContainedKeyId}`);
    }
    if (containedKeyId.outcome === "notCurrent") {
      return error(HTTP_UNPROCESSABLE_ENTITY, USER_KEY_NOT_CURRENT);
    }

    storeAccountRecoveryKey(member, posted.resetPasswordKey, containedKeyId.keyId);
    return {};
  }

  /**
   * 409 when `posted` was written against a revision older than the stored one.
   *
   * Modelled here so a client that edits from stale data fails the write, instead of every test
   * having to notice it did not.
   */
  private staleWrite(
    stored: { revisionDate: string },
    posted: CipherRequest,
  ): MockReply | undefined {
    const known = posted.lastKnownRevisionDate;
    if (known === null || known === undefined) {
      return undefined;
    }
    if (Date.parse(known) < Date.parse(stored.revisionDate)) {
      return error(HTTP_CONFLICT, "the item has changed since it was read");
    }
    return undefined;
  }

  private createCipher(
    user: UserEntity,
    posted: CipherRequest,
    collectionIds: string[],
  ): MockReply {
    const organizationId = posted.organizationId ?? null;
    if (organizationId !== null && !this.isMember(user, organizationId)) {
      return error(HTTP_NOT_FOUND, `no organization ${organizationId} for this account`);
    }

    const id = this.db.ciphers.newId();
    const now = this.db.revisions.next();
    const cipher = CipherRequest.toCipher(posted, undefined, {
      id,
      organizationId,
      creationDate: now,
      revisionDate: now,
      deletedDate: null,
      collectionIds,
    });

    // Exactly one owner: the posting account, unless the cipher was created into an organization.
    this.db.ciphers.set(id, {
      userId: organizationId === null ? user.userId : null,
      organizationId,
      cipher,
    });

    return { json: CipherResponse.fromCipher(cipher) };
  }

  private updateCipher(user: UserEntity, id: string, posted: CipherRequest): MockReply {
    const stored = this.reachableCipher(user, id);
    if (stored === undefined) {
      return error(HTTP_NOT_FOUND, `no cipher ${id}`);
    }

    const stale = this.staleWrite(stored.cipher, posted);
    if (stale !== undefined) {
      return stale;
    }

    // Ownership is not the client's to change: an edit keeps whoever owned the cipher.
    const cipher = CipherRequest.toCipher(posted, stored.cipher, {
      id,
      organizationId: stored.organizationId,
      creationDate: stored.cipher.creationDate,
      revisionDate: this.db.revisions.next(),
      deletedDate: stored.cipher.deletedDate ?? null,
      collectionIds: stored.cipher.collectionIds.map(asString),
    });

    this.db.ciphers.update(id, { ...stored, cipher });
    return { json: CipherResponse.fromCipher(cipher) };
  }

  private attachmentData(user: UserEntity, id: string, attachmentId: string): MockReply {
    const stored = this.reachableCipher(user, id);
    if (stored === undefined) {
      return error(HTTP_NOT_FOUND, `no cipher ${id}`);
    }

    return AttachmentStorage.attachmentData(this.db, stored.cipher, attachmentId);
  }

  private deleteCipher(user: UserEntity, id: string): MockReply {
    if (this.reachableCipher(user, id) === undefined) {
      return error(HTTP_NOT_FOUND, `no cipher ${id}`);
    }

    this.db.ciphers.remove(id);
    return {};
  }

  /** Sets or clears a cipher's `deletedDate` and bumps its revision. */
  private restamp(user: UserEntity, id: string, deletedDate: string | null): MockReply {
    const stored = this.reachableCipher(user, id);
    if (stored === undefined) {
      return error(HTTP_NOT_FOUND, `no cipher ${id}`);
    }

    const cipher: Cipher = {
      ...stored.cipher,
      deletedDate: deletedDate ?? undefined,
      revisionDate: this.db.revisions.next(),
    };
    this.db.ciphers.update(id, { ...stored, cipher });

    return { json: CipherResponse.fromCipher(cipher) };
  }

  private createFolder(user: UserEntity, posted: FolderRequest): MockReply {
    const id = this.db.folders.newId();
    const folder = FolderRequest.toFolder(posted, id, this.db.revisions.next());

    this.db.folders.set(id, { userId: user.userId, folder });
    return { json: FolderResponse.fromFolder(folder) };
  }

  private updateFolder(user: UserEntity, id: string, posted: FolderRequest): MockReply {
    const stored = this.db.folders.get(id);
    if (stored === undefined || stored.userId !== user.userId) {
      return error(HTTP_NOT_FOUND, `no folder ${id}`);
    }

    const folder = FolderRequest.toFolder(posted, id, this.db.revisions.next());
    this.db.folders.update(id, { ...stored, folder });

    return { json: FolderResponse.fromFolder(folder) };
  }

  /**
   * Whether `user` is a confirmed member of `organizationId`. An accepted member holds no
   * organization key yet, so the server does not hand it organization data.
   */
  private isMember(user: UserEntity, organizationId: string): boolean {
    const organization = this.db.organizations.get(organizationId);

    return (
      organization?.members.some(
        (member) =>
          member.userId === user.userId && member.status === OrganizationUserStatusType.Confirmed,
      ) === true
    );
  }
}
