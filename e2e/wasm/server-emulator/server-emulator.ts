// The emulated backend as one object: the stored rows, the API model over them, and the `fetch`
// hook that connects the emulator to the SDK's HTTP client.

import { ApiServer } from "./api-server";
import { AttachmentStorage, attachmentFileKey } from "./attachment-storage";
import { AuthRequestServer } from "./auth-request-server";
import { Database } from "./database";
import { deviceOf, recordDevice } from "./devices";
import { EmergencyAccessServer } from "./emergency-access-server";
import type { EmergencyAccessStatusValue, EmergencyAccessTypeValue } from "./dto/emergency-access";
import type {
  AccountId,
  DeviceEntity,
  OrganizationEntity,
  OrganizationMember,
  OrganizationSsoConfig,
  PolicyEntity,
  StoredMasterPasswordUnlock,
  UserEntity,
} from "./entities";
import { installHttpMock, type HttpMock, type Routes } from "./http-mock";
import { IdentityServer } from "./identity-server";
import { KeyConnectorServer } from "./key-connector-server";
import { OrganizationInviteLinkServer } from "./organization-invite-link-server";
import { policyOf } from "./policies";
import { SsoJitProvisionFinishServer } from "./sso-jit-provision-finish-server";
import { API_URL, ATTACHMENTS_URL, IDENTITY_URL, KEY_CONNECTOR_URL } from "./urls";

import { asAccountId, asEncString, fromUuid } from "../tests/type-assertion-helpers";
import {
  toSeedAccount,
  toSeedOrganization,
  type AccountRecoveryVector,
  type AttachmentVersion,
  type OrganizationVector,
  type EmergencyAccessVector,
  type PrivateKey,
  type UserVector,
  type VerifyingKey,
} from "../vectors/load";
import { testVectors } from "../vectors/test-vectors";

import type {
  Cipher,
  CipherView,
  Folder,
  FolderView,
  InitUserCryptoMethod,
  Kdf,
  KeyId,
  OrganizationId,
  PolicyType,
  PublicKey,
  SymmetricKey,
  UserId,
  V2UpgradeToken,
  WrappedAccountCryptographicState,
} from "@bitwarden/sdk-internal";
import {
  OrganizationUserStatusType,
  OrganizationUserType,
  PureCrypto,
} from "@bitwarden/sdk-internal";

/** Binds every route key in `routes` to `origin`. */
export function bindToOrigin(routes: Routes, origin: string): Routes {
  return Object.fromEntries(
    Object.entries(routes).map(([key, handler]) => {
      const separator = key.indexOf(" ");
      return [`${key.slice(0, separator)} ${origin}${key.slice(separator + 1)}`, handler];
    }),
  );
}

/** An account to seed, in the shape the committed test vectors record. */
export interface SeedAccount {
  /** The vector's slug, for error messages. */
  name: string;
  account: {
    userId: UserId;
    email: string;
    kdf: Kdf;
    userKeyId?: KeyId;
    securityVersion?: number;
    accountCryptographicState: WrappedAccountCryptographicState;
    upgradeToken?: V2UpgradeToken;
    organizationKeys?: Record<string, string>;
  };
  unlockMethods: InitUserCryptoMethod[];
  /**
   * The master password authentication hash the identity service compares against.
   *
   * Absent for an account with no master password.
   */
  masterPasswordAuthenticationHash?: string;
  /** Plaintext the account is defined by, and which must therefore never reach the server. */
  rawCryptographicState: {
    userKey: SymmetricKey;
    privateKey: PrivateKey;
    publicKey: PublicKey;
    verifyingKey?: VerifyingKey | null;
  };
  vault?: SeedVault;
}

/**
 * The master-password unlock data the server holds for an account, or `null` when it has none.
 */
export function toMasterPasswordUnlock(vector: SeedAccount): StoredMasterPasswordUnlock | null {
  for (const method of vector.unlockMethods) {
    if (!("masterPasswordUnlock" in method)) {
      continue;
    }

    const unlock = method.masterPasswordUnlock.master_password_unlock;
    return {
      masterKeyWrappedUserKey: asEncString(unlock.masterKeyWrappedUserKey),
      salt: unlock.salt,
      kdf: unlock.kdf,
      containedKeyId: unlock.containedKeyId,
    };
  }

  return null;
}

/** An attachment's file: the bytes storage serves, and the plaintext they decrypt to. Base64. */
export interface SeedAttachmentFile {
  /** Which generation of attachment key the file was sealed with. */
  version: AttachmentVersion;
  encrypted: string;
  decrypted: string;
}

export interface SeedVault {
  ciphers?: {
    id: string;
    encrypted: Cipher;
    decrypted?: CipherView;
    /** Files of the cipher's attachments, keyed by attachment id. */
    attachmentFiles?: Record<string, SeedAttachmentFile>;
  }[];
  folders?: { id: string; encrypted: Folder; decrypted?: FolderView }[];
}

/** An organization to seed, in the shape the committed test vectors record. */
export interface SeedOrganization {
  organizationId: OrganizationId;
  name: string;
  publicKey?: PublicKey;
  wrappedPrivateKey?: string;
  organizationKeyId?: string | null;
  members: {
    userEmail: string;
    /** The member's role. Defaults to {@link OrganizationUserType.User}. */
    type?: OrganizationUserType;
    organizationKeySealedToMember: string;
    accountRecoveryKey?: string;
  }[];
  vault?: SeedVault;
}

/**
 * What a test sets on a seeded organization that the vectors do not record: the plan's limits.
 * Members join an unlimited plan that includes invite links, policies, and account recovery.
 */
export interface SeedOrganizationOptions {
  useInviteLinks?: boolean;
  seats?: number | null;
  usePolicies?: boolean;
  useResetPassword?: boolean;
}

/**
 * {@link SeedOrganizationOptions}, plus member roles keyed by user vector name, as the vector names
 * its members. Members without one default to {@link OrganizationUserType.User}.
 */
export interface SeedOrganizationTestVectorOptions extends SeedOrganizationOptions {
  roles?: Record<string, OrganizationUserType>;
}

/** A seeded organization, alongside its members and the vector it was seeded from. */
export interface SeededOrganization {
  organizationId: OrganizationId;
  vector: OrganizationVector;
  /** The seed, for the plaintext of the organization's ciphers. */
  seed: SeedOrganization;
  /** Each member's account, keyed by user vector name. */
  members: Record<string, SeededTestVector>;
}

/** What {@link ServerEmulator.seedUser} hands back, so a test does not have to dig the account out again. */
export interface SeededAccount {
  userId: AccountId;
  email: string;
  ciphers(): Cipher[];
  folders(): Folder[];
}

/** Where a seeded emergency access grant starts, and what it grants. */
export interface SeedGrant {
  type: EmergencyAccessTypeValue;
  status: EmergencyAccessStatusValue;
  waitTimeDays?: number;
}

/** A seeded emergency access grant, alongside both accounts. */
export interface SeededEmergencyAccess {
  id: string;
  grantor: SeededTestVector;
  grantee: SeededTestVector;
}

/** The invite email a grantee receives: the grant to accept, and the token to accept it with. */
export interface EmergencyAccessInviteEmail {
  id: string;
  token: string;
}

/** A seeded account, alongside the vector it was seeded from. */
export interface SeededTestVector<V extends UserVector = UserVector> extends SeededAccount {
  /** The vector, for the password and the plaintext it records. */
  vector: V;
  /** The seed account the vector produced, for asserting what the account decrypts to. */
  seed: SeedAccount;
}

/** A seeded trusted device, alongside the device key that only the device itself holds. */
export interface SeededTrustedDevice {
  email: string;
  identifier: string;
  deviceKey: SymmetricKey;
}

export class ServerEmulator {
  /**
   * The rows every service reads and writes.
   *
   * For setup a client can't do, such as replaying or corrupting a row. Don't assert on these when
   * a client request can show the same outcome: verify through a fresh client instead, so the test
   * can also run against a live server. When no client request exposes a value, a test may read it
   * here, with a comment saying why.
   */
  readonly db = new Database();

  readonly api = new ApiServer(this.db);
  readonly identity = new IdentityServer(this.db);
  readonly keyConnector = new KeyConnectorServer(this.db);
  readonly emergencyAccess = new EmergencyAccessServer(this.db);
  readonly inviteLinks = new OrganizationInviteLinkServer(this.db);
  readonly ssoJitProvisionFinish = new SsoJitProvisionFinishServer(this.db);
  readonly authRequests = new AuthRequestServer(this.db);
  readonly attachmentStorage = new AttachmentStorage(this.db);

  /**
   * The seeded account with this email. Throws if there is none.
   *
   * Reads emulator state: see {@link ServerEmulator.db} for when a test may assert on it.
   */
  getUser(email: string): UserEntity {
    const [user] = this.db.users.filter((candidate) => candidate.email === email);
    if (user === undefined) {
      throw new Error(`no seeded account with email ${email}`);
    }

    return user;
  }

  /**
   * Inserts an account and the vault it owns: its profile and cryptographic state, plus every
   * cipher and folder the vector carries, each owned by that account and in no organization.
   *
   * Returns handles onto the stored rows, which reflect what the server holds now rather than what
   * the vector held at seed time. Reading them is reading emulator state: see
   * {@link ServerEmulator.db} for when a test may assert on it.
   */
  seedUser(vector: SeedAccount): SeededAccount {
    const { account } = vector;
    const raw = vector.rawCryptographicState;

    const user: UserEntity = {
      userId: asAccountId(fromUuid(account.userId)),
      email: account.email,
      accountCryptographicState: account.accountCryptographicState,
      publicKey: raw.publicKey,
      verifyingKey: raw.verifyingKey ?? null,
      securityVersion: account.securityVersion,
      kdf: account.kdf,
      userKeyId: account.userKeyId,
      masterPasswordUnlock: toMasterPasswordUnlock(vector),
      masterPasswordAuthenticationHash: vector.masterPasswordAuthenticationHash ?? null,
      upgradeToken: account.upgradeToken,
      organizationKeys: account.organizationKeys ?? {},
    };

    this.db.users.set(user.userId, user);

    for (const cipher of vector.vault?.ciphers ?? []) {
      this.db.ciphers.set(cipher.id, {
        userId: user.userId,
        organizationId: null,
        cipher: cipher.encrypted,
      });
      this.seedAttachmentFiles(cipher.id, cipher.attachmentFiles);
    }
    for (const folder of vector.vault?.folders ?? []) {
      this.db.folders.set(folder.id, { userId: user.userId, folder: folder.encrypted });
    }

    return {
      userId: user.userId,
      email: user.email,
      ciphers: () => this.api.vaultFor(user).ciphers,
      folders: () => this.api.vaultFor(user).folders,
    };
  }

  /**
   * Seeds a committed user vector.
   *
   * `modify` rewrites the seed account before it is stored, for a test that needs an account the
   * vector does not record — a server that has not stored a key id yet, say.
   */
  seedUserTestVector<V extends UserVector>(
    vector: V,
    modify: (account: SeedAccount) => SeedAccount = (account) => account,
  ): SeededTestVector<V> {
    const seed = modify(toSeedAccount(vector));

    return { vector, seed, ...this.seedUser(seed) };
  }

  /**
   * Seeds a device of a seeded account with the trusted device encryption (TDE) enrollment its
   * vector records.
   *
   * The vector does not record the device's encrypted public key, so it is made here from the
   * recorded keys. Devices seeded from one vector share a key pair, which real devices do not.
   */
  seedTrustedDevice(vector: UserVector, deviceIdentifier: string): SeededTrustedDevice {
    const method = vector.unlockMethods.find((candidate) => "deviceKey" in candidate);
    if (method === undefined || !("deviceKey" in method)) {
      throw new Error(`user vector ${vector.name} records no trusted device`);
    }
    const { device_key, protected_device_private_key, device_protected_user_key } =
      method.deviceKey;

    const privateKey = PureCrypto.unwrap_public_key_encryption_private_key(
      String(protected_device_private_key),
      Buffer.from(device_key, "base64"),
    );
    const encryptedPublicKey = PureCrypto.wrap_public_key_encryption_public_key(
      PureCrypto.derive_public_key_encryption_public_key(privateKey),
      Buffer.from(String(vector.rawCryptographicState.userKey), "base64"),
    );

    const device = recordDevice(this.db, this.getUser(vector.account.email), deviceIdentifier);
    device.encryptedUserKey = device_protected_user_key;
    device.encryptedPublicKey = asEncString(encryptedPublicKey);
    device.encryptedPrivateKey = protected_device_private_key;

    return {
      email: vector.account.email,
      identifier: deviceIdentifier,
      deviceKey: device_key as unknown as SymmetricKey,
    };
  }

  /** Removes a device's TDE enrollment, as `POST /devices/untrust` does. */
  untrustDevice(email: string, deviceIdentifier: string): void {
    const device = this.getDevice(email, deviceIdentifier);
    delete device.encryptedUserKey;
    delete device.encryptedPublicKey;
    delete device.encryptedPrivateKey;
  }

  /**
   * Seeds an organization and its members.
   *
   * Members are named by email, as everything else in the harness is, and resolved against the
   * accounts already seeded.
   */
  seedOrganization(vector: SeedOrganization, options: SeedOrganizationOptions = {}): void {
    const members: OrganizationMember[] = [];

    for (const member of vector.members) {
      const user = this.getUser(member.userEmail);
      members.push({
        organizationUserId: this.db.organizationUserIds.next(),
        userId: user.userId,
        type: member.type ?? OrganizationUserType.User,
        status: OrganizationUserStatusType.Confirmed,
        organizationKeySealedToMember: member.organizationKeySealedToMember,
        // Spread rather than assigned: a member that is not enrolled carries no key at all,
        // which is what distinguishes it from one whose key was stored and later cleared.
        ...(member.accountRecoveryKey === undefined
          ? {}
          : { accountRecoveryKey: member.accountRecoveryKey }),
      });
    }

    // The database keys on strings; the seed carries the SDK's id type.
    const organizationId = fromUuid(vector.organizationId);

    this.db.organizations.set(organizationId, {
      organizationId,
      name: vector.name,
      publicKey: vector.publicKey,
      wrappedPrivateKey: vector.wrappedPrivateKey,
      organizationKeyId: vector.organizationKeyId ?? null,
      members,
      enabled: true,
      useInviteLinks: options.useInviteLinks ?? true,
      seats: options.seats ?? null,
      usePolicies: options.usePolicies ?? true,
      useResetPassword: options.useResetPassword ?? true,
    });

    for (const cipher of vector.vault?.ciphers ?? []) {
      this.db.ciphers.set(cipher.id, {
        userId: null,
        organizationId,
        // The row and the model have to agree: the response is built from the model.
        cipher: { ...cipher.encrypted, organizationId: vector.organizationId },
      });
      this.seedAttachmentFiles(cipher.id, cipher.attachmentFiles);
    }
  }

  /** Puts a cipher's attachment files into storage. */
  private seedAttachmentFiles(
    cipherId: string,
    files: Record<string, SeedAttachmentFile> = {},
  ): void {
    for (const [attachmentId, file] of Object.entries(files)) {
      this.db.attachmentFiles.set(
        attachmentFileKey(cipherId, attachmentId),
        Buffer.from(file.encrypted, "base64"),
      );
    }
  }

  /**
   * Seeds a committed organization vector: each member's account from its user vector, then the
   * organization holding the recorded keys and ciphers.
   */
  seedOrganizationTestVector(
    vector: OrganizationVector,
    options: SeedOrganizationTestVectorOptions = {},
  ): SeededOrganization {
    const users = testVectors.users.all();
    const members: Record<string, SeededTestVector> = {};
    const roles: Record<string, OrganizationUserType> = {};

    for (const member of vector.members) {
      const seeded = this.seedUserTestVector(testVectors.users.get(member.userVectorName));
      members[member.userVectorName] = seeded;

      const role = options.roles?.[member.userVectorName];
      if (role !== undefined) {
        roles[seeded.email] = role;
      }
    }

    const recorded = toSeedOrganization(vector, users);
    const seed: SeedOrganization = {
      ...recorded,
      members: recorded.members.map((member) => ({
        ...member,
        type: roles[member.userEmail] ?? member.type,
      })),
    };
    this.seedOrganization(seed, options);

    return { organizationId: vector.organizationId, vector, seed, members };
  }

  /**
   * The organization with this id. Throws if there is none.
   *
   * Reads emulator state: see {@link ServerEmulator.db} for when a test may assert on it.
   */
  getOrganization(organizationId: OrganizationId | string): OrganizationEntity {
    const organization = this.db.organizations.get(String(organizationId));
    if (organization === undefined) {
      throw new Error(`no seeded organization ${organizationId}`);
    }

    return organization;
  }

  /**
   * The membership of the user with this email in the organization. Throws if the user is not a
   * member.
   *
   * Reads emulator state: see {@link ServerEmulator.db} for when a test may assert on it.
   */
  getOrganizationMember(
    organizationId: OrganizationId | string,
    email: string,
  ): OrganizationMember {
    const userId = this.getUser(email).userId;
    const member = this.getOrganization(organizationId).members.find(
      (candidate) => candidate.userId === userId,
    );
    if (member === undefined) {
      throw new Error(`${email} is not a member of organization ${organizationId}`);
    }

    return member;
  }

  /** Changes a seeded organization's plan, as an upgrade or a downgrade would on the real server. */
  setOrganizationPlan(
    organizationId: OrganizationId | string,
    plan: { useInviteLinks: boolean },
  ): void {
    const organization = this.getOrganization(organizationId);
    this.db.organizations.update(organization.organizationId, { ...organization, ...plan });
  }

  /** Sets up SSO for a seeded organization, as an Owner or Admin does in the Admin Console. */
  setOrganizationSso(organizationId: OrganizationId | string, sso: OrganizationSsoConfig): void {
    const organization = this.getOrganization(organizationId);
    this.db.organizations.update(organization.organizationId, { ...organization, sso });
  }

  /**
   * Provisions an account the way an SSO login does the first time a member of `organizationId`
   * logs in: an account with no keys and no master password, invited to the organization.
   */
  seedSsoProvisionedUser(organizationId: OrganizationId | string, email: string): SeededAccount {
    const organization = this.getOrganization(organizationId);
    const user: UserEntity = {
      userId: asAccountId(this.db.users.newId()),
      email,
      accountCryptographicState: null,
      publicKey: null,
      verifyingKey: null,
      kdf: null,
      masterPasswordUnlock: null,
      masterPasswordAuthenticationHash: null,
      organizationKeys: {},
    };
    this.db.users.set(user.userId, user);

    organization.members.push({
      organizationUserId: this.db.organizationUserIds.next(),
      userId: user.userId,
      type: OrganizationUserType.User,
      status: OrganizationUserStatusType.Invited,
      organizationKeySealedToMember: null,
    });

    return {
      userId: user.userId,
      email,
      ciphers: () => this.api.vaultFor(user).ciphers,
      folders: () => this.api.vaultFor(user).folders,
    };
  }

  /**
   * The device `deviceIdentifier` of the account with this email. Throws if there is none.
   *
   * Reads emulator state: see {@link ServerEmulator.db} for when a test may assert on it.
   */
  getDevice(email: string, deviceIdentifier: string): DeviceEntity {
    const device = deviceOf(this.db, this.getUser(email), deviceIdentifier);
    if (device == null) {
      throw new Error(`${email} has no device ${deviceIdentifier}`);
    }

    return device;
  }

  /**
   * Saves an organization's policy of `type`, as an Owner or Admin does in the Admin Console, and
   * returns the stored row.
   *
   * The server enforces the policy from then on, and members receive it with their next sync.
   */
  setPolicy(
    organizationId: OrganizationId | string,
    type: PolicyType,
    policy: { enabled: boolean; data?: Record<string, unknown> | null },
  ): PolicyEntity {
    const organization = this.getOrganization(organizationId);
    if (!organization.usePolicies) {
      throw new Error(`the plan of organization ${organizationId} does not include policies`);
    }

    const existing = policyOf(this.db, organization.organizationId, type);
    const stored: PolicyEntity = {
      id: existing?.id ?? this.db.policies.newId(),
      organizationId: organization.organizationId,
      type,
      enabled: policy.enabled,
      data: policy.data ?? null,
      revisionDate: this.db.revisions.next(),
    };
    this.db.policies.set(stored.id, stored);

    return stored;
  }

  /**
   * Seeds a committed emergency access vector: both accounts, and the grant between them holding
   * the recorded grantor key sealed to the grantee.
   *
   * `grant` picks the lifecycle point, since the vector records only the key: a grant approved
   * for viewing, say, lets a test go straight to decrypting the grantor's vault.
   */
  seedEmergencyAccessTestVector(
    vector: EmergencyAccessVector,
    grant: SeedGrant,
  ): SeededEmergencyAccess {
    const users = testVectors.users.withMasterPassword();
    const grantor = this.seedUserTestVector(users.get(vector.grantorVectorName));
    const grantee = this.seedUserTestVector(users.get(vector.granteeVectorName));

    this.db.emergencyAccess.set(vector.id, {
      id: vector.id,
      grantorId: grantor.userId,
      granteeId: grantee.userId,
      email: grantee.email,
      type: grant.type,
      status: grant.status,
      waitTimeDays: grant.waitTimeDays ?? 1,
      keyEncrypted: vector.grantorUserKeySealedToGrantee,
      inviteToken: "",
    });

    return { id: vector.id, grantor, grantee };
  }

  /**
   * Enrolls an organization member in account recovery with the recorded key of a committed account
   * recovery vector. Seed the organization vector first; this throws if the user is not a member.
   */
  seedAccountRecoveryTestVector(vector: AccountRecoveryVector): void {
    const organization = testVectors.organizations.get(vector.organizationVectorName);
    const member = testVectors.users.get(vector.memberVectorName);

    this.getOrganizationMember(
      organization.organizationId,
      member.account.email,
    ).accountRecoveryKey = vector.accountRecoveryKey;
  }

  /** The newest invite sent to `email`. Throws if there is none. */
  inviteEmailFor(email: string): EmergencyAccessInviteEmail {
    const invites = this.db.emergencyAccess.filter((grant) => grant.email === email);
    const invite = invites.at(-1);
    if (invite === undefined) {
      throw new Error(`no emergency access invite was sent to ${email}`);
    }

    return { id: invite.id, token: invite.inviteToken };
  }

  /**
   * Patches `globalThis.fetch` so the SDK's requests reach the model.
   *
   * Every route is bound to the origin its service answers on, so a request aimed at the wrong
   * service is unmatched rather than quietly served by another service's routes. Call `restore()`
   * on the result in `afterEach`, or the patch outlives the test.
   */
  installFetchHook(): HttpMock {
    return installHttpMock(this.routes());
  }

  /**
   * Every service's routes, each bound to the origin its service answers on. A subclass that adds
   * services overrides this to add their routes to these.
   */
  protected routes(): Routes {
    return {
      ...bindToOrigin(this.api.routes(), API_URL),
      ...bindToOrigin(this.emergencyAccess.routes(), API_URL),
      ...bindToOrigin(this.inviteLinks.routes(), API_URL),
      ...bindToOrigin(this.ssoJitProvisionFinish.routes(), API_URL),
      ...bindToOrigin(this.authRequests.routes(), API_URL),
      ...bindToOrigin(this.identity.routes(), IDENTITY_URL),
      ...bindToOrigin(this.keyConnector.routes(), KEY_CONNECTOR_URL),
      ...bindToOrigin(this.attachmentStorage.routes(), ATTACHMENTS_URL),
    };
  }
}
