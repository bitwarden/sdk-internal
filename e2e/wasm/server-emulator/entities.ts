import type {
  Cipher,
  EncString,
  Folder,
  Kdf,
  KeyId,
  MemberDecryptionType,
  OrganizationUserStatusType,
  OrganizationUserType,
  PolicyType,
  UnsignedSharedKey,
  V2UpgradeToken,
  WrappedAccountCryptographicState,
} from "@bitwarden/sdk-internal";

import type { EmergencyAccessStatusValue, EmergencyAccessTypeValue } from "./dto/emergency-access";

/** Master-password unlock data as the server holds it. */
export interface StoredMasterPasswordUnlock {
  masterKeyWrappedUserKey: EncString;
  salt: string;
  /** The SDK's `Kdf`; the serializers convert it to the server's numeric form on the way out. */
  kdf: Kdf;
  containedKeyId?: string;
}

/** An account's id, so it cannot be swapped for another id. */
export type AccountId = string & { readonly __brand: "AccountId" };

/** An account as the server holds it. */
export interface UserEntity {
  userId: AccountId;
  email: string;
  /** `null` for an account that SSO provisioned and that has not registered its keys yet. */
  accountCryptographicState: WrappedAccountCryptographicState | null;
  /** `null` when {@link accountCryptographicState} is `null`. */
  publicKey: string | null;
  verifyingKey: string | null;
  /** Absent for a V1 account, which has no security state. */
  securityVersion?: number;
  /**
   * The KDF settings of the account's master password, or `null` for an account that has no master
   * password. Prelogin answers with the server's default KDF for `null`, which the server stores for
   * every new account.
   */
  kdf: Kdf | null;
  /**
   * The id of the account's user key.
   *
   * Optional: an account created before key ids existed has none until it backfills one, which is
   * the state `user_key_id_needs_backfill` reports on.
   */
  userKeyId?: KeyId;
  /** `null` for an account with no master password. */
  masterPasswordUnlock: StoredMasterPasswordUnlock | null;
  /**
   * The master password authentication hash the identity service expects, or `null` for an account
   * with no master password.
   */
  masterPasswordAuthenticationHash: string | null;
  /** Set while a V1 to V2 upgrade is outstanding; served in the account's decryption options. */
  upgradeToken?: V2UpgradeToken;
  /** Organization keys sealed to this account, keyed by organization id. */
  organizationKeys: Record<string, string>;
  /** Whether the account has verified its email address. Absent means verified. */
  emailVerified?: boolean;
}

/**
 * A cipher as the server holds it: the encrypted model plus who owns it.
 *
 * Exactly one owner is set. A user cipher lives in one account's vault; an organization cipher is
 * reachable by every member, so it cannot be attributed to the account that happened to create it.
 */
export interface CipherEntity {
  /** The account that owns it, or `null` for an organization cipher. */
  userId: string | null;
  /** The organization that owns it, or `null` for a user cipher. */
  organizationId: string | null;
  cipher: Cipher;
}

/** A folder as the server holds it. Folders are always personal — organizations have collections. */
export interface FolderEntity {
  userId: string;
  folder: Folder;
}

/** A member of an organization, as the server holds it. */
export interface OrganizationMember {
  /** The id an admin addresses the membership by. */
  organizationUserId: string;
  userId: string;
  /** The member's role, which the server authorizes administrative changes by. */
  type: OrganizationUserType;
  /**
   * How far the member has joined. An accepted member belongs to the organization but holds no
   * organization key until it is confirmed, so it cannot reach organization data yet.
   */
  status: OrganizationUserStatusType;
  /** The organization key sealed to this member's public key, `null` until confirmed. */
  organizationKeySealedToMember: string | null;
  /** Present only for a member enrolled in account recovery. */
  accountRecoveryKey?: string;
  /**
   * The id of the user key that {@link accountRecoveryKey} contains.
   *
   * The server stores only an id that it compared with the user's key id, so this is absent for a
   * key stored before the server recorded ids, and for a member whose account has no user key id.
   */
  accountRecoveryKeyContainedKeyId?: KeyId;
  /**
   * Written by a V1 to V2 rotation, which leaves {@link accountRecoveryKey} wrapping the old user
   * key. The membership is pending an admin upgrade while this is set.
   */
  v2UpgradeToken?: V2UpgradeToken;
  /**
   * The name of the member's default collection, encrypted with the organization key. Present only
   * for a member that confirmed itself through an invite link, which names the collection.
   */
  defaultCollectionName?: string;
}

/** A confirmed member, which holds the organization key. */
export type ConfirmedMember = OrganizationMember & {
  status: OrganizationUserStatusType.Confirmed;
  organizationKeySealedToMember: string;
};

/** An organization as the server holds it. */
export interface OrganizationEntity {
  organizationId: string;
  name: string;
  publicKey?: string;
  wrappedPrivateKey?: string;
  organizationKeyId: string | null;
  members: OrganizationMember[];
  /** A disabled organization answers as though it did not exist. */
  enabled: boolean;
  /** Whether the organization's plan includes invite links. */
  useInviteLinks: boolean;
  /** How many members the plan allows, `null` for no limit. */
  seats: number | null;
  /** Whether the organization's plan includes policies. */
  usePolicies: boolean;
  /** Whether the organization's plan includes account recovery. */
  useResetPassword: boolean;
  /** The organization's SSO configuration, absent when it has none. */
  sso?: OrganizationSsoConfig;
}

/** An organization's SSO configuration, as the server holds it. */
export interface OrganizationSsoConfig {
  /** The identifier a member enters to start an SSO login. */
  identifier: string;
  enabled: boolean;
  /** How members decrypt their vault once SSO authenticated them. */
  memberDecryptionType: MemberDecryptionType;
}

/**
 * A device an account logged in from, as the server holds it.
 *
 * The three keys are the device's trusted device encryption (TDE) enrollment. All of them are
 * absent until the account trusts the device.
 */
export interface DeviceEntity {
  id: string;
  userId: AccountId;
  /** The identifier the client generated for itself, unique per account. */
  identifier: string;
  name: string;
  /** The numeric `DeviceType`. */
  type: number;
  creationDate: string;
  /** The user key, encapsulated to the device's public key. */
  encryptedUserKey?: UnsignedSharedKey;
  /** The device's public key, encrypted with the user key. */
  encryptedPublicKey?: EncString;
  /** The device's private key, encrypted with the device key, which never leaves the device. */
  encryptedPrivateKey?: EncString;
}

/** A device with a TDE enrollment. */
export type TrustedDeviceEntity = DeviceEntity & {
  encryptedUserKey: UnsignedSharedKey;
  encryptedPublicKey: EncString;
  encryptedPrivateKey: EncString;
};

/** An access token's session: the account it authenticates, from the device it was issued to. */
export interface SessionEntity {
  userId: AccountId;
  deviceIdentifier: string;
}

/**
 * An organization's policy, as the server holds it. An organization has at most one policy of each
 * type.
 */
export interface PolicyEntity {
  id: string;
  organizationId: string;
  type: PolicyType;
  enabled: boolean;
  /** The policy's settings, which the server stores as JSON. `null` for a policy with none. */
  data: Record<string, unknown> | null;
  revisionDate: string;
}

/**
 * An organization's invite link, as the server holds it. An organization has at most one, so the
 * table keys on the organization id.
 */
export interface OrganizationInviteLinkEntity {
  id: string;
  /** Generated by the server; invitees present it alongside the secret only the link carries. */
  code: string;
  organizationId: string;
  allowedDomains: string[];
  /** The sealed invite, opaque to the server. */
  invite: string;
  supportsConfirmation: boolean;
  creationDate: string;
  revisionDate: string;
}

/** An emergency access grant, as the server holds it. */
export interface EmergencyAccessEntity {
  id: string;
  grantorId: AccountId;
  /** `null` until the invited account accepts. */
  granteeId: AccountId | null;
  /** The address the grantor invited. */
  email: string;
  type: EmergencyAccessTypeValue;
  status: EmergencyAccessStatusValue;
  waitTimeDays: number;
  /** The grantor's user key sealed to the grantee, `null` until the grantor confirms. */
  keyEncrypted: UnsignedSharedKey | null;
  /** The token the invite email carries, which the grantee accepts with. */
  inviteToken: string;
}

/**
 * A request from a device that is logged in but cannot unlock, as the server holds it.
 *
 * Only admin approval requests are modelled, so every request belongs to an organization. The
 * server's other types, where the member's own devices answer, carry none.
 */
export interface AuthRequestEntity {
  id: string;
  userId: AccountId;
  organizationId: string;
  /** The requesting device's public key: base64, SPKI DER. */
  publicKey: string;
  requestDeviceIdentifier: string;
  /**
   * The device type's display name (`Android`, `Chrome`…), which is what the server serves. The
   * server stores the numeric `DeviceType` and looks the name up on the way out.
   */
  requestDeviceType: string;
  /** The numeric `DeviceType` the device sent. */
  requestDeviceTypeValue: number;
  requestIpAddress: string;
  requestCountryName: string | null;
  /** The code the device chose. The server holds it; an admin never sees it. */
  accessCode: string;
  creationDate: string;
  /** The user key an admin shared with the device, encapsulated to its public key. */
  key: string | null;
  /** `true` or `false` once an admin answered, `null` before. */
  approved: boolean | null;
  responseDate: string | null;
}
