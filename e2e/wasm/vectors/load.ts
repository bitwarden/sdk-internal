// Reading the committed vectors in `/test-vectors`.
//
// A vector is an account's definition: the ciphertext a server would serve, and the plaintext it
// must decrypt to. The types here are declared rather than inferred from the JSON, so a vector that
// drifts from the shape the harness expects fails to compile at the use site instead of loading as
// `any` and producing a decryption error twenty frames away.

import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type {
  Cipher,
  CipherView,
  Collection,
  CollectionView,
  EncString,
  Folder,
  FolderView,
  InitUserCryptoMethod,
  Kdf,
  KeyId,
  OrganizationId,
  PublicKey,
  Send,
  SendView,
  SymmetricKey,
  UnsignedSharedKey,
  UserId,
  V2UpgradeToken,
  WrappedAccountCryptographicState,
} from "@bitwarden/sdk-internal";

import type { SeedAccount, SeedOrganization } from "../server-emulator/server-emulator";

const VECTORS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../../../test-vectors");

/** The server's default, for a vector that records no KDF. */
const DEFAULT_KDF: Kdf = { pBKDF2: { iterations: 600_000 } };

/**
 * Plaintext signature keys, base64 COSE. The SDK exports no type for these, so they are branded
 * here to keep them from being swapped for each other or for any other string.
 */
export type SigningKey = string & { readonly __brand: "SigningKey" };
export type VerifyingKey = string & { readonly __brand: "VerifyingKey" };

/** Plaintext private key in PKCS#8 DER, base64. The SDK exports no type for this, so it is branded here to keep it from being swapped for any other string. */
export type PrivateKey = string & { readonly __brand: "PrivateKey" };

/** The plaintext a vector records for its own key material, for asserting what a client derived. */
export interface RawCryptographicStateVector {
  userKey: SymmetricKey;
  userKeyId: KeyId | null;
  /** RFC 9679 thumbprint of the user key, lowercase hex. */
  userKeyThumbprint: string;
  privateKey: PrivateKey;
  publicKey: PublicKey;
  signingKey: SigningKey | null;
  verifyingKey: VerifyingKey | null;
  signingKeyId: KeyId | null;
  /** RFC 9679 thumbprint of the user's signature keypair, lowercase hex. */
  signingKeyThumbprint: string | null;
  fingerprint: string;
}

/**
 * Which generation of attachment key an attachment was recorded with.
 *
 * - `V0`: no attachment key, on a cipher with no cipher key; contents sealed under the user/org key.
 * - `V1`: an attachment key of its own, wrapped by the user/org key, on a cipher with no cipher key.
 * - `V2`: an attachment key of its own, wrapped by the cipher key.
 */
export type AttachmentVersion = "V0" | "V1" | "V2";

export interface CipherKeysVector {
  cipherKey: string | null;
  cipherKeyId: KeyId | null;
  attachments: Record<
    string,
    { version: AttachmentVersion; key: string | null; keyId: KeyId | null }
  >;
}

/** One vault item: the ciphertext the server serves, and the plaintext it must decrypt to. */
export interface VectorItem<Enc, Dec> {
  id: string;
  encrypted: Enc;
  decrypted: Dec;
}

export interface CipherVectorItem extends VectorItem<Cipher, CipherView> {
  /** True when the item is sealed as one blob rather than field by field. */
  blobEncrypted: boolean;
  keys: CipherKeysVector;
}

export interface VaultVector {
  ciphers: CipherVectorItem[];
  folders?: VectorItem<Folder, FolderView>[];
  sends: VectorItem<Send, SendView>[];
  collections?: VectorItem<Collection, CollectionView>[];
}

export interface UserVector {
  name: string;
  description: string;
  account: {
    userId: UserId;
    email: string;
    password?: string;
    kdf?: Kdf;
    securityVersion?: number;
    accountCryptographicState: WrappedAccountCryptographicState;
    upgradeToken?: V2UpgradeToken;
    organizationKeys?: Record<string, UnsignedSharedKey>;
  };
  unlockMethods: InitUserCryptoMethod[];
  /** Absent for an account with no master password. */
  masterPasswordAuthenticationHash?: string;
  rawCryptographicState: RawCryptographicStateVector;
  vault: VaultVector;
}

/** A user vector whose account has a master password. */
export type MasterPasswordUserVector = UserVector & { account: { password: string } };

export interface OrganizationMemberVector {
  /** Name of the user vector this member is. */
  userVectorName: string;
  organizationKeySealedToMember: UnsignedSharedKey;
}

export interface OrganizationVector {
  name: string;
  description: string;
  organizationId: OrganizationId;
  organizationKey: SymmetricKey;
  organizationKeyId: KeyId | null;
  publicKey?: PublicKey;
  wrappedPrivateKey?: EncString;
  members: OrganizationMemberVector[];
  vault: VaultVector;
}

export interface EmergencyAccessVector {
  name: string;
  description: string;
  id: string;
  /** Name of the user vector granting emergency access. */
  grantorVectorName: string;
  /** Name of the user vector receiving emergency access. */
  granteeVectorName: string;
  granteePublicKey: PublicKey;
  grantorUserKeySealedToGrantee: UnsignedSharedKey;
}

/** An organization member's enrollment in the organization's account recovery. */
export interface AccountRecoveryVector {
  name: string;
  description: string;
  /** Name of the organization vector the member is enrolled in. */
  organizationVectorName: string;
  /** Name of the user vector of the enrolled member. */
  memberVectorName: string;
  /** The member's user key, sealed to the organization's public key. */
  accountRecoveryKey: UnsignedSharedKey;
}

function loadDir<T extends { name: string }>(subdir: string): T[] {
  const directory = join(VECTORS_DIR, subdir);
  const files = readdirSync(directory)
    .filter((name) => name.endsWith(".json"))
    .sort();

  if (files.length === 0) {
    throw new Error(`no vectors in ${directory}`);
  }

  return files.map((file) => JSON.parse(readFileSync(join(directory, file), "utf8")) as T);
}

/**
 * An auth request unlock method as committed before `AuthRequestMethod` was removed:
 * `{ authRequest: { request_private_key, method: { userKey: { protected_user_key } } } }`.
 */
interface LegacyAuthRequestMethod {
  authRequest: {
    request_private_key: string;
    method: { userKey: { protected_user_key: UnsignedSharedKey } };
  };
}

/** The unlock method in the shape the SDK takes today. Vectors stay as committed. */
function currentUnlockMethod(method: InitUserCryptoMethod): InitUserCryptoMethod {
  if (!("authRequest" in method) || !("method" in method.authRequest)) {
    return method;
  }

  const legacy = (method as unknown as LegacyAuthRequestMethod).authRequest;
  return {
    authRequest: {
      request_private_key: legacy.request_private_key,
      protected_user_key: legacy.method.userKey.protected_user_key,
    },
  };
}

export const loadUserVectors = (): UserVector[] =>
  loadDir<UserVector>("users").map((vector) => ({
    ...vector,
    unlockMethods: vector.unlockMethods.map(currentUnlockMethod),
  }));
export const loadOrganizationVectors = (): OrganizationVector[] =>
  loadDir<OrganizationVector>("organizations");
export const loadEmergencyAccessVectors = (): EmergencyAccessVector[] =>
  loadDir<EmergencyAccessVector>("emergency-access");
export const loadAccountRecoveryVectors = (): AccountRecoveryVector[] =>
  loadDir<AccountRecoveryVector>("account-recovery");

/** The named vector, or a listing of what is available. */
function userVector(vectors: UserVector[], name: string): UserVector {
  const found = vectors.find((vector) => vector.name === name);
  if (found === undefined) {
    throw new Error(`no user vector ${name}; have ${vectors.map((v) => v.name).join(", ")}`);
  }
  return found;
}

/** Whether the vector's account has a master password. */
export const hasMasterPassword = (vector: UserVector): vector is MasterPasswordUserVector =>
  vector.account.password !== undefined;

/** The variant tag of an unlock method, for naming a test case. */
export function unlockMethodName(method: InitUserCryptoMethod): string {
  const [name] = Object.keys(method);
  if (name === undefined) {
    throw new Error("unlock method has no variant");
  }
  return name;
}

/** A user vector as the server emulator seeds it. */
export function toSeedAccount(vector: UserVector): SeedAccount {
  const raw = vector.rawCryptographicState;

  return {
    name: vector.name,
    account: {
      userId: vector.account.userId,
      email: vector.account.email,
      kdf: vector.account.kdf ?? DEFAULT_KDF,
      securityVersion: vector.account.securityVersion,
      // A V2 account's user key carries a key id from the start, so the server has always had one.
      ...(raw.userKeyId === null ? {} : { userKeyId: raw.userKeyId }),
      accountCryptographicState: vector.account.accountCryptographicState,
      upgradeToken: vector.account.upgradeToken ?? undefined,
      organizationKeys: vector.account.organizationKeys ?? undefined,
    },
    unlockMethods: vector.unlockMethods,
    masterPasswordAuthenticationHash: vector.masterPasswordAuthenticationHash,
    rawCryptographicState: {
      userKey: raw.userKey,
      privateKey: raw.privateKey,
      publicKey: raw.publicKey,
      verifyingKey: raw.verifyingKey,
    },
    vault: {
      ciphers: vector.vault.ciphers,
      folders: vector.vault.folders,
    },
  };
}

/**
 * An organization vector as the server emulator seeds it.
 *
 * Members are recorded by user-vector name; the emulator resolves them by email, so the referenced
 * vectors are looked up here.
 */
export function toSeedOrganization(
  vector: OrganizationVector,
  users: UserVector[] = loadUserVectors(),
): SeedOrganization {
  return {
    organizationId: vector.organizationId,
    name: vector.name,
    publicKey: vector.publicKey,
    wrappedPrivateKey: vector.wrappedPrivateKey,
    organizationKeyId: vector.organizationKeyId,
    members: vector.members.map((member) => ({
      userEmail: userVector(users, member.userVectorName).account.email,
      organizationKeySealedToMember: member.organizationKeySealedToMember,
    })),
    vault: { ciphers: vector.vault.ciphers },
  };
}
