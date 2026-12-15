// No Kotlin or Swift counterpart: `make_account_recovery_master_password` is only exported to WASM,
// and these tests need the server and client emulators, which only `e2e/wasm` has.
import {
  isAccountRecoveryMasterPasswordError,
  OrganizationUserType,
  PureCrypto,
} from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import { IGNORED_FIELDS, validateVault } from "../../client-emulator/validate";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { rotateByPassword } from "../user-crypto-management/rotate-helpers";
import { rejection } from "../utils";

const TIMEOUT = 120_000;

const ORGANIZATION_VECTOR = testVectors.organizations.get("example-org");
const ORGANIZATION_ID = ORGANIZATION_VECTOR.organizationId;

/**
 * The account recovery administrator: a member of {@link ORGANIZATION_VECTOR} that the seed makes
 * its Owner. It is not enrolled in account recovery.
 */
const ADMINISTRATOR_VECTOR = testVectors.users.withMasterPassword().get("v1-pbkdf2-password");

/**
 * A member of {@link ORGANIZATION_VECTOR} with a V1 user key, enrolled in account recovery by the
 * seed.
 */
const V1_USER_KEY_MEMBER_VECTOR = testVectors.users
  .withMasterPassword()
  .get("v1-argon2id-password");

/**
 * A member of {@link ORGANIZATION_VECTOR} with a V2 user key, enrolled in account recovery by the
 * seed.
 */
const V2_USER_KEY_MEMBER_VECTOR = testVectors.users.withMasterPassword().get("v2-argon2id-blob");

type PasswordVector = typeof V1_USER_KEY_MEMBER_VECTOR;

const NEW_MASTER_PASSWORD = "recovered-master-password";

/** A rotation re-encrypts the cipher keys. */
const ROTATED_FIELDS = [...IGNORED_FIELDS, "key"];

describe("account recovery by an administrator", () => {
  let harness: TestHarness;

  beforeEach(() => {
    harness = testHarness();
  }, TIMEOUT);

  afterEach(() => harness.restore());

  function seedOrganization() {
    const seeded = harness.server.seedOrganizationTestVector(ORGANIZATION_VECTOR, {
      roles: { [ADMINISTRATOR_VECTOR.name]: OrganizationUserType.Owner },
    });
    for (const enrollment of ["v1-argon2id", "v2-argon2id"]) {
      harness.server.seedAccountRecoveryTestVector(testVectors.accountRecovery.get(enrollment));
    }

    return seeded;
  }

  async function unlock(vector: PasswordVector, password: string): Promise<ClientEmulator> {
    const client = harness.newClientEmulator();
    await client.login(vector.account.email, LoginMethod.Password, password);
    await client.unlock(password);

    return client;
  }

  /**
   * Upgrades the member to user encryption V2, which leaves its account recovery key
   * on the V1 user key.
   */
  async function upgradeToUserEncryptionV2(vector: PasswordVector): Promise<void> {
    const member = await unlock(vector, vector.account.password);
    await rotateByPassword(
      member.getPasswordManagerClient(),
      vector.account.password,
      "CreateIfNeeded",
    );
  }

  function membership(vector: PasswordVector) {
    return harness.server.getOrganizationMember(ORGANIZATION_ID, vector.account.email);
  }

  /**
   * The member's current user key: the recorded user key, or after an upgrade to user encryption
   * V2, the V2 user key that the membership's V2 upgrade token wraps with the recorded V1 user key.
   */
  function currentUserKey(vector: PasswordVector, upgraded: boolean): Buffer {
    const recordedUserKey = Buffer.from(vector.rawCryptographicState.userKey, "base64");
    if (!upgraded) {
      return recordedUserKey;
    }

    const wrappedV2UserKey = String(membership(vector).v2UpgradeToken!.wrapped_user_key_2);
    return Buffer.from(PureCrypto.unwrap_symmetric_key(wrappedV2UserKey, recordedUserKey));
  }

  for (const { name, member, upgradeFirst, ignoredFields } of [
    {
      name: "a member with a V1 user key",
      member: V1_USER_KEY_MEMBER_VECTOR,
      upgradeFirst: false,
      ignoredFields: [],
    },
    {
      name: "a member with a V2 user key",
      member: V2_USER_KEY_MEMBER_VECTOR,
      upgradeFirst: false,
      ignoredFields: [],
    },
    {
      name: "a member upgraded to user encryption V2",
      member: V1_USER_KEY_MEMBER_VECTOR,
      upgradeFirst: true,
      ignoredFields: ROTATED_FIELDS,
    },
  ]) {
    it(
      `recovers the account of ${name} with a new master password`,
      async () => {
        const seeded = seedOrganization();
        if (upgradeFirst) {
          await upgradeToUserEncryptionV2(member);
          // The account recovery key holds the V1 user key, and the membership's V2 upgrade token
          // leads from it to the V2 user key.
          expect(membership(member).v2UpgradeToken).toBeDefined();
        }
        const account = harness.server.getUser(member.account.email);
        const { kdf, masterPasswordUnlock: unlockDataBefore } = account;

        // 1. The administrator recovers the member's account
        const administrator = await unlock(
          ADMINISTRATOR_VECTOR,
          ADMINISTRATOR_VECTOR.account.password,
        );
        await administrator.recoverOrganizationMemberAccount(
          ORGANIZATION_ID,
          membership(member).organizationUserId,
          NEW_MASTER_PASSWORD,
        );

        // 2. Verify server state: the new master password unlock data wraps the member's current
        //    user key, with the member's KDF settings and salt
        const unlockData = account.masterPasswordUnlock!;
        expect(account.kdf).toEqual(kdf);
        expect(unlockData.salt).toBe(unlockDataBefore!.salt);
        expect(
          Buffer.from(
            PureCrypto.decrypt_user_key_with_master_password(
              String(unlockData.masterKeyWrappedUserKey),
              NEW_MASTER_PASSWORD,
              unlockData.salt,
              unlockData.kdf,
            ),
          ),
        ).toEqual(currentUserKey(member, upgradeFirst));

        // 3. Verify server state: the old master password does not log in
        await expect(
          harness
            .newClientEmulator()
            .login(member.account.email, LoginMethod.Password, member.account.password),
        ).rejects.toBeDefined();

        // 4. Verify server state: the member logs in with the new master password and decrypts its
        //    vault
        const recovered = await unlock(member, NEW_MASTER_PASSWORD);
        const own = seeded.members[member.name].seed;
        await validateVault(
          recovered,
          {
            ...own,
            vault: {
              ciphers: [...(own.vault?.ciphers ?? []), ...(seeded.seed.vault?.ciphers ?? [])],
              folders: own.vault?.folders,
            },
          },
          ignoredFields,
        );
      },
      TIMEOUT,
    );
  }

  it(
    "does not change the master password of a member whose membership V2 upgrade token was tampered with",
    async () => {
      seedOrganization();
      await upgradeToUserEncryptionV2(V1_USER_KEY_MEMBER_VECTOR);
      const membershipV2UpgradeToken = membership(V1_USER_KEY_MEMBER_VECTOR).v2UpgradeToken!;
      membership(V1_USER_KEY_MEMBER_VECTOR).v2UpgradeToken = {
        wrapped_user_key_1: membershipV2UpgradeToken.wrapped_user_key_2,
        wrapped_user_key_2: membershipV2UpgradeToken.wrapped_user_key_1,
      };
      const account = harness.server.getUser(V1_USER_KEY_MEMBER_VECTOR.account.email);
      const { masterPasswordUnlock, masterPasswordAuthenticationHash } = account;

      // 1. The administrator recovers the member's account
      const administrator = await unlock(
        ADMINISTRATOR_VECTOR,
        ADMINISTRATOR_VECTOR.account.password,
      );
      const error = await rejection(
        administrator.recoverOrganizationMemberAccount(
          ORGANIZATION_ID,
          membership(V1_USER_KEY_MEMBER_VECTOR).organizationUserId,
          NEW_MASTER_PASSWORD,
        ),
        isAccountRecoveryMasterPasswordError,
      );

      // 2. Verify the SDK refused the membership's V2 upgrade token and the server kept the
      //    member's master password
      expect(error.variant).toBe("UpgradeTokenUnwrapFailed");
      expect(harness.requests.some((request) => request.route.endsWith("/recover-account"))).toBe(
        false,
      );
      expect(account.masterPasswordUnlock).toBe(masterPasswordUnlock);
      expect(account.masterPasswordAuthenticationHash).toBe(masterPasswordAuthenticationHash);
    },
    TIMEOUT,
  );
});
