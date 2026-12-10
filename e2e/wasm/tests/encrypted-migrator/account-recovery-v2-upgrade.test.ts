import {
  OrganizationUserType,
  PureCrypto,
  reset_test_encrypted_migrator_scheduler,
  set_test_encrypted_migrator_scheduler,
  type UnsignedSharedKey,
  UnsignedSharedKeyNamespace,
} from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import type { OrganizationMember } from "../../server-emulator/entities";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { asKeyId } from "../type-assertion-helpers";
import { rotateByPassword } from "../user-crypto-management/rotate-helpers";

const TIMEOUT = 120_000;

/** Long enough for the unlock to load the organization keys before the run. */
const TRIGGER_DELAY_MS = 200;

/** Long enough for a run that the last trigger scheduled to start and finish. */
const SETTLE_MS = TRIGGER_DELAY_MS + 2_000;

const ORGANIZATION_VECTOR = testVectors.organizations.get("example-org");
const ORGANIZATION_ID = String(ORGANIZATION_VECTOR.organizationId);

/** A member of {@link ORGANIZATION_VECTOR} that is not enrolled in account recovery. */
const ADMIN_VECTOR = testVectors.users.withMasterPassword().get("v1-pbkdf2-password");

/**
 * A member of {@link ORGANIZATION_VECTOR} with a V1 user key, enrolled in account recovery by the
 * seed.
 */
const MEMBER_VECTOR = testVectors.users.withMasterPassword().get("v1-argon2id-password");

type PasswordVector = typeof MEMBER_VECTOR;

const PENDING_ROUTE = `GET /organizations/${ORGANIZATION_ID}/users/keys/pending-v2-upgrades`;
const UPGRADES_ROUTE = `POST /organizations/${ORGANIZATION_ID}/users/keys/v2-upgrades`;

const FORCE_UPGRADE_V2 = new Map([["force-upgrade-v2-encryption", true]]);

const NEW_MASTER_PASSWORD = "recovered-master-password";

/** A well-formed key id of a key that no account holds. */
const UNRELATED_KEY_ID = "000102030405060708090a0b0c0d0e0f";

interface PostedUpgrades {
  upgrades: { organizationUserId: string; userKeyId: string; accountRecoveryKey?: string | null }[];
}

describe("account recovery V2 upgrade migration", () => {
  let harness: TestHarness;
  /** The scheduler does not run the migrations of a dropped client, so the tests keep theirs. */
  let clients: ClientEmulator[];

  beforeEach(() => {
    harness = testHarness();
    clients = [];
    set_test_encrypted_migrator_scheduler(undefined, TRIGGER_DELAY_MS);
  });

  afterEach(() => {
    reset_test_encrypted_migrator_scheduler();
    harness.restore();
  });

  function seedOrganization(adminType: OrganizationUserType): void {
    harness.server.seedOrganizationTestVector(ORGANIZATION_VECTOR, {
      roles: { [ADMIN_VECTOR.name]: adminType },
    });
    harness.server.seedAccountRecoveryTestVector(testVectors.accountRecovery.get("v1-argon2id"));
  }

  async function unlock(
    vector: PasswordVector,
    featureFlags = new Map<string, boolean>(),
  ): Promise<ClientEmulator> {
    const client = harness.newClientEmulator();
    clients.push(client);
    client.local.featureFlags = featureFlags;
    await client.login(vector.account.email, LoginMethod.Password, vector.account.password);
    await client.unlock(vector.account.password);

    return client;
  }

  /** Upgrades the member to V2, which leaves the membership pending an admin upgrade. */
  async function upgradeMemberToV2(): Promise<void> {
    const member = await unlock(MEMBER_VECTOR);
    await rotateByPassword(
      member.getPasswordManagerClient(),
      MEMBER_VECTOR.account.password,
      "CreateIfNeeded",
    );
  }

  function membership(): OrganizationMember {
    return harness.server.getOrganizationMember(ORGANIZATION_ID, MEMBER_VECTOR.account.email);
  }

  function postedUpgrades(): PostedUpgrades[] {
    return harness.requests
      .filter((request) => request.route === UPGRADES_ROUTE)
      .map((request) => request.json<PostedUpgrades>());
  }

  async function waitForUpgrade(): Promise<void> {
    await vi.waitFor(() => expect(membership().v2UpgradeToken).toBeUndefined(), {
      timeout: SETTLE_MS,
      interval: 50,
    });
  }

  async function waitPastTriggerDelay(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
  }

  for (const adminType of [OrganizationUserType.Owner, OrganizationUserType.Admin]) {
    it(
      `upgrades the account recovery key of a member after an unlock of an ${OrganizationUserType[adminType]}`,
      async () => {
        seedOrganization(adminType);
        await upgradeMemberToV2();
        const pending = membership();
        const v1AccountRecoveryKey = pending.accountRecoveryKey;

        // 1. Unlock the admin
        await unlock(ADMIN_VECTOR, FORCE_UPGRADE_V2);

        // 2. Verify the server stores a new account recovery key for the current user key
        await waitForUpgrade();
        const upgraded = membership();
        expect(upgraded.accountRecoveryKey).toEqual(expect.any(String));
        expect(upgraded.accountRecoveryKey).not.toBe(v1AccountRecoveryKey);
        expect(postedUpgrades()).toEqual([
          {
            upgrades: [
              {
                organizationUserId: pending.organizationUserId,
                userKeyId: harness.server.getUser(MEMBER_VECTOR.account.email).userKeyId,
                accountRecoveryKey: upgraded.accountRecoveryKey,
              },
            ],
          },
        ]);
      },
      TIMEOUT,
    );
  }

  it(
    "upgrades the account recovery key of a member whose account an administrator recovered",
    async () => {
      seedOrganization(OrganizationUserType.Owner);
      await upgradeMemberToV2();

      // 1. The administrator recovers the member's account. Without the
      //    force-upgrade-v2-encryption flag, the encrypted migrator does not run yet.
      const recovering = await unlock(ADMIN_VECTOR);
      await recovering.recoverOrganizationMemberAccount(
        ORGANIZATION_VECTOR.organizationId,
        membership().organizationUserId,
        NEW_MASTER_PASSWORD,
      );

      // 2. Unlock the administrator with the flag
      await unlock(ADMIN_VECTOR, FORCE_UPGRADE_V2);

      // 3. Verify the new account recovery key holds the user key that the new master password
      //    unlocks
      await waitForUpgrade();
      const unlockData = harness.server.getUser(MEMBER_VECTOR.account.email).masterPasswordUnlock!;
      const userKey = PureCrypto.decrypt_user_key_with_master_password(
        String(unlockData.masterKeyWrappedUserKey),
        NEW_MASTER_PASSWORD,
        unlockData.salt,
        unlockData.kdf,
      );
      const organizationPrivateKey = PureCrypto.unwrap_public_key_encryption_private_key(
        String(ORGANIZATION_VECTOR.wrappedPrivateKey),
        Buffer.from(String(ORGANIZATION_VECTOR.organizationKey), "base64"),
      );
      const recoveredUserKey = PureCrypto.decapsulate_key_unsigned(
        membership().accountRecoveryKey! as unknown as UnsignedSharedKey,
        organizationPrivateKey,
        UnsignedSharedKeyNamespace.AccountRecovery,
      );
      // `SymmetricKey` is exposed across the FFI as a base64-encoded `Tagged<string>`.
      expect(Buffer.from(recoveredUserKey as unknown as string, "base64")).toEqual(
        Buffer.from(userKey),
      );
    },
    TIMEOUT,
  );

  for (const adminType of [OrganizationUserType.Custom, OrganizationUserType.User]) {
    it(
      `sends no request after an unlock of a ${OrganizationUserType[adminType]}`,
      async () => {
        seedOrganization(adminType);
        await upgradeMemberToV2();

        // 1. Unlock the member that cannot upgrade account recovery keys
        await unlock(ADMIN_VECTOR, FORCE_UPGRADE_V2);

        // 2. Verify the membership stays pending
        await waitPastTriggerDelay();
        expect(harness.requests.some((request) => request.route === PENDING_ROUTE)).toBe(false);
        expect(membership().v2UpgradeToken).toBeDefined();
      },
      TIMEOUT,
    );
  }

  it(
    "sends no request without the force-upgrade-v2-encryption flag",
    async () => {
      seedOrganization(OrganizationUserType.Owner);
      await upgradeMemberToV2();

      // 1. Unlock the owner without the flag
      await unlock(ADMIN_VECTOR);

      // 2. Verify the membership stays pending
      await waitPastTriggerDelay();
      expect(harness.requests.some((request) => request.route === PENDING_ROUTE)).toBe(false);
      expect(membership().v2UpgradeToken).toBeDefined();
    },
    TIMEOUT,
  );

  it(
    "sends no upgrades in a later run",
    async () => {
      seedOrganization(OrganizationUserType.Owner);
      await upgradeMemberToV2();
      const owner = await unlock(ADMIN_VECTOR, FORCE_UPGRADE_V2);
      await waitForUpgrade();
      const upgraded = membership().accountRecoveryKey;

      // 1. Sync the owner, which starts another run
      await owner.sync();

      // 2. Verify the run reads no pending membership and changes nothing
      await vi.waitFor(
        () =>
          expect(
            harness.requests.filter((request) => request.route === PENDING_ROUTE),
          ).toHaveLength(2),
        { timeout: SETTLE_MS, interval: 50 },
      );
      expect(postedUpgrades()).toHaveLength(1);
      expect(membership().accountRecoveryKey).toBe(upgraded);
    },
    TIMEOUT,
  );

  for (const { name, corrupt } of [
    {
      name: "an upgrade token whose halves do not match",
      corrupt: (member: OrganizationMember) => {
        const token = member.v2UpgradeToken!;
        member.v2UpgradeToken = {
          wrapped_user_key_1: token.wrapped_user_key_2,
          wrapped_user_key_2: token.wrapped_user_key_1,
        };
      },
    },
    {
      name: "a malformed account recovery key",
      corrupt: (member: OrganizationMember) => {
        member.accountRecoveryKey = "not an encapsulated key";
      },
    },
  ]) {
    it(
      `unenrolls a member with ${name}`,
      async () => {
        seedOrganization(OrganizationUserType.Owner);
        await upgradeMemberToV2();
        corrupt(membership());

        // 1. Unlock the owner
        await unlock(ADMIN_VECTOR, FORCE_UPGRADE_V2);

        // 2. Verify the owner sent the membership without a key, which unenrolls the member
        await waitForUpgrade();
        expect(postedUpgrades()[0].upgrades[0]).not.toHaveProperty("accountRecoveryKey");
        expect(membership().accountRecoveryKey).toBeUndefined();
      },
      TIMEOUT,
    );
  }

  it(
    "SECURITY: unenrolls a member whose user key id does not match the upgrade token",
    async () => {
      seedOrganization(OrganizationUserType.Owner);
      await upgradeMemberToV2();
      harness.server.getUser(MEMBER_VECTOR.account.email).userKeyId = asKeyId(UNRELATED_KEY_ID);

      // 1. Unlock the owner
      await unlock(ADMIN_VECTOR, FORCE_UPGRADE_V2);

      // 2. Verify the owner sent the membership without a key, which unenrolls the member
      await waitForUpgrade();
      const [upgrade] = postedUpgrades()[0].upgrades;
      expect(upgrade.userKeyId).toBe(UNRELATED_KEY_ID);
      expect(upgrade).not.toHaveProperty("accountRecoveryKey");
      expect(membership().accountRecoveryKey).toBeUndefined();
    },
    TIMEOUT,
  );
});
