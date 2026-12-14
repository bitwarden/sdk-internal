// The Swift and Kotlin suites have counterparts of the tests that need no server or client
// emulator: the master password unlock, the PIN unlock after a restart, the unlock with the user
// key, and the failed unlock with the master password. The other tests need the emulators, which
// only `e2e/wasm` has.

import {
  isEncryptionSettingsError,
  PureCrypto,
  type B64,
  type EncString,
  type ExpectedLocalAccountSettings,
  type InitUserCryptoMethod,
  type LocalAccountSettingsComparison,
  OrganizationUserType,
} from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import { KEY_CONNECTOR_URL } from "../../server-emulator/urls";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { rotateByPassword } from "../user-crypto-management/rotate-helpers";
import { rejection, TEST_PIN } from "../utils";

const TIMEOUT = 120_000;

/** A master password account with a V1 user key, enrolled in account recovery by its seed. */
const MASTER_PASSWORD_VECTOR = testVectors.users.withMasterPassword().get("v1-argon2id-password");

/**
 * Another master password account: the Owner that recovers the account of
 * {@link MASTER_PASSWORD_VECTOR}, and the account whose settings do not unseal on its device.
 */
const OTHER_MASTER_PASSWORD_VECTOR = testVectors.users
  .withMasterPassword()
  .get("v1-pbkdf2-password");

const KEY_CONNECTOR_VECTOR = testVectors.users.get("v1-pbkdf2-key-connector");

const TDE_VECTOR = testVectors.users.get("v1-argon2id-tde");

const ORGANIZATION_VECTOR = testVectors.organizations.get("example-org");

const NEW_MASTER_PASSWORD = "recovered-master-password";

const V1_USER_KEY_BYTES = 64;

/** The unlock method of `vector` with the key `name`, as the vector records it. */
function unlockMethod<K extends string>(
  vector: { unlockMethods: InitUserCryptoMethod[] },
  name: K,
): Extract<InitUserCryptoMethod, Record<K, unknown>> {
  const method = vector.unlockMethods.find((candidate) => name in candidate);
  if (method === undefined) {
    throw new Error(`the vector does not record a ${name} unlock`);
  }

  return method as Extract<InitUserCryptoMethod, Record<K, unknown>>;
}

const KEY_CONNECTOR_UNLOCK = unlockMethod(KEY_CONNECTOR_VECTOR, "keyConnector").keyConnector;

describe("local account settings", () => {
  let harness: TestHarness;

  beforeEach(() => {
    harness = testHarness();
  }, TIMEOUT);

  afterEach(() => harness.restore());

  function compareLocalAccountSettings(
    client: ClientEmulator,
    expected: Partial<ExpectedLocalAccountSettings>,
  ): Promise<LocalAccountSettingsComparison> {
    return client.getPasswordManagerClient().local_account_settings().compare_for_test({
      masterPassword: expected.masterPassword,
      keyConnectorKey: expected.keyConnectorKey,
    });
  }

  async function unlockWithMasterPassword(): Promise<ClientEmulator> {
    harness.server.seedUserTestVector(MASTER_PASSWORD_VECTOR);
    const client = harness.newClientEmulator();
    await client.login(
      MASTER_PASSWORD_VECTOR.account.email,
      LoginMethod.Password,
      MASTER_PASSWORD_VECTOR.account.password,
    );
    await client.unlock(MASTER_PASSWORD_VECTOR.account.password);

    return client;
  }

  /** Sets a PIN that unlocks after a restart, and locks. */
  async function setPinAndLock(client: ClientEmulator): Promise<void> {
    await client
      .getPasswordManagerClient()
      .user_crypto_management()
      .pin_settings()
      .set_pin(TEST_PIN, "BeforeFirstUnlock");
    await client.lock();
  }

  async function loginWithKeyConnector(): Promise<ClientEmulator> {
    harness.server.seedUserTestVector(KEY_CONNECTOR_VECTOR);
    harness.server.keyConnector.seedUserKey(
      KEY_CONNECTOR_VECTOR.account.email,
      KEY_CONNECTOR_UNLOCK.master_key,
    );
    const client = harness.newClientEmulator();
    await client.login(KEY_CONNECTOR_VECTOR.account.email, LoginMethod.Unimplemented);

    return client;
  }

  async function unlockWithKeyConnectorUrl(
    client: ClientEmulator,
    keyConnectorKeyWrappedUserKey: EncString,
  ): Promise<void> {
    await client.unlockWith({
      keyConnectorUrl: {
        url: KEY_CONNECTOR_URL,
        key_connector_key_wrapped_user_key: keyConnectorKeyWrappedUserKey,
      },
    });
  }

  describe("recording", () => {
    it(
      "an unlock with the master password records the master password, sealed",
      async () => {
        // 1. Unlock with the master password
        const client = await unlockWithMasterPassword();

        // 2. Verify the settings hold the master password, and the stored string does not
        expect(
          await compareLocalAccountSettings(client, {
            masterPassword: MASTER_PASSWORD_VECTOR.account.password,
          }),
        ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Absent" });
        expect(await client.bridge.get_local_account_settings()).not.toContain(
          MASTER_PASSWORD_VECTOR.account.password,
        );
      },
      TIMEOUT,
    );

    it(
      "a Key Connector unlock with the Key Connector URL records the Key Connector key, sealed",
      async () => {
        // 1. Unlock with the Key Connector key that the Key Connector server holds
        const client = await loginWithKeyConnector();
        await unlockWithKeyConnectorUrl(client, KEY_CONNECTOR_UNLOCK.user_key);

        // 2. Verify the settings hold the Key Connector key, and the stored string does not
        expect(
          await compareLocalAccountSettings(client, {
            keyConnectorKey: KEY_CONNECTOR_UNLOCK.master_key,
          }),
        ).toEqual({ masterPassword: "Absent", keyConnectorKey: "Matches" });
        expect(await client.bridge.get_local_account_settings()).not.toContain(
          KEY_CONNECTOR_UNLOCK.master_key,
        );
      },
      TIMEOUT,
    );

    /**
     * A master password account that moved to Key Connector: the Key Connector key is the master
     * key, and it unwraps the master key-wrapped user key.
     */
    it(
      "an account with a master password and Key Connector records both",
      async () => {
        // 1. Unlock with the master password
        const client = await unlockWithMasterPassword();
        const unlockData = (await client.bridge.get_masterpassword_unlock_data())!;
        const masterKey = Buffer.from(
          PureCrypto.derive_kdf_material(
            Buffer.from(MASTER_PASSWORD_VECTOR.account.password),
            Buffer.from(unlockData.salt),
            unlockData.kdf,
          ),
        ).toString("base64") as B64;
        harness.server.keyConnector.seedUserKey(MASTER_PASSWORD_VECTOR.account.email, masterKey);
        await client.lock();

        // 2. Unlock with Key Connector
        await unlockWithKeyConnectorUrl(client, unlockData.masterKeyWrappedUserKey);

        // 3. Verify the settings hold both
        expect(
          await compareLocalAccountSettings(client, {
            masterPassword: MASTER_PASSWORD_VECTOR.account.password,
            keyConnectorKey: masterKey,
          }),
        ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Matches" });
      },
      TIMEOUT,
    );

    for (const { name, login, method } of [
      {
        name: "a device key",
        login: TDE_VECTOR,
        method: unlockMethod(TDE_VECTOR, "deviceKey"),
      },
      {
        name: "an auth request",
        login: TDE_VECTOR,
        method: unlockMethod(TDE_VECTOR, "authRequest"),
      },
      {
        name: "a given Key Connector key",
        login: KEY_CONNECTOR_VECTOR,
        method: unlockMethod(KEY_CONNECTOR_VECTOR, "keyConnector"),
      },
    ]) {
      it(
        `an unlock with ${name} records nothing`,
        async () => {
          // 1. Unlock
          harness.server.seedUserTestVector(login);
          const client = harness.newClientEmulator();
          await client.login(login.account.email, LoginMethod.Unimplemented);
          await client.unlockWith(method);

          // 2. Verify the settings hold nothing
          expect(await compareLocalAccountSettings(client, {})).toEqual({
            masterPassword: "Absent",
            keyConnectorKey: "Absent",
          });
        },
        TIMEOUT,
      );
    }
  });

  describe("other unlock methods", () => {
    it(
      "a PIN unlock after a restart keeps the recorded master password",
      async () => {
        // 1. Unlock with the master password, set a PIN, and restart
        const client = await unlockWithMasterPassword();
        await setPinAndLock(client);
        await client.restart();

        // 2. Unlock with the PIN
        await client.unlockWith({ pinState: { pin: TEST_PIN } });

        // 3. Verify the settings hold the master password
        expect(
          await compareLocalAccountSettings(client, {
            masterPassword: MASTER_PASSWORD_VECTOR.account.password,
          }),
        ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Absent" });
      },
      TIMEOUT,
    );

    it(
      "an unlock with the user key keeps the recorded master password",
      async () => {
        // 1. Unlock with the master password, and lock
        const client = await unlockWithMasterPassword();
        await client.lock();

        // 2. Unlock with the user key
        await client.unlockWithUserKey(MASTER_PASSWORD_VECTOR.rawCryptographicState.userKey);

        // 3. Verify the settings hold the master password
        expect(
          await compareLocalAccountSettings(client, {
            masterPassword: MASTER_PASSWORD_VECTOR.account.password,
          }),
        ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Absent" });
      },
      TIMEOUT,
    );

    it(
      "an unlock with a given Key Connector key keeps the recorded Key Connector key",
      async () => {
        // 1. Unlock with the Key Connector URL, and lock
        const client = await loginWithKeyConnector();
        await unlockWithKeyConnectorUrl(client, KEY_CONNECTOR_UNLOCK.user_key);
        await client.lock();

        // 2. Unlock with the Key Connector key that the client gives
        await client.unlockWith({ keyConnector: KEY_CONNECTOR_UNLOCK });

        // 3. Verify the settings hold the Key Connector key
        expect(
          await compareLocalAccountSettings(client, {
            keyConnectorKey: KEY_CONNECTOR_UNLOCK.master_key,
          }),
        ).toEqual({ masterPassword: "Absent", keyConnectorKey: "Matches" });
      },
      TIMEOUT,
    );
  });

  describe("master password changes", () => {
    it(
      "a failed unlock with the master password keeps the recorded master password",
      async () => {
        // 1. Unlock with the master password, set a PIN, and lock
        const client = await unlockWithMasterPassword();
        await setPinAndLock(client);

        // 2. Unlock with a wrong master password
        const error = await rejection(client.unlock("wrong password"), isEncryptionSettingsError);
        expect(error.variant).toBe("Crypto");
        expect(error.message).toBe("Cryptography error, The decryption operation failed");

        // 3. Unlock with the PIN, and verify the settings hold the master password
        await client.unlockWith({ pinState: { pin: TEST_PIN } });
        expect(
          await compareLocalAccountSettings(client, {
            masterPassword: MASTER_PASSWORD_VECTOR.account.password,
          }),
        ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Absent" });
      },
      TIMEOUT,
    );

    /**
     * An Owner recovers the member's account with a new master password. The member's device syncs
     * the new master password unlock data, and unlocks with the new master password.
     */
    it(
      "an unlock with a new master password replaces the recorded one",
      async () => {
        const seeded = harness.server.seedOrganizationTestVector(ORGANIZATION_VECTOR, {
          roles: { [OTHER_MASTER_PASSWORD_VECTOR.name]: OrganizationUserType.Owner },
        });
        harness.server.seedAccountRecoveryTestVector(
          testVectors.accountRecovery.get("v1-argon2id"),
        );

        // 1. The member unlocks with the master password, and locks
        const member = harness.newClientEmulator();
        await member.login(
          MASTER_PASSWORD_VECTOR.account.email,
          LoginMethod.Password,
          MASTER_PASSWORD_VECTOR.account.password,
        );
        await member.unlock(MASTER_PASSWORD_VECTOR.account.password);
        await member.lock();

        // 2. The Owner recovers the member's account with a new master password
        const owner = harness.newClientEmulator();
        await owner.login(
          OTHER_MASTER_PASSWORD_VECTOR.account.email,
          LoginMethod.Password,
          OTHER_MASTER_PASSWORD_VECTOR.account.password,
        );
        await owner.unlock(OTHER_MASTER_PASSWORD_VECTOR.account.password);
        await owner.recoverOrganizationMemberAccount(
          seeded.organizationId,
          harness.server.getOrganizationMember(
            seeded.organizationId,
            MASTER_PASSWORD_VECTOR.account.email,
          ).organizationUserId,
          NEW_MASTER_PASSWORD,
        );

        // 3. The member syncs, and unlocks with the new master password
        await member.sync();
        await member.unlock(NEW_MASTER_PASSWORD);

        // 4. Verify the settings hold the new master password
        expect(
          await compareLocalAccountSettings(member, { masterPassword: NEW_MASTER_PASSWORD }),
        ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Absent" });
      },
      TIMEOUT,
    );
  });

  describe("storage", () => {
    /**
     * The settings are sealed with the local user data key, which stays the same when the user key
     * changes.
     *
     *   device   ──unlock(K1)──lock─────────────────────── sync ─▶ PIN unlock + V2 upgrade token ─▶ K2
     *                                                  │
     *   rotating ──unlock(K1)──rotate──▶ K2 ───────────┘
     */
    it(
      "the settings stay readable on both devices after a V1 to V2 rotation",
      async () => {
        // 1. A device unlocks with the master password, sets a PIN, and locks
        const device = await unlockWithMasterPassword();
        await setPinAndLock(device);

        // 2. A second device unlocks with the master password, and upgrades the account to V2
        const rotatingDevice = harness.newClientEmulator();
        await rotatingDevice.login(
          MASTER_PASSWORD_VECTOR.account.email,
          LoginMethod.Password,
          MASTER_PASSWORD_VECTOR.account.password,
        );
        await rotatingDevice.unlock(MASTER_PASSWORD_VECTOR.account.password);
        await rotateByPassword(
          rotatingDevice.getPasswordManagerClient(),
          MASTER_PASSWORD_VECTOR.account.password,
          "CreateIfNeeded",
        );

        // 3. The first device syncs, and unlocks with the PIN and the V2 upgrade token
        await device.sync();
        await device.unlockWith({ pinState: { pin: TEST_PIN } });

        // 4. Verify both devices hold the V2 user key, so the user key changed, and their settings
        //    hold the master password
        for (const client of [rotatingDevice, device]) {
          const userKey = await client
            .getPasswordManagerClient()
            .crypto()
            .get_user_encryption_key();
          expect(Buffer.from(userKey, "base64").length).toBeGreaterThan(V1_USER_KEY_BYTES);
          expect(
            await compareLocalAccountSettings(client, {
              masterPassword: MASTER_PASSWORD_VECTOR.account.password,
            }),
          ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Absent" });
        }
      },
      TIMEOUT,
    );

    it(
      "an unlock with the master password replaces settings that do not unseal",
      async () => {
        // 1. Another account records its settings
        harness.server.seedUserTestVector(OTHER_MASTER_PASSWORD_VECTOR);
        const otherAccount = harness.newClientEmulator();
        await otherAccount.login(
          OTHER_MASTER_PASSWORD_VECTOR.account.email,
          LoginMethod.Password,
          OTHER_MASTER_PASSWORD_VECTOR.account.password,
        );
        await otherAccount.unlock(OTHER_MASTER_PASSWORD_VECTOR.account.password);
        const otherSettings = await otherAccount.bridge.get_local_account_settings();

        // 2. The device holds settings that its local user data key does not unseal. The test
        //    writes them to the state bridge to simulate corrupt local storage, which a sync never
        //    produces.
        harness.server.seedUserTestVector(MASTER_PASSWORD_VECTOR);
        const client = harness.newClientEmulator();
        await client.login(
          MASTER_PASSWORD_VECTOR.account.email,
          LoginMethod.Password,
          MASTER_PASSWORD_VECTOR.account.password,
        );
        await client.bridge.set_local_account_settings(otherSettings!);

        // 3. Unlock with the master password
        await client.unlock(MASTER_PASSWORD_VECTOR.account.password);

        // 4. Verify the settings hold the master password
        expect(
          await compareLocalAccountSettings(client, {
            masterPassword: MASTER_PASSWORD_VECTOR.account.password,
          }),
        ).toEqual({ masterPassword: "Matches", keyConnectorKey: "Absent" });
      },
      TIMEOUT,
    );
  });
});
