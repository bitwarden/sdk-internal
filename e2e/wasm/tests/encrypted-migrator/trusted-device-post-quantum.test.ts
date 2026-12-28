/**
 * The encrypted migrator is only in the WASM bindings, so the Swift and Kotlin suites have no
 * counterpart of these tests.
 */
import {
  reset_test_encrypted_migrator_scheduler,
  set_test_encrypted_migrator_scheduler,
} from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import { IGNORED_FIELDS, validateVault } from "../../client-emulator/validate";
import { testHarness, type TestHarness } from "../../test-harness";
import type { UserVector } from "../../vectors/load";
import { testVectors } from "../../vectors/test-vectors";
import { rotateByTrustedDevice } from "../user-crypto-management/rotate-helpers";

const TIMEOUT = 120_000;

const TRIGGER_DELAY_MS = 200;

/** Long enough for a run that the last trigger scheduled to start and finish. */
const SETTLE_MS = TRIGGER_DELAY_MS + 2_000;

const V1_VECTOR = testVectors.users.get("v1-argon2id-tde");
const V2_VECTOR = testVectors.users.get("v2-argon2id-tde");

const PHONE = "phone";
const LAPTOP = "laptop";

const MIGRATE_EXISTING_USERS = new Map([["post-quantum-migrate-existing-users", true]]);

/** An RSA `UnsignedSharedKey` starts with its encryption type, and a composite ML-KEM one does not. */
const RSA_UNSIGNED_SHARED_KEY = /^\d+\./;

const ROTATED_FIELDS = [...IGNORED_FIELDS, "key"];

describe("trusted device post-quantum migration", () => {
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

  /** Seeds an account and its trusted devices, each with an RSA key pair. */
  function seedAccount(vector: UserVector, ...deviceIdentifiers: string[]) {
    const seeded = harness.server.seedUserTestVector(vector);
    const deviceKeys = new Map(
      deviceIdentifiers.map((identifier) => [
        identifier,
        harness.server.seedTrustedDevice(vector, identifier),
      ]),
    );

    return {
      email: seeded.email,
      seed: seeded.seed,
      /** Logs in on a trusted device, and unlocks with its device key. */
      async unlock(
        deviceIdentifier: string,
        featureFlags = new Map<string, boolean>(),
      ): Promise<ClientEmulator> {
        const client = harness.newClientEmulator(deviceIdentifier);
        clients.push(client);
        client.local.featureFlags = featureFlags;
        await client.login(seeded.email, LoginMethod.Unimplemented);
        await client.storeDeviceKey(deviceKeys.get(deviceIdentifier)!);
        await client.unlockWithDeviceKey();

        return client;
      },
    };
  }

  function requestsTo(route: string): number {
    return harness.requests.filter((request) => request.route === route).length;
  }

  const enrollmentReads = (deviceIdentifier: string) =>
    requestsTo(`GET /devices/identifier/${deviceIdentifier}`);
  const enrollmentWrites = (deviceIdentifier: string) =>
    requestsTo(`PUT /devices/${deviceIdentifier}/keys`);

  /**
   * Whether the server holds an RSA key pair for the device. Read from the emulator, since both key
   * pairs unlock the account the same way.
   */
  function hasRsaKeyPair(email: string, deviceIdentifier: string): boolean {
    return RSA_UNSIGNED_SHARED_KEY.test(
      String(harness.server.getDevice(email, deviceIdentifier).encryptedUserKey),
    );
  }

  async function waitForMigration(email: string, deviceIdentifier: string): Promise<void> {
    await vi.waitFor(() => expect(hasRsaKeyPair(email, deviceIdentifier)).toBe(false), {
      timeout: SETTLE_MS,
      interval: 50,
    });
  }

  async function waitPastTriggerDelay(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
  }

  for (const vector of [V1_VECTOR, V2_VECTOR]) {
    it(
      `${vector.name} gets an ML-KEM key pair for the unlocked device only`,
      async () => {
        const account = seedAccount(vector, PHONE, LAPTOP);

        // 1. Unlock the phone
        const phone = await account.unlock(PHONE, MIGRATE_EXISTING_USERS);
        await waitForMigration(account.email, PHONE);

        // 2. Verify the phone still unlocks with the enrollment it received before the migration
        await phone.lock();
        await phone.unlockWithDeviceKey();
        await validateVault(phone, account.seed, []);

        // 3. Verify the phone unlocks with the new enrollment after a new login
        await validateVault(await account.unlock(PHONE), account.seed, []);

        // 4. Verify the laptop keeps its enrollment, which only the laptop can migrate
        expect(hasRsaKeyPair(account.email, LAPTOP)).toBe(true);
        await validateVault(await account.unlock(LAPTOP), account.seed, []);
      },
      TIMEOUT,
    );

    /**
     * A rotation re-encrypts the enrollments of all trusted devices, whichever key pair they have.
     *
     *   phone   ──unlock(K1)──▶ migrates to ML-KEM ──┐
     *                                                ├──▶ both devices log in ─▶ unlock(K2) ─▶ read
     *   laptop  ──unlock(K1)───────────────▶ rotate ─┘
     *            (stays on RSA)            K1 ─▶ K2
     */
    it(
      `${vector.name} keeps its trusted devices through a user key rotation after a migration`,
      async () => {
        const account = seedAccount(vector, PHONE, LAPTOP);
        const laptop = await account.unlock(LAPTOP);

        // 1. The phone migrates, and the laptop does not
        await account.unlock(PHONE, MIGRATE_EXISTING_USERS);
        await waitForMigration(account.email, PHONE);

        // 2. The laptop rotates the user key. Without a V2 upgrade token, an enrollment for the
        //    previous user key does not unlock the account.
        await rotateByTrustedDevice(laptop.getPasswordManagerClient(), "Skip");

        // 3. Verify both devices unlock with their device keys after a new login
        for (const device of [PHONE, LAPTOP]) {
          await validateVault(await account.unlock(device), account.seed, ROTATED_FIELDS);
        }

        // 4. Verify the rotation kept the key pair of each device
        expect(hasRsaKeyPair(account.email, PHONE)).toBe(false);
        expect(hasRsaKeyPair(account.email, LAPTOP)).toBe(true);
      },
      TIMEOUT,
    );
  }

  /**
   * A device that missed a rotation still holds the previous user key. An enrollment for that key
   * would replace the valid one, so the device migrates only after it syncs.
   *
   *   phone   ──unlock(K1)───────────┬── run: sends no keys ──▶ sync(K2) ──▶ run: migrates
   *                                  │
   *   laptop  ──unlock(K1)─▶ rotate ─┘
   *                         K1 ─▶ K2
   */
  it(
    "migrates a device that missed a user key rotation after its next sync",
    async () => {
      const account = seedAccount(V1_VECTOR, PHONE, LAPTOP);

      // 1. The laptop upgrades the account to V2, while the phone is unlocked on V1
      const phone = await account.unlock(PHONE);
      const laptop = await account.unlock(LAPTOP);
      await rotateByTrustedDevice(laptop.getPasswordManagerClient(), "CreateIfNeeded");

      // 2. Verify a run on the phone reads the enrollment and does not replace it
      await phone.getPasswordManagerClient().platform().load_flags(MIGRATE_EXISTING_USERS);
      phone.getPasswordManagerClient().encrypted_migrator().trigger_background_migrations();
      await waitPastTriggerDelay();
      expect(enrollmentReads(PHONE)).toBe(1);
      expect(enrollmentWrites(PHONE)).toBe(0);

      // 3. Sync the phone, which starts another run
      await phone.sync();
      await waitForMigration(account.email, PHONE);

      // 4. Verify the phone unlocks with the new enrollment after a new login
      await validateVault(await account.unlock(PHONE), account.seed, ROTATED_FIELDS);
    },
    TIMEOUT,
  );

  it(
    "keeps the ML-KEM key pair in a later run",
    async () => {
      const account = seedAccount(V2_VECTOR, PHONE);
      const phone = await account.unlock(PHONE, MIGRATE_EXISTING_USERS);
      await waitForMigration(account.email, PHONE);

      // 1. Sync, which starts another run
      await phone.sync();

      // 2. Verify the run reads the enrollment and does not replace it
      await waitPastTriggerDelay();
      expect(enrollmentReads(PHONE)).toBe(2);
      expect(enrollmentWrites(PHONE)).toBe(1);
    },
    TIMEOUT,
  );

  it(
    "does not enroll a device that is no longer trusted",
    async () => {
      const account = seedAccount(V2_VECTOR, PHONE);
      const phone = await account.unlock(PHONE);
      // Lets the run of the unlock finish before the flag is on
      await waitPastTriggerDelay();

      // 1. The user removes the trust of the phone, which still holds its device key
      harness.server.untrustDevice(account.email, PHONE);

      // 2. Run the migration on the phone
      await phone.getPasswordManagerClient().platform().load_flags(MIGRATE_EXISTING_USERS);
      await phone.sync();

      // 3. Verify the run reads the device and sends no keys
      await waitPastTriggerDelay();
      expect(enrollmentReads(PHONE)).toBe(1);
      expect(enrollmentWrites(PHONE)).toBe(0);
    },
    TIMEOUT,
  );

  it(
    "sends no request without the post-quantum-migrate-existing-users flag",
    async () => {
      const account = seedAccount(V2_VECTOR, PHONE);

      // 1. Unlock without the flag
      await account.unlock(PHONE);

      // 2. Verify the device keeps its RSA key pair
      await waitPastTriggerDelay();
      expect(enrollmentReads(PHONE)).toBe(0);
      expect(hasRsaKeyPair(account.email, PHONE)).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "sends no request on a device without a device key",
    async () => {
      const vector = testVectors.users.withMasterPassword().get("v1-pbkdf2-min-iterations");
      const { email } = harness.server.seedUserTestVector(vector);

      // 1. Unlock a device that was never trusted
      const client = harness.newClientEmulator(PHONE);
      clients.push(client);
      client.local.featureFlags = MIGRATE_EXISTING_USERS;
      await client.login(email, LoginMethod.Password, vector.account.password);
      await client.unlock(vector.account.password);

      // 2. Verify the run sends no request for the device
      await waitPastTriggerDelay();
      expect(enrollmentReads(PHONE)).toBe(0);
      expect(enrollmentWrites(PHONE)).toBe(0);
    },
    TIMEOUT,
  );
});
