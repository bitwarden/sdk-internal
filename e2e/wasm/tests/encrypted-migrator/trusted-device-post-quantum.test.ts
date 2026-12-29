/**
 * The encrypted migrator is only in the WASM bindings, so the Swift and Kotlin suites have no
 * counterpart of these tests.
 */
import {
  reset_test_encrypted_migrator_scheduler,
  set_test_encrypted_migrator_scheduler,
} from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import { UnlockMigrations } from "../../client-emulator/local-state";
import { IGNORED_FIELDS, validateVault } from "../../client-emulator/validate";
import type { SeededTrustedDevice } from "../../server-emulator/server-emulator";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { rotateByTrustedDevice } from "../user-crypto-management/rotate-helpers";

const TIMEOUT = 60_000;

/** Long enough for a triggered run to finish. The SDK does not report when a run ends. */
const RUN_MS = 1_000;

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
    set_test_encrypted_migrator_scheduler(undefined, 0);
  });

  afterEach(() => {
    reset_test_encrypted_migrator_scheduler();
    harness.restore();
  });

  /** A client that starts no run on its unlock, so that {@link triggerMigrations} starts it. */
  function newClient(deviceIdentifier: string, featureFlags: Map<string, boolean>): ClientEmulator {
    const client = harness.newClientEmulator(deviceIdentifier);
    clients.push(client);
    client.local.unlockMigrations = UnlockMigrations.Disabled;
    client.local.featureFlags = featureFlags;

    return client;
  }

  /** Logs in on a trusted device, and unlocks with its device key. */
  async function unlock(
    device: SeededTrustedDevice,
    featureFlags = MIGRATE_EXISTING_USERS,
  ): Promise<ClientEmulator> {
    const client = newClient(device.identifier, featureFlags);
    await client.login(device.email, LoginMethod.Unimplemented);
    await client.storeDeviceKey(device.deviceKey);
    await client.unlockWithDeviceKey();

    return client;
  }

  function triggerMigrations(client: ClientEmulator): void {
    client.getPasswordManagerClient().encrypted_migrator().trigger_background_migrations();
  }

  async function waitForMigration(device: SeededTrustedDevice): Promise<void> {
    await vi.waitFor(() => expect(hasRsaKeyPair(device)).toBe(false), {
      timeout: 10_000,
      interval: 20,
    });
  }

  async function waitForRun(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, RUN_MS));
  }

  /**
   * Whether the server holds an RSA key pair for the device. Read from the emulator, since both key
   * pairs unlock the account the same way.
   */
  function hasRsaKeyPair({ email, identifier }: SeededTrustedDevice): boolean {
    return RSA_UNSIGNED_SHARED_KEY.test(
      String(harness.server.getDevice(email, identifier).encryptedUserKey),
    );
  }

  function requestsTo(route: string): number {
    return harness.requests.filter((request) => request.route === route).length;
  }

  const enrollmentReads = (deviceIdentifier: string) =>
    requestsTo(`GET /devices/identifier/${deviceIdentifier}`);
  const enrollmentWrites = (deviceIdentifier: string) =>
    requestsTo(`PUT /devices/${deviceIdentifier}/keys`);

  for (const vector of [V1_VECTOR, V2_VECTOR]) {
    it(
      `${vector.name} gets an ML-KEM key pair for the migrated device only`,
      async () => {
        const { seed } = harness.server.seedUserTestVector(vector);
        const phone = harness.server.seedTrustedDevice(vector, PHONE);
        const laptop = harness.server.seedTrustedDevice(vector, LAPTOP);

        // 1. Migrate the phone
        const phoneClient = await unlock(phone);
        triggerMigrations(phoneClient);
        await waitForMigration(phone);

        // 2. Verify the phone still unlocks with the enrollment it received before the migration
        await phoneClient.lock();
        await phoneClient.unlockWithDeviceKey();
        await validateVault(phoneClient, seed, []);

        // 3. Verify the phone unlocks with the new enrollment after a new login
        await validateVault(await unlock(phone), seed, []);

        // 4. Verify the laptop keeps its enrollment, which only the laptop can migrate
        expect(hasRsaKeyPair(laptop)).toBe(true);
        await validateVault(await unlock(laptop), seed, []);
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
        const { seed } = harness.server.seedUserTestVector(vector);
        const phone = harness.server.seedTrustedDevice(vector, PHONE);
        const laptop = harness.server.seedTrustedDevice(vector, LAPTOP);

        // 1. The phone migrates, and the laptop does not
        triggerMigrations(await unlock(phone));
        await waitForMigration(phone);

        // 2. The laptop rotates the user key. Without a V2 upgrade token, an enrollment for the
        //    previous user key does not unlock the account.
        const laptopClient = await unlock(laptop);
        await rotateByTrustedDevice(laptopClient.getPasswordManagerClient(), "Skip");

        // 3. Verify both devices unlock with their device keys after a new login
        for (const device of [phone, laptop]) {
          await validateVault(await unlock(device), seed, ROTATED_FIELDS);
        }

        // 4. Verify the rotation kept the key pair of each device
        expect(hasRsaKeyPair(phone)).toBe(false);
        expect(hasRsaKeyPair(laptop)).toBe(true);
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
      const { seed } = harness.server.seedUserTestVector(V1_VECTOR);
      const phone = harness.server.seedTrustedDevice(V1_VECTOR, PHONE);
      const laptop = harness.server.seedTrustedDevice(V1_VECTOR, LAPTOP);

      // 1. The laptop upgrades the account to V2, while the phone is unlocked on V1
      const phoneClient = await unlock(phone);
      const laptopClient = await unlock(laptop);
      await rotateByTrustedDevice(laptopClient.getPasswordManagerClient(), "CreateIfNeeded");

      // 2. Verify a run on the phone reads the enrollment and does not replace it
      triggerMigrations(phoneClient);
      await waitForRun();
      expect(enrollmentReads(PHONE)).toBe(1);
      expect(enrollmentWrites(PHONE)).toBe(0);

      // 3. Sync the phone, which starts another run
      await phoneClient.sync();
      await waitForMigration(phone);

      // 4. Verify the phone unlocks with the new enrollment after a new login
      await validateVault(await unlock(phone), seed, ROTATED_FIELDS);
    },
    TIMEOUT,
  );

  for (const keyPair of ["RSA", "ML-KEM"] as const) {
    /**
     * The laptop upgrades the account while the phone saves an enrollment for the V1 user key. An
     * RSA enrollment comes from trusting the phone, and an ML-KEM one from this migration.
     *
     *   phone   ──unlock(K1)── enroll(K1) ───────────┐
     *                                                ├──▶ sync(K2) ──▶ run: enrolls for K2
     *   laptop  ──unlock(K1)──────▶ rotate ──────────┘                      │
     *                              K1 ─▶ K2                                 └─▶ rotate K2 ─▶ K3
     */
    it(
      `replaces an ${keyPair} enrollment for the V1 user key after a V2 upgrade`,
      async () => {
        const { seed } = harness.server.seedUserTestVector(V1_VECTOR);
        const phone = harness.server.seedTrustedDevice(V1_VECTOR, PHONE);
        const laptop = harness.server.seedTrustedDevice(V1_VECTOR, LAPTOP);
        const phoneClient = await unlock(phone);
        const laptopClient = await unlock(laptop);
        if (keyPair === "ML-KEM") {
          triggerMigrations(phoneClient);
          await waitForMigration(phone);
        }

        // 1. The laptop upgrades the account, and the enrollment of the phone reaches the server
        //    after the rotation
        const enrollment = { ...harness.server.getDevice(phone.email, PHONE) };
        await rotateByTrustedDevice(laptopClient.getPasswordManagerClient(), "CreateIfNeeded");
        Object.assign(harness.server.getDevice(phone.email, PHONE), enrollment);

        // 2. Sync the phone, which starts a run
        const writes = enrollmentWrites(PHONE);
        await phoneClient.sync();
        await vi.waitFor(() => expect(enrollmentWrites(PHONE)).toBe(writes + 1), {
          timeout: 10_000,
          interval: 20,
        });

        // 3. Verify a user key rotation includes the phone. Without a V2 upgrade token, an
        //    enrollment for a previous user key does not unlock the account.
        await rotateByTrustedDevice((await unlock(laptop)).getPasswordManagerClient(), "Skip");

        // 4. Verify both devices unlock with their device keys after a new login
        for (const device of [phone, laptop]) {
          await validateVault(await unlock(device), seed, ROTATED_FIELDS);
        }
        expect(hasRsaKeyPair(phone)).toBe(false);
      },
      TIMEOUT,
    );
  }

  /**
   * The laptop downloads the public key of the phone before the phone migrates, and its rotation
   * reaches the server after the migration. The server then holds the user key for the RSA key pair,
   * and the private key of the ML-KEM key pair.
   *
   *   phone   ──unlock(K1)──────────▶ migrates to ML-KEM ──┐
   *                                                        ├──▶ sync(K2) ──▶ run: migrates again
   *   laptop  ──unlock(K1)─▶ read RSA public key ─▶ rotate ┘
   *                                               K1 ─▶ K2
   */
  it(
    "migrates again after a V2 upgrade that overlapped with the migration",
    async () => {
      const { seed } = harness.server.seedUserTestVector(V1_VECTOR);
      const phone = harness.server.seedTrustedDevice(V1_VECTOR, PHONE);
      const laptop = harness.server.seedTrustedDevice(V1_VECTOR, LAPTOP);
      const phoneClient = await unlock(phone);
      const laptopClient = await unlock(laptop);

      // 1. The phone migrates, and the laptop rotates with the RSA public key
      const { encryptedPublicKey, encryptedUserKey } = harness.server.getDevice(phone.email, PHONE);
      triggerMigrations(phoneClient);
      await waitForMigration(phone);
      Object.assign(harness.server.getDevice(phone.email, PHONE), {
        encryptedPublicKey,
        encryptedUserKey,
      });
      await rotateByTrustedDevice(laptopClient.getPasswordManagerClient(), "CreateIfNeeded");

      // 2. Sync the phone, which starts a run
      await phoneClient.sync();
      await waitForMigration(phone);

      // 3. Verify the phone unlocks with the new enrollment after a new login
      await validateVault(await unlock(phone), seed, ROTATED_FIELDS);
    },
    TIMEOUT,
  );

  it(
    "keeps the ML-KEM key pair in a later run",
    async () => {
      harness.server.seedUserTestVector(V2_VECTOR);
      const phone = harness.server.seedTrustedDevice(V2_VECTOR, PHONE);
      const phoneClient = await unlock(phone);
      triggerMigrations(phoneClient);
      await waitForMigration(phone);

      // 1. Run the migrations again
      triggerMigrations(phoneClient);
      await waitForRun();

      // 2. Verify the run reads the enrollment and does not replace it
      expect(enrollmentReads(PHONE)).toBe(2);
      expect(enrollmentWrites(PHONE)).toBe(1);
    },
    TIMEOUT,
  );

  it(
    "does not enroll a device that is no longer trusted",
    async () => {
      harness.server.seedUserTestVector(V2_VECTOR);
      const phone = harness.server.seedTrustedDevice(V2_VECTOR, PHONE);
      const phoneClient = await unlock(phone);

      // 1. The user removes the trust of the phone, which still holds its device key
      harness.server.untrustDevice(phone.email, PHONE);

      // 2. Run the migrations on the phone
      triggerMigrations(phoneClient);
      await waitForRun();

      // 3. Verify the run reads the device and sends no keys
      expect(enrollmentReads(PHONE)).toBe(1);
      expect(enrollmentWrites(PHONE)).toBe(0);
    },
    TIMEOUT,
  );

  it(
    "sends no request without the post-quantum-migrate-existing-users flag",
    async () => {
      harness.server.seedUserTestVector(V2_VECTOR);
      const phone = harness.server.seedTrustedDevice(V2_VECTOR, PHONE);

      // 1. Run the migrations without the flag
      triggerMigrations(await unlock(phone, new Map()));
      await waitForRun();

      // 2. Verify the device keeps its RSA key pair
      expect(enrollmentReads(PHONE)).toBe(0);
      expect(hasRsaKeyPair(phone)).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "sends no request on a device without a device key",
    async () => {
      const vector = testVectors.users.withMasterPassword().get("v1-pbkdf2-min-iterations");
      const { email } = harness.server.seedUserTestVector(vector);

      // 1. Run the migrations on a device that was never trusted
      const client = newClient(PHONE, MIGRATE_EXISTING_USERS);
      await client.login(email, LoginMethod.Password, vector.account.password);
      await client.unlock(vector.account.password);
      triggerMigrations(client);
      await waitForRun();

      // 2. Verify the run sends no request for the device
      expect(enrollmentReads(PHONE)).toBe(0);
      expect(enrollmentWrites(PHONE)).toBe(0);
    },
    TIMEOUT,
  );
});
