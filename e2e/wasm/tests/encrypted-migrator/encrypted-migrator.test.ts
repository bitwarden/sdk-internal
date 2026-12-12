import {
  reset_test_encrypted_migrator_scheduler,
  set_test_encrypted_migrator_scheduler,
  type TestMigration,
  type TestMigrationNeed,
} from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import { UnlockMigrations } from "../../client-emulator/local-state";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { TEST_PIN } from "../utils";

const TIMEOUT = 60_000;

const TRIGGER_DELAY_MS = 500;

/** Long enough for a run that the last trigger scheduled to start and finish. */
const SETTLE_MS = TRIGGER_DELAY_MS + 1_000;

/** An account with a fast KDF, so that two unlocks fit in one trigger delay. */
const VECTOR = testVectors.users.withMasterPassword().get("v1-pbkdf2-min-iterations");

class CountingMigration implements TestMigration {
  need: TestMigrationNeed = "Needed";
  checks = 0;
  runs = 0;

  private hold: { started: () => void; released: Promise<void> } | undefined;

  async needs_migration(): Promise<TestMigrationNeed> {
    this.checks++;
    return this.need;
  }

  async run(): Promise<void> {
    this.runs++;

    const hold = this.hold;
    this.hold = undefined;
    if (hold !== undefined) {
      hold.started();
      await hold.released;
    }
  }

  holdNextRun(): { started: Promise<void>; release: () => void } {
    let started!: () => void;
    let release!: () => void;
    const startedPromise = new Promise<void>((resolve) => (started = resolve));
    const released = new Promise<void>((resolve) => (release = resolve));
    this.hold = { started, released };

    return { started: startedPromise, release };
  }
}

describe("encrypted migrator", () => {
  let harness: TestHarness;
  let migration: CountingMigration;
  /** The scheduler does not run the migrations of a dropped client, so the tests keep theirs. */
  let clients: ClientEmulator[];

  beforeEach(() => {
    harness = testHarness();
    clients = [];
    harness.server.seedUserTestVector(VECTOR);

    migration = new CountingMigration();
    set_test_encrypted_migrator_scheduler(migration, TRIGGER_DELAY_MS);
  });

  afterEach(() => {
    reset_test_encrypted_migrator_scheduler();
    harness.restore();
  });

  async function login(): Promise<ClientEmulator> {
    const client = harness.newClientEmulator();
    clients.push(client);
    await client.login(VECTOR.account.email, LoginMethod.Password, VECTOR.account.password);

    return client;
  }

  async function waitForRuns(count: number): Promise<void> {
    await vi.waitFor(() => expect(migration.runs).toBe(count), {
      timeout: SETTLE_MS,
      interval: 50,
    });
  }

  async function waitPastTriggerDelay(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
  }

  it(
    "runs once after an unlock and a sync that follow each other within the trigger delay",
    async () => {
      const client = await login();

      // 1. Unlock, then sync before the trigger delay of the unlock ends
      await client.unlock(VECTOR.account.password);
      await client.sync();

      // 2. Verify the run waits for the trigger delay
      expect(migration.runs).toBe(0);

      // 3. Verify the sync replaced the run of the unlock
      await waitPastTriggerDelay();
      expect(migration.runs).toBe(1);
    },
    TIMEOUT,
  );

  it(
    "does not run a migration that the account does not need",
    async () => {
      const client = await login();
      migration.need = "NotNeeded";

      // 1. Unlock
      await client.unlock(VECTOR.account.password);

      // 2. Verify the run checked the migration, and did not run it
      await waitPastTriggerDelay();
      expect(migration.checks).toBe(1);
      expect(migration.runs).toBe(0);
    },
    TIMEOUT,
  );

  /**
   * A browser extension's popup disables local unlock migrations and leaves them to its
   * background. A sync on the popup still runs them.
   */
  it(
    "runs after a sync, but not after an unlock, on a client with local unlock migrations disabled",
    async () => {
      const client = await login();
      client.local.unlockMigrations = UnlockMigrations.Disabled;

      // 1. Verify the unlock starts no run
      await client.unlock(VECTOR.account.password);
      await waitPastTriggerDelay();
      expect(migration.runs).toBe(0);

      // 2. Verify a sync starts a run
      await client.sync();
      await waitForRuns(1);
    },
    TIMEOUT,
  );

  it(
    "does not run for a client that locks before the trigger delay ends",
    async () => {
      const client = await login();

      // 1. Unlock, then lock before the trigger delay ends
      await client.unlock(VECTOR.account.password);
      await client.lock();

      // 2. Verify no run started
      await waitPastTriggerDelay();
      expect(migration.runs).toBe(0);
    },
    TIMEOUT,
  );

  /** Several `PasswordManagerClient` instances of one user do not start duplicate runs. */
  it(
    "runs once for two unlocked SDK clients of one user",
    async () => {
      const client = await login();

      // 1. Unlock twice before the trigger delay ends. Each unlock creates a new `PasswordManagerClient`.
      await client.unlock(VECTOR.account.password);
      await client.unlock(VECTOR.account.password);

      // 2. Verify the two SDK clients share one run
      await waitPastTriggerDelay();
      expect(migration.runs).toBe(1);
    },
    TIMEOUT,
  );

  /**
   * A sync during a run does not start a second run at the same time. After the run ends, a
   * follow-up run starts after the trigger delay.
   *
   * ```
   * unlock ─► run starts ─► sync ──────────────► run ends ─► follow-up run
   *                         (no second run         (+ trigger delay)
   *                          during the run)
   * ```
   */
  it(
    "starts a follow-up run when a sync happens during a run",
    async () => {
      const client = await login();
      const held = migration.holdNextRun();

      // 1. Unlock, and wait for the run to start. The run continues until step 3.
      await client.unlock(VECTOR.account.password);
      await held.started;

      // 2. Sync during the run, and verify no second run starts
      await client.sync();
      await waitPastTriggerDelay();
      expect(migration.runs).toBe(1);

      // 3. Verify the end of the run starts the follow-up run
      held.release();
      await waitForRuns(2);
    },
    TIMEOUT,
  );

  /**
   * The UniFFI suites have no counterpart: the SDK sets up the encrypted migrator only for WASM
   * clients, and those suites have no server or client emulator.
   */
  describe("migration that needs the master password", () => {
    beforeEach(() => {
      migration.need = "NeedsMasterPassword";
    });

    it(
      "runs with the master password of an unlock with the master password",
      async () => {
        const client = await login();

        // 1. Unlock with the master password
        await client.unlock(VECTOR.account.password);

        // 2. Verify the run found the master password and ran the migration
        await waitForRuns(1);
      },
      TIMEOUT,
    );

    it(
      "runs after a PIN unlock with the master password of an earlier unlock with the master password",
      async () => {
        const client = await login();
        migration.need = "NotNeeded";

        // 1. Unlock with the master password, set a PIN, and lock
        await client.unlock(VECTOR.account.password);
        await client
          .getPasswordManagerClient()
          .user_crypto_management()
          .pin_settings()
          .set_pin(TEST_PIN, "BeforeFirstUnlock");
        await client.lock();

        // 2. Unlock with the PIN
        migration.need = "NeedsMasterPassword";
        const pinEnvelope = await client.bridge.get_persistent_pin_envelope();
        await client.unlockWith({
          pinEnvelope: { pin: TEST_PIN, pin_protected_user_key_envelope: pinEnvelope! },
        });

        // 3. Verify the run found the stored master password and ran the migration
        await waitForRuns(1);
      },
      TIMEOUT,
    );

    it(
      "does not run without an unlock with the master password",
      async () => {
        const client = await login();

        // 1. Unlock with the user key
        await client.unlockWithUserKey(VECTOR.rawCryptographicState.userKey);

        // 2. Verify the run checked the migration, and did not run it
        await waitPastTriggerDelay();
        expect(migration.checks).toBe(1);
        expect(migration.runs).toBe(0);
      },
      TIMEOUT,
    );
  });
});
