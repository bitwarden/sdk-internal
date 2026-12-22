/**
 * The encrypted migrator is only in the WASM bindings, so the Swift and Kotlin suites have no
 * counterpart of these tests.
 */
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";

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

/**
 * Collects garbage twice, with a turn of the event loop after each, so that the finalizers of
 * wasm-bindgen free the Rust side of the unused SDK objects.
 */
async function collectGarbage(): Promise<void> {
  setFlagsFromString("--expose-gc");
  const gc = runInNewContext("gc") as () => void;
  for (let i = 0; i < 2; i++) {
    gc();
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

describe("encrypted migrator", () => {
  let harness: TestHarness;
  let migration: CountingMigration;

  beforeEach(() => {
    harness = testHarness();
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

  it(
    "does not run a migration that needs the master password",
    async () => {
      const client = await login();
      migration.need = "NeedsMasterPassword";

      // 1. Unlock with the master password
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
    "runs after the host triggers it",
    async () => {
      const client = await login();
      client.local.unlockMigrations = UnlockMigrations.Disabled;
      await client.unlock(VECTOR.account.password);

      // 1. Trigger the migrations on a client whose unlock did not schedule a run
      client.getPasswordManagerClient().encrypted_migrator().trigger_background_migrations();

      // 2. Verify the run waits for the trigger delay
      expect(migration.runs).toBe(0);

      // 3. Verify the trigger starts a run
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

  /** The web client frees an SDK client when it replaces it, or when nothing uses it anymore. */
  it(
    "runs for an unlocked client that the host frees before the trigger delay ends",
    async () => {
      const client = await login();

      // 1. Unlock, then free the SDK client before the trigger delay ends
      await client.unlock(VECTOR.account.password);
      client.getPasswordManagerClient().free();
      await collectGarbage();
      expect(migration.runs).toBe(0);

      // 2. Verify the run started
      await waitPastTriggerDelay();
      expect(migration.runs).toBe(1);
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
});
