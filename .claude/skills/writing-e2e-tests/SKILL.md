---
name: writing-e2e-tests
description:
  Write e2e tests for the SDK — WASM e2e tests in `e2e/wasm` (vitest, ServerEmulator/ClientEmulator,
  test vectors), or Rust integration tests with their own harness (e.g.
  `bitwarden-shared-unlock/tests`). Use when asked to "add an e2e test", "add an integration test",
  "test X across the FFI boundary", "test X end to end", "add a route to the server emulator", "seed
  an account/organization", "add a test vector", reproduce a bug against the built wasm package, or
  extend the server/client emulator.
---

# Writing e2e tests

**The core principle: a test harness lets you write the test at a high level.** A test reads like a
user story — seed, log in, unlock, act, verify — in domain terms. Mechanics (HTTP, state wiring, key
plumbing, transports) live in the harness. If a test needs low-level setup, extend the harness
instead.

## Pick where it lives

- **WASM e2e tests** (`e2e/wasm`, TS/vitest): drive the **built** `@bitwarden/sdk-internal` package
  like a real client. Use for flows across client ↔ server, and anything where FFI/serde conversions
  or the wasm executor matter.
- **Rust integration tests with a harness** (`crates/<crate>/tests/`): use when the behavior is a
  protocol or multi-party flow inside one crate and the FFI adds nothing. Reference:
  `bitwarden-shared-unlock/tests/` — `harness/` (simulated devices, in-memory IPC transport,
  topologies, log-based assertions) and `scenarios/` (one file per topology/concern, tests read as
  `follower.manual_unlock(...)` → `wait_for_devices_reaching_state(...)`). Build a harness like that
  before writing scenarios.
- Single-function logic stays in Rust unit tests.

A new e2e test that goes through a binding gets a counterpart in every other suite under `e2e/`, for
example `e2e/swift` for the Swift UniFFI bindings (run it with `npm run e2e:swift`; see
`e2e/swift/README.md`). `.claude/rules/e2e-tests.md` has the rule: matching names, changed tests,
when a counterpart can be skipped, and how to document it.

## WASM harness

```
 test ──► ClientEmulator ──► PasswordManagerClient (wasm) ──fetch──► HttpMock ──► ServerEmulator
             │  LocalState: WasmStateBridge + TestRepository<Cipher|Folder|Policy>      │
             └──────────────── sync / unlock / lock / restart ◄──── Database (seeded from test-vectors/)
```

This skill doesn't list the harness API, because it changes too often. Learn it from the code (paths
below are relative to `e2e/wasm`). Start at `test-harness.ts` (`testHarness()`), then the public
methods of `ServerEmulator` (`server-emulator/server-emulator.ts`) and `ClientEmulator`
(`client-emulator/client-emulator.ts`), the vector selectors in `vectors/test-vectors.ts`,
`validateVault` in `client-emulator/validate.ts`, and one of the reference tests under Rules.
`README.md` covers the emulators, the commercial layout, live tests, and test vectors. Things the
code doesn't make obvious:

- Committed vectors (users, organizations, emergency access, account recovery) are in
  `test-vectors/` at the repository root, not in `e2e/wasm`.
- `server-emulator/` has one service per file (mostly `*-server.ts`, plus `attachment-storage.ts`),
  shared helpers alongside, and one DTO file per feature (`dto/*.ts`). A new route goes in the
  service that owns it.
- `perf/*.perf.ts` are benchmarks (`npm run perf`), not tests.
- Pick vectors by reading each JSON's `description` (and, for users, `unlockMethods`).
- Add a vector only when no committed one has the shape the test needs: account generation, KDF,
  unlock method, or organization or grant setup. Once merged it is permanent (see "Vectors are
  permanent"), so add it to the test that pins its kind's set, if one does, and add a test that it
  loads and unlocks, like `tests/organizations/device-approval-org-vector.test.ts`.

### Template

```ts
import { LoginMethod } from "../../client-emulator/client-emulator";
import { validateVault } from "../../client-emulator/validate";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";

const TIMEOUT = 120_000; // KDF + wasm is slow

describe("feature", () => {
  let harness: TestHarness;

  beforeEach(() => {
    harness = testHarness();
  }, TIMEOUT);

  afterEach(() => harness.restore());

  testVectors.users.withMasterPassword().each(
    "$name keeps its vault after X",
    async (vector) => {
      const seeded = harness.server.seedUserTestVector(vector);
      const client = harness.newClientEmulator();
      await client.login(seeded.email, LoginMethod.Password, vector.account.password);
      await client.unlock(vector.account.password);

      // 1. Act through the SDK
      await client.getPasswordManagerClient().user_crypto_management().change_kdf(/* … */);

      // 2. Verify local state: lock, unlock, decrypt
      await client.lock();
      await client.unlock(vector.account.password);
      await validateVault(client, seeded.seed);

      // 3. Verify server state: a fresh client logs in and decrypts
      const relogin = harness.newClientEmulator();
      await relogin.login(seeded.email, LoginMethod.Password, vector.account.password);
      await relogin.unlock(vector.account.password);
      await validateVault(relogin, seeded.seed);
    },
    TIMEOUT,
  );
});
```

### Rules

- **No raw route mocks.** Don't call `installHttpMock({ [ROUTE]: … })` from a test, and don't
  hand-build initialized clients from fixtures (`make*Client`). A test that imports `testHarness`
  follows the pattern. One that imports `installHttpMock`, or a `make*Client` helper from
  `tests/utils.ts`, predates the harness; don't copy it. References for using the harness:
  `tests/user-crypto-management/change-kdf.test.ts` and `rotate-user-keys.test.ts` for one account
  across devices, and `tests/emergency-access/emergency-access.test.ts` for seeding and driving two
  parties. Copy them for harness use, not for every assertion. Missing route → model it in
  `ApiServer` (or the right service) like the real server, refusals included. Missing state → add a
  seeding helper to the emulator.
- **Never mutate crypto state directly via the state bridge.** Crypto state reaches the client only
  via `sync()` → crypto sync handler → state bridge. The password is the only secret a test
  supplies.
- **Verify both sides, the way a client would.** Local: lock and unlock (or restart) the client,
  then show the outcome through public SDK calls, such as unlocking with each method or decrypting
  with `validateVault`. Read `client.bridge.get_*()` only for values no public call exposes (KDF
  config, key IDs), and say why in a comment; the state bridge is temporary and will be replaced.
  Server: a fresh client that starts with no local state, or any SDK call that reads from the server
  rather than local state. A client that made the change can't show the server side through what it
  already holds locally. Don't assert on emulator state (`harness.server.db` or its getters) when a
  client call can show the same outcome. Verify steps that only make client calls can be reused
  unchanged in a `*.live.test.ts` variant (see
  `tests/user-crypto-management/rotate-user-keys.live.test.ts` and "Running against a real server"
  in `README.md`). Read emulator state only when no client request exposes it, and say why in a
  comment. Arranging server state a client can't produce (a replayed or corrupted row) through the
  emulator is fine; that is setup, not verification. To assert what crossed the wire (a secret never
  sent), use `harness.requests`. It is emulator-only and throws in live mode, so keep it out of
  steps shared with a live variant.
- **Multi-device** flows: two emulators on one harness; call `second.sync()` explicitly (no push
  notifications). Draw an ASCII timeline in the test's doc comment (see `change-kdf.test.ts`,
  `rotate-user-keys.test.ts`).
- **Assert outcomes, not every step.** Assertions belong in the `// N. Verify …` steps and check end
  state (vault comparison, what a fresh client reads back). Don't assert after each call
  (`expect(created.id).toBeDefined()`, re-checking fields just returned) — the verify steps cover
  them. One extra assertion is fine when the verify steps would also pass on a no-op; say so in a
  comment (see the unique-key check in `rotate-user-keys.test.ts`).
- **Spell out client calls.** Write `client.getPasswordManagerClient().vault().ciphers().edit(…)` in
  full rather than wrapping it in terse closures (a test-local `ciphers()` helper,
  `ciphersOf(device)`). Helpers get descriptive names (`editRequest`, not `editOf`).
- **Failures**: `rejection(promise, isXxxError)` from `tests/utils.ts`, assert `error.variant`, then
  assert neither side changed, checking each side as "Verify both sides" describes. Pick the check
  that would catch the change the failed call could have made: a fresh client still logging in with
  the original password, a pending request still listed, the client still unlocking the way it did
  before. Skip the server check when the test made the server misbehave on purpose.
- **Ignore lists**: `validateVault` ignores `revisionDate`/`creationDate`. Pass `[]` when nothing
  was written; extend (`[...IGNORED_FIELDS, "key"]`) only for fields the operation legitimately
  changes.
- **Run over all vectors** with `.each` / `.eachUnlockMethod`; narrow with `.withMasterPassword()`
  and `.except(name)`. Document why a vector is excluded. TDE and key-connector accounts log in with
  `LoginMethod.Unimplemented`; password login isn't implemented for them.
- **Commercial tests use `commercialTestHarness()`** in place of `testHarness()`, typed as
  `CommercialTestHarness`. Its `harness.server` is a `CommercialServerEmulator`, a subclass of
  `ServerEmulator` with the commercial services as extra fields, so a test uses `harness.server` as
  usual. A service goes in `bitwarden_license/server-emulator/` only when its routes are ones only
  the commercial SDK build calls; routes a GPL client calls stay in `server-emulator/`.
- **Vectors are permanent.** Never edit or regenerate a committed vector to make a test pass — that
  is a backward-compat break.
- Unmatched routes return 501 (not a throw) — a 501 response is the signal that `ApiServer` is
  missing the route.
- Tests use vitest globals; number steps `// 1. …`, `// 2. Verify …`.

### Run

```bash
npm run e2e:wasm  # from the repository root
```

`e2e:wasm` builds wasm (`crates/bitwarden-wasm-internal/build.sh`) into
`crates/bitwarden-wasm-internal/npm/`, then typechecks and runs vitest. After the first build, if
only TS changed: `cd e2e/wasm && npm test`, or `cd e2e/wasm && npx vitest run tests/<path>.test.ts`.
Rebuild after any Rust change.

`npm run e2e:wasm:commercial` does the same against the commercial build (`build.sh -b`, into
`crates/bitwarden-wasm-internal/bitwarden_license/npm/`); rerun with
`cd e2e/wasm && npm run test:commercial`, or one file with
`cd e2e/wasm && E2E_SDK_LICENSE=commercial npx vitest run bitwarden_license/tests/<path>.test.ts`
(without the variable, vitest finds no test files there). `test:commercial` runs the whole suite
plus `e2e/wasm/bitwarden_license/tests/`. A test that needs a commercial-only API (anything under
`client.commercial()`) goes in `e2e/wasm/bitwarden_license/tests/<area>/`, and nothing outside
`e2e/wasm/bitwarden_license/` may import from it. CI runs `npm run test:commercial` in `e2e/wasm` on
a fresh build, plus `npm run typecheck` against the GPL build. See "Running against the commercial
build" in `e2e/wasm/README.md`.

Rust harness tests: `cargo test -p <crate> --test <name>`; add `RUST_LOG=debug … -- --nocapture` for
one test's logs.
