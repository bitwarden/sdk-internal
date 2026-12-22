---
name: writing-e2e-tests
description:
  Write e2e tests for the SDK — WASM e2e tests in `e2e/wasm`, or Rust integration tests with their
  own harness (e.g. `bitwarden-shared-unlock/tests`). Use when asked to "add an e2e test", "add an
  integration test", "test X across the FFI boundary", "test X end to end", reproduce a bug against
  the built wasm package, or extend the server/client emulator.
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
example `e2e/swift` for the Swift UniFFI bindings (run it with `pnpm run e2e:swift`; see
`e2e/swift/README.md`). `.claude/rules/e2e-tests.md` has the rule: matching names, changed tests,
when a counterpart can be skipped, and how to document it.

## WASM harness

```
 test ──► ClientEmulator ──► PasswordManagerClient (wasm) ──fetch──► HttpMock ──► ServerEmulator
             │  LocalState: WasmStateBridge + TestRepository<Cipher|Folder|Policy>      │
             └──────────────── sync / unlock / lock / restart ◄──── Database (seeded from test-vectors/)
```

| Path                                             | Role                                                                                                                                                                                                              |
| ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test-harness.ts`                                | `testHarness()` → `{ server, newClientEmulator(), requests, restore() }`; installs the fetch hook                                                                                                                 |
| `server-emulator/server-emulator.ts`             | `seedUserTestVector`, `seedOrganization(seed, options?)`, `seedOrganizationTestVector`, `seedEmergencyAccessTestVector`, `getUser`, `getOrganization`, `setOrganizationPlan`, `db`                                |
| `server-emulator/api-server.ts`                  | Route model (`/sync`, kdf, rotation, ciphers, folders…) with real server rules (409, 400)                                                                                                                         |
| `server-emulator/*-server.ts`                    | One service per file (`api`, `auth-request`, `emergency-access`, `identity`, `key-connector`, `organization-invite-link`); `routes()` bound to its origin in `ServerEmulator.routes()`                            |
| `server-emulator/dto/*.ts`                       | Server wire DTOs + converters, one file per feature (`sync.ts` → `SyncResponse.forUser`, `vault.ts` → `CipherRequest.toCipher`…)                                                                                  |
| `server-emulator/http-mock.ts`                   | Fetch hook; records `requests`, `unmatched`, `bodyFor`, `called`                                                                                                                                                  |
| `client-emulator/client-emulator.ts`             | `ClientEmulator` (`login(email, LoginMethod, password?)`, `sync`, `unlock`, `unlockWith`, `lock`, `restart`, `reinit`, `requestAdminApproval`)                                                                    |
| `client-emulator/local-state.ts`                 | `LocalState`: state bridge + repositories; `locked()`, `unlock(method)`, `clearEphemeral`                                                                                                                         |
| `client-emulator/validate.ts`                    | `validateVault(client, seed, ignore)`, `validateCiphers`, `expectPlaintextEqual`                                                                                                                                  |
| `vectors/test-vectors.ts`                        | `testVectors.users` / `.emergencyAccess` / `.organizations` selectors; `.each`, `.eachUnlockMethod`                                                                                                               |
| `test-vectors/**.json` (repo root, not this dir) | Committed accounts: keys, unlock methods, encrypted + decrypted vault                                                                                                                                             |
| `tests/utils.ts`                                 | `makeStateBridge`, `rejection`, IPC transport/biometrics mocks                                                                                                                                                    |
| `tests/type-assertion-helpers.ts`                | `asUserId`, `asEncString`, `asKeyId`… — branded-type casts                                                                                                                                                        |
| `bitwarden_license/tests/**`                     | Commercial-only tests; collected only when `E2E_SDK_LICENSE=commercial`, which `pnpm run test:commercial` sets                                                                                                    |
| `bitwarden_license/server-emulator/*-server.ts`  | Commercial-only services and their `dto/`; each a field of `CommercialServerEmulator` (`commercial-server-emulator.ts`), its routes added in that class's `routes()` override; `ServerEmulator` can't import them |
| `bitwarden_license/test-harness.ts`              | `commercialTestHarness()` → `CommercialTestHarness`: a harness whose `server` is the `CommercialServerEmulator`, a `ServerEmulator` subclass (see Rules)                                                          |
| `sdk-license.ts`                                 | `SDK_LICENSE`, `SDK_PACKAGE` from `E2E_SDK_LICENSE` (`gpl` or `commercial`): which SDK build the run loads                                                                                                        |
| `perf/*.perf.ts`                                 | Benchmarks (`pnpm run perf`), not tests                                                                                                                                                                           |

Pick vectors by reading each JSON's `description` and `unlockMethods`.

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

- **Raw route mocks are discouraged.** Don't call `installHttpMock({ [ROUTE]: … })` from a test, and
  don't hand-build initialized clients from fixtures (`make*Client`). A test that imports
  `testHarness` follows the pattern. One that imports `installHttpMock`, or a `make*Client` helper
  from `tests/utils.ts`, predates the harness; don't copy it. Reference:
  `tests/user-crypto-management/change-kdf.test.ts`, `rotate-user-keys.test.ts`, and
  `tests/emergency-access/emergency-access.test.ts` for multi-party flows. Missing route → model it
  in `ApiServer` (or the right service) like the real server, refusals included. Missing state → add
  a seeding helper to the emulator.
- **Never mutate crypto state directly via the state bridge.** Crypto state reaches the client only
  via `sync()` → crypto sync handler → state bridge. The password is the only secret a test
  supplies.
- **Verify both sides.** Local: `lock()`/`unlock()` then `validateVault`. Server: new
  `ClientEmulator` → `login` → `unlock` → `validateVault`. Assert server rows via
  `harness.server.getUser(email)` / `server.db`; local state via `client.bridge.get_*()`.
- **Multi-device** flows: two emulators on one harness; call `second.sync(email)` explicitly (no
  push notifications). Draw an ASCII timeline in the test's doc comment (see `change-kdf.test.ts`,
  `rotate-user-keys.test.ts`).
- **Assert outcomes, not every step.** Assertions belong in the `// N. Verify …` steps and check end
  state (vault comparison, server rows). Don't assert after each call
  (`expect(created.id).toBeDefined()`, re-checking fields just returned) — the verify steps cover
  them. One extra assertion is fine when the verify steps would also pass on a no-op; say so in a
  comment (see the unique-key check in `rotate-user-keys.test.ts`).
- **Spell out client calls.** Write `client.getPasswordManagerClient().vault().ciphers().edit(…)` in
  full rather than wrapping it in terse closures (a test-local `ciphers()` helper,
  `ciphersOf(device)`). Helpers get descriptive names (`editRequest`, not `editOf`).
- **Failures**: `rejection(promise, isXxxError)`, assert `error.variant`, then assert neither side
  changed.
- **Ignore lists**: `validateVault` ignores `revisionDate`/`creationDate`. Pass `[]` when nothing
  was written; extend (`[...IGNORED_FIELDS, "key"]`) only for fields the operation legitimately
  changes.
- **Run over all vectors** with `.each` / `.eachUnlockMethod`; narrow with `.withMasterPassword()`
  and `.except(name)`. Document why a vector is excluded. TDE and key-connector accounts log in with
  `LoginMethod.Unimplemented`; password login isn't implemented for them.
- **Commercial tests use `commercialTestHarness()`** in place of `testHarness()`, typed as
  `CommercialTestHarness`. Its `harness.server` is a `CommercialServerEmulator`, a subclass of
  `ServerEmulator` with the commercial services as extra fields, so a test seeds and asserts through
  `harness.server` as usual. A service goes there only when its routes are ones only the commercial
  SDK build calls; routes a GPL client calls stay in `server-emulator/`.
- **Vectors are permanent.** Never edit or regenerate a committed vector to make a test pass — that
  is a backward-compat break. `unlock/test-vector-stability.test.ts` pins the set; adding a vector
  means updating that list.
- Unmatched routes return 501 (not a throw) — a 501 response is the signal that `ApiServer` is
  missing the route.
- Tests use vitest globals; number steps `// 1. …`, `// 2. Verify …`.

### Run

```bash
pnpm run e2e:wasm  # from the repository root
```

`e2e:wasm` builds wasm (`crates/bitwarden-wasm-internal/build.sh`) into
`crates/bitwarden-wasm-internal/npm/`, reinstalls so `e2e/wasm` links the built files, then
typechecks and runs vitest. After the first build, if only TS changed: `cd e2e/wasm && pnpm test`,
or `cd e2e/wasm && pnpm exec vitest run tests/<path>.test.ts`. Rebuild after any Rust change.

`pnpm run e2e:wasm:commercial` does the same against the commercial build (`build.sh -b`, into
`crates/bitwarden-wasm-internal/bitwarden_license/npm/`); rerun with
`cd e2e/wasm && pnpm run test:commercial`, or one file with
`cd e2e/wasm && E2E_SDK_LICENSE=commercial pnpm exec vitest run bitwarden_license/tests/<path>.test.ts`
(without the variable, vitest finds no test files there). `test:commercial` runs the whole suite
plus `e2e/wasm/bitwarden_license/tests/`. A test that needs a commercial-only API (anything under
`client.commercial()`) goes in `e2e/wasm/bitwarden_license/tests/<area>/`, and nothing outside
`e2e/wasm/bitwarden_license/` may import from it. CI runs `pnpm run test:commercial` in `e2e/wasm`
on a fresh build, plus `pnpm run typecheck` against the GPL build. See "Running against the
commercial build" in `e2e/wasm/README.md`.

Rust harness tests: `cargo test -p <crate> --test <name>`; add `RUST_LOG=debug … -- --nocapture` for
one test's logs.
