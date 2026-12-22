// Vitest runs the e2e suite (`pnpm test`), the live-server suite (`pnpm run test:live`) and
// the performance harnesses (`pnpm run perf`). `E2E_SDK_LICENSE=commercial` runs them against the
// commercial build of the SDK (`pnpm run test:commercial`).
import { defineConfig } from "vitest/config";

import { SDK_LICENSE, SDK_PACKAGE } from "./sdk-license";

const commercial = SDK_LICENSE === "commercial";

// Every file imports the SDK as `@bitwarden/sdk-internal`. A commercial run points that name at the
// commercial package instead. Files that Node loads without vitest, such as worker threads, do not
// see this and take the package name from `sdk-license.ts`.
const alias: Record<string, string> = commercial ? { "@bitwarden/sdk-internal": SDK_PACKAGE } : {};

// Tests that only the commercial build can run live under `bitwarden_license/`, and a GPL run
// does not load them.
const testRoots = commercial ? ["tests", "bitwarden_license/tests"] : ["tests"];
const liveTests = testRoots.map((root) => `${root}/**/*.live.test.ts`);

export default defineConfig(({ mode }) => ({
  resolve: {
    // The SDK package's `module` field points at the bundler build; Node needs `main` (node/ target).
    mainFields: ["main"],
    alias,
  },
  test: {
    // Live suites talk to a real server over the network. They self-skip without their environment
    // variables, but a default run should not load them at all; `--mode live` loads only them.
    include: mode === "live" ? liveTests : testRoots.map((root) => `${root}/**/*.test.ts`),
    exclude: mode === "live" ? [] : ["**/node_modules/**", ...liveTests],
    // Tests use `describe`/`it`/`expect` without importing them.
    globals: true,
    // Harnesses run one after another so they don't compete for CPU, and live suites one after
    // another so they don't race on the same account.
    fileParallelism: mode !== "benchmark" && mode !== "live",
    // The default reporter omits bench tables when stdout is not a TTY, e.g. in CI logs.
    reporters: ["verbose"],
    benchmark: { include: ["perf/**/*.perf.ts"] },
    // `sdk-license-check.ts` fails a file whose SDK is not the build `E2E_SDK_LICENSE` asked for.
    // The harnesses go without it: the check loads the SDK, and `perf/memory.ts` has to be in place
    // before anything does, to capture the linear memory of the SDK as it loads. It also forces
    // garbage collection, which needs `--expose-gc`. `pnpm run perf` runs in this mode. A
    // `--execArgv` on the command line replaces this list, so `pnpm run perf:profile` repeats it.
    setupFiles: mode === "benchmark" ? ["perf/memory.ts"] : ["sdk-license-check.ts"],
    execArgv: mode === "benchmark" ? ["--expose-gc"] : [],
  },
}));
