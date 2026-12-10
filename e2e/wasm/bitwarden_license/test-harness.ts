import { testHarness, type TestHarness } from "../test-harness";

import { CommercialServerEmulator } from "./server-emulator/commercial-server-emulator";

/** A {@link TestHarness} whose emulator also serves the commercial routes. */
export type CommercialTestHarness = TestHarness & {
  /** The commercial services, for assertions on what they hold. The counterpart of `server`. */
  readonly commercial: CommercialServerEmulator;
};

/** A fresh harness over the server emulator and its commercial half. Call in `beforeEach`. */
export function commercialTestHarness(): CommercialTestHarness {
  const harness = testHarness();
  const commercial = new CommercialServerEmulator(harness.server.db);
  harness.mount(commercial.routes());

  return Object.assign(harness, { commercial });
}
