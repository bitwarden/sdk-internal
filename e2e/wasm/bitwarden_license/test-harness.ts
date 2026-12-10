import { TestHarness } from "../test-harness";

import { CommercialServerEmulator } from "./server-emulator/commercial-server-emulator";

/**
 * A {@link TestHarness} over the commercial server emulator: `server` has the commercial services
 * next to the GPL ones, so a test reaches `server.adminAuthRequests` the way it reaches `server.api`.
 */
export type CommercialTestHarness = TestHarness<CommercialServerEmulator>;

/** A fresh harness over the commercial server emulator. Call in `beforeEach`. */
export function commercialTestHarness(): CommercialTestHarness {
  return TestHarness.emulated(new CommercialServerEmulator());
}
