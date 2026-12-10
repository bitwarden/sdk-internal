import type { ServerEmulator } from "../server-emulator/server-emulator";
import { testHarness, type TestHarness } from "../test-harness";

import {
  CommercialServerEmulator,
  type CommercialServices,
} from "./server-emulator/commercial-server-emulator";

/**
 * The server emulator with the commercial services as fields, next to the GPL ones: a test reaches
 * `server.adminAuthRequests` the way it reaches `server.api`.
 */
export type CommercialServer = ServerEmulator & CommercialServices;

/** A {@link TestHarness} whose emulator also has the commercial services and serves their routes. */
export type CommercialTestHarness = TestHarness & { readonly server: CommercialServer };

/** A fresh harness over the server emulator and its commercial services. Call in `beforeEach`. */
export function commercialTestHarness(): CommercialTestHarness {
  const harness = testHarness();
  const commercial = new CommercialServerEmulator(harness.server.db);
  harness.mount(commercial.routes());

  // `ServerEmulator` cannot declare these fields, since it cannot import their types, so they are
  // added to the instance here. The cast tells the compiler what the line above it did.
  const services: CommercialServices = { ...commercial };
  Object.assign(harness.server, services);

  return harness as CommercialTestHarness;
}
