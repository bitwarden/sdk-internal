// The commercial-only half of the server emulator: every service that only the commercial SDK build
// talks to. `ServerEmulator` cannot import these, so a commercial test gets them from
// `commercialTestHarness`, which adds their routes to the emulator's and the services themselves to
// `harness.server`.

import type { Database } from "../../server-emulator/database";
import type { Routes } from "../../server-emulator/http-mock";
import { bindToOrigin } from "../../server-emulator/server-emulator";
import { API_URL } from "../../server-emulator/urls";

import { AdminAuthRequestServer } from "./admin-auth-request-server";

export class CommercialServerEmulator {
  readonly adminAuthRequests: AdminAuthRequestServer;

  /** `db` is the `ServerEmulator`'s, so these services read the rows its services write. */
  constructor(db: Database) {
    this.adminAuthRequests = new AdminAuthRequestServer(db);
  }

  /**
   * Every service's routes, each bound to its own origin, as `ServerEmulator.installFetchHook`
   * binds the GPL ones.
   */
  routes(): Routes {
    return {
      ...bindToOrigin(this.adminAuthRequests.routes(), API_URL),
    };
  }
}

/** The services alone, without `routes()`: what `commercialTestHarness` adds to `harness.server`. */
export type CommercialServices = Omit<CommercialServerEmulator, "routes">;
