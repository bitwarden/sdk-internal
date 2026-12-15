// The server emulator plus every service that only the commercial SDK build talks to.
// `ServerEmulator` cannot import those services, so they are added in a subclass here, and a
// commercial test gets it from `commercialTestHarness`.

import type { Routes } from "../../server-emulator/http-mock";
import { bindToOrigin, ServerEmulator } from "../../server-emulator/server-emulator";
import { API_URL } from "../../server-emulator/urls";

import { AdminAuthRequestServer } from "./admin-auth-request-server";

export class CommercialServerEmulator extends ServerEmulator {
  readonly adminAuthRequests = new AdminAuthRequestServer(this.db);

  /** The GPL routes plus the commercial ones, each bound to its service's origin. */
  protected override routes(): Routes {
    return {
      ...super.routes(),
      ...bindToOrigin(this.adminAuthRequests.routes(), API_URL),
    };
  }
}
