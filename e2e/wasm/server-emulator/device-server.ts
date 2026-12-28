// An in-memory model of the api server's device routes: the ones a trusted device calls to read and
// replace its own trusted device encryption (TDE) enrollment.

import { asEncString, asUnsignedSharedKey } from "../tests/type-assertion-helpers";

import { authenticatedRoute } from "./authentication";
import type { Database } from "./database";
import { deviceOf } from "./devices";
import { DeviceKeysRequest, DeviceResponse } from "./dto/devices";
import type { UserEntity } from "./entities";
import type { MockReply, Routes } from "./http-mock";
import { error, HTTP_BAD_REQUEST, HTTP_NOT_FOUND } from "./replies";

export class DeviceServer {
  constructor(private readonly db: Database) {}

  routes(): Routes {
    return {
      "GET /devices/identifier/:identifier": authenticatedRoute(this.db, (user, request) =>
        this.getByIdentifier(user, request.params.identifier),
      ),
      "PUT /devices/:identifier/keys": authenticatedRoute(this.db, (user, request) =>
        this.putKeys(user, request.params.identifier, request.json<DeviceKeysRequest>()),
      ),
    };
  }

  private getByIdentifier(user: UserEntity, identifier: string): MockReply {
    const device = deviceOf(this.db, user, identifier);
    if (device === undefined) {
      return error(HTTP_NOT_FOUND, `no device ${identifier}`);
    }

    return { json: DeviceResponse.fromDevice(device) };
  }

  /**
   * Stores the TDE enrollment of a device.
   *
   * Like the server, accepts an enrollment for any user key, and for a device that is not trusted.
   */
  private putKeys(user: UserEntity, identifier: string, posted: DeviceKeysRequest): MockReply {
    const device = deviceOf(this.db, user, identifier);
    if (device === undefined) {
      return error(HTTP_NOT_FOUND, `no device ${identifier}`);
    }

    if (!posted.encryptedUserKey || !posted.encryptedPublicKey || !posted.encryptedPrivateKey) {
      return error(HTTP_BAD_REQUEST, "all three device keys are required");
    }

    device.encryptedUserKey = asUnsignedSharedKey(posted.encryptedUserKey);
    device.encryptedPublicKey = asEncString(posted.encryptedPublicKey);
    device.encryptedPrivateKey = asEncString(posted.encryptedPrivateKey);
    this.db.revisions.next();

    return { json: DeviceResponse.fromDevice(device) };
  }
}
