// An in-memory model of the api server's auth request routes: the ones a device calls when it is
// logged in but cannot unlock, to ask for the user key from someone who has it.
//
// Only the admin approval request is modelled. A member logging in on a new device without their
// master password asks an admin to approve it. The device sends its public key, and the request
// waits in `db.authRequests` until an admin answers. The device then reads the answer, which holds
// the user key encapsulated to its public key.
//
// The admin's side of this (listing an organization's requests and answering them) is commercial
// in the SDK, so its routes are in `bitwarden_license/server-emulator/`. They read and answer the
// requests this service stores.

import type { Database } from "./database";
import {
  AUTH_REQUEST_TYPE_ADMIN_APPROVAL,
  AuthRequestCreateRequest,
  AuthRequestResponse,
} from "./dto/auth-requests";
import type { AuthRequestEntity, UserEntity } from "./entities";
import type { MockReply, MockRequest, Routes } from "./http-mock";

import { authenticatedRoute } from "./authentication";
import { error, HTTP_BAD_REQUEST, HTTP_NOT_FOUND } from "./replies";

/**
 * The address every request is recorded as coming from. The emulator sees no network, so it cannot
 * read one off the connection as the server does.
 */
export const REQUEST_IP_ADDRESS = "192.0.2.1";

/**
 * The server's `DeviceType` display names, by the number a client sends in its `Device-Type`
 * header. Only the types the tests log in as; an unknown one throws, so a gap is loud.
 */
const DEVICE_TYPE_NAMES: Record<number, string> = {
  0: "Android",
  9: "Chrome",
};

export class AuthRequestServer {
  constructor(private readonly db: Database) {}

  routes(): Routes {
    return {
      "POST /auth-requests/admin-request": authenticatedRoute(this.db, (user, request) =>
        this.createAdminRequest(user, request),
      ),
      "GET /auth-requests/:id": authenticatedRoute(this.db, (user, request) =>
        this.get(user, request.params.id),
      ),
    };
  }

  /**
   * One of the caller's requests, with the admin's answer once there is one. As on the server, a
   * request of another user is not found.
   */
  private get(user: UserEntity, id: string): MockReply {
    const request = this.db.authRequests.get(id);
    if (request === undefined || request.userId !== user.userId) {
      return error(HTTP_NOT_FOUND, "Resource not found.");
    }

    return { json: AuthRequestResponse.from(request) };
  }

  /**
   * Stores a request from the caller's device for each organization the caller is a member of, and
   * answers with the first. The checks it makes and their order are the server's, from
   * `AuthRequestsController.PostAdminRequest` and `AuthRequestService.CreateAuthRequestAsync`.
   *
   * One server check is not modelled: with `PasswordlessAuth.KnownDevicesOnly` on, which is the
   * default, the server refuses a `deviceIdentifier` that is not one of the account's devices. The
   * emulator records only the devices that a test seeds, not each device that logs in, so it
   * accepts any identifier.
   */
  private createAdminRequest(user: UserEntity, request: MockRequest): MockReply {
    const posted = request.json<AuthRequestCreateRequest>();
    if (posted.type !== AUTH_REQUEST_TYPE_ADMIN_APPROVAL) {
      return error(HTTP_BAD_REQUEST, "Invalid AuthRequestType. Expected AdminApproval.");
    }

    const deviceType = request.headers.get("Device-Type");
    if (deviceType === null) {
      return error(HTTP_BAD_REQUEST, "Device type not provided.");
    }

    // The server looks the account up by email, which its database matches without regard to case.
    if (posted.email.toLowerCase() !== user.email.toLowerCase()) {
      return error(HTTP_BAD_REQUEST, "User or known device not found.");
    }

    const organizations = this.db.organizations
      .all()
      .filter((organization) =>
        organization.members.some((member) => member.userId === user.userId),
      );
    if (organizations.length === 0) {
      return error(HTTP_BAD_REQUEST, "User does not belong to any organizations.");
    }

    const requestDeviceTypeValue = Number(deviceType);
    const requestDeviceType = DEVICE_TYPE_NAMES[requestDeviceTypeValue];
    if (requestDeviceType === undefined) {
      throw new Error(`the emulator has no display name for device type ${deviceType}`);
    }

    const created = organizations.map((organization) => {
      const entity: AuthRequestEntity = {
        id: this.db.authRequests.newId(),
        userId: user.userId,
        organizationId: organization.organizationId,
        publicKey: posted.publicKey,
        requestDeviceIdentifier: posted.deviceIdentifier,
        requestDeviceType,
        requestDeviceTypeValue,
        requestIpAddress: REQUEST_IP_ADDRESS,
        requestCountryName: null,
        accessCode: posted.accessCode,
        creationDate: this.db.revisions.next(),
        key: null,
        approved: null,
        responseDate: null,
      };
      this.db.authRequests.set(entity.id, entity);

      return entity;
    });

    return { json: AuthRequestResponse.from(created[0]) };
  }
}
