// An in-memory model of the api server's admin auth request routes: the one a member's new device
// creates a request with, and the one organization admins list the requests with.
//
// A member logging in on a new device without their master password asks an admin to approve it.
// The device sends its public key, and the request waits until an admin answers. The admin compares
// the fingerprint phrase worked out from the member's email and that key with the phrase the device
// shows, then shares the member's user key with the device.
//
// Only commercial tests use this, so it lives under `bitwarden_license/`. `CommercialServerEmulator`
// holds it, and a commercial test gets that from `commercialTestHarness`.

import { randomUUID } from "node:crypto";

import { OrganizationUserStatusType, OrganizationUserType } from "@bitwarden/sdk-internal";

import { authenticatedRoute } from "../../server-emulator/authentication";
import type { Database } from "../../server-emulator/database";
import { ListResponse } from "../../server-emulator/dto/common";
import type { AccountId, OrganizationEntity, UserEntity } from "../../server-emulator/entities";
import type { MockReply, MockRequest, Routes } from "../../server-emulator/http-mock";
import { error, HTTP_BAD_REQUEST, HTTP_UNAUTHORIZED } from "../../server-emulator/replies";

import {
  AUTH_REQUEST_TYPE_ADMIN_APPROVAL,
  AuthRequestCreateRequest,
  AuthRequestResponse,
  PendingOrganizationAuthRequestResponse,
} from "./dto/admin-auth-requests";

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
  21: "SDK",
};

/** An admin auth request, as the server holds it. */
export interface AdminAuthRequestEntity {
  id: string;
  userId: AccountId;
  organizationId: string;
  /** The requesting device's public key: base64, SPKI DER. */
  publicKey: string;
  requestDeviceIdentifier: string;
  /**
   * The device type's display name (`Android`, `Chrome`…), which is what the server serves. The
   * server stores the numeric `DeviceType` and looks the name up on the way out.
   */
  requestDeviceType: string;
  /** The numeric `DeviceType` the device sent. */
  requestDeviceTypeValue: number;
  requestIpAddress: string;
  requestCountryName: string | null;
  /** The code the device chose. The server holds it; an admin never sees it. */
  accessCode: string;
  creationDate: string;
}

/** Roles that can manage account recovery, which is what the server authorizes these routes by. */
const ACCOUNT_RECOVERY_MANAGERS = [OrganizationUserType.Owner, OrganizationUserType.Admin];

export class AdminAuthRequestServer {
  /** The requests every route reads. Tests assert on these. */
  readonly authRequests = new Map<string, AdminAuthRequestEntity>();

  constructor(private readonly db: Database) {}

  routes(): Routes {
    return {
      "GET /organizations/:orgId/auth-requests": authenticatedRoute(this.db, (user, request) =>
        this.pending(user, request.params.orgId),
      ),
      "POST /auth-requests/admin-request": authenticatedRoute(this.db, (user, request) =>
        this.create(user, request),
      ),
    };
  }

  /**
   * Stores a request from the caller's device for each organization the caller is a member of, and
   * answers with the first. The checks it makes and their order are the server's, from
   * `AuthRequestsController.PostAdminRequest` and `AuthRequestService.CreateAuthRequestAsync`.
   *
   * One server check is not modelled: with `PasswordlessAuth.KnownDevicesOnly` on, which is the
   * default, the server refuses a `deviceIdentifier` that is not one of the account's devices. The
   * emulator records no devices, so it accepts any identifier.
   */
  private create(user: UserEntity, request: MockRequest): MockReply {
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
      const entity: AdminAuthRequestEntity = {
        id: randomUUID(),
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
      };
      this.authRequests.set(entity.id, entity);

      return entity;
    });

    return { json: AuthRequestResponse.from(created[0]) };
  }

  /**
   * The organization's pending requests. Like the server's query, it lists only requests from
   * current members, and reads each member's email and membership id as they are now.
   */
  private pending(user: UserEntity, organizationId: string): MockReply {
    const organization = this.db.organizations.get(organizationId);
    if (organization === undefined || !this.managesAccountRecovery(user, organization)) {
      // The server answers 401 rather than 403 here: `ValidateAdminRequest` throws
      // `UnauthorizedAccessException`.
      return error(HTTP_UNAUTHORIZED, "Unauthorized.");
    }

    const pending: PendingOrganizationAuthRequestResponse[] = [];
    for (const request of this.authRequests.values()) {
      if (request.organizationId !== organizationId) {
        continue;
      }

      const member = organization.members.find((candidate) => candidate.userId === request.userId);
      const requester = this.db.users.get(request.userId);
      if (member === undefined || requester === undefined) {
        continue;
      }

      pending.push(
        PendingOrganizationAuthRequestResponse.from(
          request,
          requester.email,
          member.organizationUserId,
        ),
      );
    }

    return { json: ListResponse.of(pending) };
  }

  private managesAccountRecovery(user: UserEntity, organization: OrganizationEntity): boolean {
    return organization.members.some(
      (member) =>
        member.userId === user.userId &&
        member.status === OrganizationUserStatusType.Confirmed &&
        ACCOUNT_RECOVERY_MANAGERS.includes(member.type),
    );
  }
}
