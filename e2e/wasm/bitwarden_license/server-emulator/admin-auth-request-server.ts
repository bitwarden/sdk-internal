// An in-memory model of the api server's organization auth request routes: the ones an
// organization's admins answer its members' device approval requests with.
//
// A member logging in on a new device without their master password asks an admin to approve it;
// `AuthRequestServer`, in the GPL emulator, stores that request in `db.authRequests`. An admin
// lists the organization's requests here, compares the fingerprint phrase worked out from the
// member's email and the device's public key with the phrase the device shows, then shares the
// member's user key with the device.
//
// This matches the GPL/commercial split in the server, clients and SDK: creating the admin request
// is GPL, and the admin's side is commercial. So these routes live under `bitwarden_license/`.
// `CommercialServerEmulator` holds this service, and a commercial test gets that from
// `commercialTestHarness`.

import { OrganizationUserStatusType, OrganizationUserType } from "@bitwarden/sdk-internal";

import { authenticatedRoute } from "../../server-emulator/authentication";
import type { Database } from "../../server-emulator/database";
import { ListResponse } from "../../server-emulator/dto/common";
import type { OrganizationEntity, UserEntity } from "../../server-emulator/entities";
import type { MockReply, MockRequest, Routes } from "../../server-emulator/http-mock";
import {
  error,
  HTTP_BAD_REQUEST,
  HTTP_NOT_FOUND,
  HTTP_UNAUTHORIZED,
} from "../../server-emulator/replies";

import {
  AdminAuthRequestUpdateRequest,
  PendingOrganizationAuthRequestResponse,
} from "./dto/admin-auth-requests";

/** Roles that can manage account recovery, which is what the server authorizes these routes by. */
const ACCOUNT_RECOVERY_MANAGERS = [OrganizationUserType.Owner, OrganizationUserType.Admin];

export class AdminAuthRequestServer {
  constructor(private readonly db: Database) {}

  routes(): Routes {
    return {
      "GET /organizations/:orgId/auth-requests": authenticatedRoute(this.db, (user, request) =>
        this.pending(user, request.params.orgId),
      ),
      "POST /organizations/:orgId/auth-requests/:requestId": authenticatedRoute(
        this.db,
        (user, request) => this.answer(user, request),
      ),
    };
  }

  /**
   * Stores an admin's answer to one of the organization's requests. The checks and their order are
   * the server's, from `OrganizationAuthRequestsController.UpdateAuthRequest` and
   * `AuthRequestService.UpdateAuthRequestAsync`.
   */
  private answer(user: UserEntity, request: MockRequest): MockReply {
    const { orgId, requestId } = request.params;
    const organization = this.db.organizations.get(orgId);
    if (organization === undefined || !this.managesAccountRecovery(user, organization)) {
      return error(HTTP_UNAUTHORIZED, "Unauthorized.");
    }

    const authRequest = this.db.authRequests.get(requestId);
    if (authRequest === undefined || authRequest.organizationId !== orgId) {
      return error(HTTP_NOT_FOUND, "Resource not found.");
    }

    if (authRequest.approved !== null) {
      return error(
        HTTP_BAD_REQUEST,
        "An authentication request with the same device already exists.",
      );
    }

    const posted = request.json<AdminAuthRequestUpdateRequest>();
    authRequest.responseDate = this.db.revisions.next();
    authRequest.approved = posted.requestApproved;
    if (posted.requestApproved) {
      authRequest.key = posted.encryptedUserKey;
    }

    return {};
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
    for (const request of this.db.authRequests.all()) {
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
