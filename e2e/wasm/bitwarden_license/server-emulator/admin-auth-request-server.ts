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
import type { MockReply, Routes } from "../../server-emulator/http-mock";
import { error, HTTP_UNAUTHORIZED } from "../../server-emulator/replies";

import { PendingOrganizationAuthRequestResponse } from "./dto/admin-auth-requests";

/** Roles that can manage account recovery, which is what the server authorizes these routes by. */
const ACCOUNT_RECOVERY_MANAGERS = [OrganizationUserType.Owner, OrganizationUserType.Admin];

export class AdminAuthRequestServer {
  constructor(private readonly db: Database) {}

  routes(): Routes {
    return {
      "GET /organizations/:orgId/auth-requests": authenticatedRoute(this.db, (user, request) =>
        this.pending(user, request.params.orgId),
      ),
    };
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
