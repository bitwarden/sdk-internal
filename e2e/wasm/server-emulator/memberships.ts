import { OrganizationUserStatusType } from "@bitwarden/sdk-internal";

import type { OrganizationMember } from "./entities";

/** Moves an invited membership on to Accepted. An admin still has to confirm it. */
export function acceptInvite(member: OrganizationMember): void {
  if (member.status === OrganizationUserStatusType.Invited) {
    member.status = OrganizationUserStatusType.Accepted;
  }
}
