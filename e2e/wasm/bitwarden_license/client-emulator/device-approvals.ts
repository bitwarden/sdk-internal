// The admin's side of device approval, which calls the commercial SDK. `ClientEmulator` is type
// checked against the GPL build too, so it cannot call `commercial()`.

import type { OrganizationId } from "@bitwarden/sdk-internal";

import type { ClientEmulator } from "../../client-emulator/client-emulator";
import type { ListResponse } from "../../server-emulator/dto/common";
import type { OrganizationUserResetPasswordDetailsResponse } from "../../server-emulator/dto/organization-keys";
import { asB64, asEncString } from "../../tests/type-assertion-helpers";
import type {
  AdminAuthRequestUpdateRequest,
  PendingOrganizationAuthRequestResponse,
} from "../server-emulator/dto/admin-auth-requests";

/**
 * Approves an organization member's pending admin device request, as an account recovery
 * administrator does in the web client: reads the request and the member's account recovery
 * details, makes the approval with the SDK, and sends it to the server.
 *
 * The request is read from the server and not with `list_pending_requests`, because
 * `PendingAdminDeviceRequestView` does not include the device public key.
 */
export async function approveOrganizationMemberDevice(
  administrator: ClientEmulator,
  organizationId: OrganizationId,
  authRequestId: string,
): Promise<void> {
  const organizationUrl = `${administrator.settings.apiUrl}/organizations/${organizationId}`;
  const authorization = { Authorization: `Bearer ${administrator.local.token}` };

  const pendingResponse = await fetch(`${organizationUrl}/auth-requests`, {
    headers: authorization,
  });
  if (!pendingResponse.ok) {
    throw new Error(
      `auth-requests answered ${pendingResponse.status}: ${await pendingResponse.text()}`,
    );
  }
  const pending: ListResponse<PendingOrganizationAuthRequestResponse> =
    await pendingResponse.json();
  const authRequest = pending.data.find((candidate) => candidate.id === authRequestId);
  if (authRequest === undefined) {
    throw new Error(`auth request ${authRequestId} is not pending`);
  }

  const detailsResponse = await fetch(
    `${organizationUrl}/users/${authRequest.organizationUserId}/reset-password-details`,
    { headers: authorization },
  );
  if (!detailsResponse.ok) {
    throw new Error(
      `reset-password-details answered ${detailsResponse.status}: ${await detailsResponse.text()}`,
    );
  }
  const details: OrganizationUserResetPasswordDetailsResponse = await detailsResponse.json();
  if (details.resetPasswordKey === null || details.encryptedPrivateKey === null) {
    throw new Error("the organization member is not enrolled in account recovery");
  }

  const { encryptedUserKey } = administrator
    .getPasswordManagerClient()
    .commercial()
    .device_approvals()
    .make_device_approval(organizationId, {
      wrappedOrganizationPrivateKey: asEncString(details.encryptedPrivateKey),
      accountRecoveryKey: details.resetPasswordKey,
      v2UpgradeToken:
        details.v2UpgradeToken === null
          ? undefined
          : {
              wrapped_user_key_1: asEncString(details.v2UpgradeToken.wrappedUserKey1),
              wrapped_user_key_2: asEncString(details.v2UpgradeToken.wrappedUserKey2),
            },
      devicePublicKey: asB64(authRequest.publicKey),
    });

  const approval: AdminAuthRequestUpdateRequest = {
    encryptedUserKey,
    requestApproved: true,
  };
  const approvalResponse = await fetch(`${organizationUrl}/auth-requests/${authRequestId}`, {
    method: "POST",
    headers: { ...authorization, "Content-Type": "application/json" },
    body: JSON.stringify(approval),
  });
  if (!approvalResponse.ok) {
    throw new Error(
      `auth-requests answered ${approvalResponse.status}: ${await approvalResponse.text()}`,
    );
  }
}
