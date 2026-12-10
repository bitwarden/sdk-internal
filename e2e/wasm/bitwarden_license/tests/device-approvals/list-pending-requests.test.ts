// Commercial-only: `commercial().device_approvals()` exists only in the build made with `build.sh -b`.
// No Kotlin or Swift counterpart: the device approvals client is only exported to WASM, and these
// tests need the server and client emulators, which only `e2e/wasm` has.
import { OrganizationUserType, isOrganizationDeviceApprovalsError } from "@bitwarden/sdk-internal";

import {
  ClientEmulator,
  LOGIN_REQUEST,
  LoginMethod,
} from "../../../client-emulator/client-emulator";
import type { SeededOrganization } from "../../../server-emulator/server-emulator";
import { testHarness, type TestHarness } from "../../../test-harness";
import { rejection } from "../../../tests/utils";
import { testVectors } from "../../../vectors/test-vectors";
import {
  AdminAuthRequestServer,
  REQUEST_IP_ADDRESS,
} from "../../server-emulator/admin-auth-request-server";

const TIMEOUT = 120_000; // KDF + wasm is slow

const ORGANIZATION = "example-org";
/** A confirmed member of {@link ORGANIZATION}, made its owner. */
const ADMIN = "v1-pbkdf2-password";
/**
 * A confirmed member of {@link ORGANIZATION} with no admin role and no master password, logging in
 * on a new device: the account that has to ask an admin for approval.
 */
const MEMBER = "v1-argon2id-tde";

describe("device approvals client", () => {
  let harness: TestHarness;
  let authRequests: AdminAuthRequestServer;
  let org: SeededOrganization;

  beforeEach(() => {
    harness = testHarness();
    authRequests = new AdminAuthRequestServer(harness.server.db);
    harness.mount(authRequests);
    org = harness.server.seedOrganizationTestVector(testVectors.organizations.get(ORGANIZATION), {
      roles: { [ADMIN]: OrganizationUserType.Owner },
    });
  }, TIMEOUT);

  afterEach(() => harness.restore());

  /** Logs `vectorName`'s account in from a new client. Listing requests needs no unlock. */
  async function logIn(vectorName: string): Promise<ClientEmulator> {
    const vector = testVectors.users.withMasterPassword().get(vectorName);
    const client = harness.newClientEmulator();
    await client.login(vector.account.email, LoginMethod.Password, vector.account.password);
    return client;
  }

  /**
   * Logs {@link MEMBER} in from a new device and leaves it locked: it has no master password, and
   * nothing on this device can unlock it until an admin approves.
   */
  async function logInMember(): Promise<ClientEmulator> {
    const client = harness.newClientEmulator();
    // Trusted-device accounts log in through SSO, which the SDK does not implement.
    await client.login(org.members[MEMBER].email, LoginMethod.Unimplemented);
    return client;
  }

  it(
    "lists a member's pending request with the phrase the member's device shows",
    async () => {
      // 1. The member asks for approval from a new, locked device
      const member = await logInMember();
      const request = await member.requestAdminApproval();

      // 2. The admin lists the organization's pending requests
      const admin = await logIn(ADMIN);
      const pending = await admin
        .getPasswordManagerClient()
        .commercial()
        .device_approvals()
        .list_pending_requests(org.organizationId);

      // 3. Verify the admin sees the request, with the phrase the member's device shows
      const membership = harness.server
        .getOrganization(org.organizationId)
        .members.find((candidate) => candidate.userId === org.members[MEMBER].userId);
      const stored = authRequests.authRequests.get(request.id);
      expect(pending).toEqual([
        {
          id: request.id,
          userId: org.members[MEMBER].userId,
          organizationUserId: membership?.organizationUserId,
          email: org.members[MEMBER].email,
          requestDeviceIdentifier: LOGIN_REQUEST.device.deviceIdentifier,
          requestDeviceType: "SDK",
          requestIpAddress: REQUEST_IP_ADDRESS,
          creationDate: stored?.creationDate,
          deviceFingerprint: request.fingerprint,
        },
      ]);
    },
    TIMEOUT,
  );

  it(
    "lists nothing when no member is waiting for approval",
    async () => {
      const admin = await logIn(ADMIN);

      // 1. List the organization's pending requests
      const pending = await admin
        .getPasswordManagerClient()
        .commercial()
        .device_approvals()
        .list_pending_requests(org.organizationId);

      // 2. Verify there are none
      expect(pending).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "refuses a member who cannot manage account recovery",
    async () => {
      const member = await logInMember();
      await member.requestAdminApproval();

      // 1. List the organization's pending requests as a plain member
      const error = await rejection(
        member
          .getPasswordManagerClient()
          .commercial()
          .device_approvals()
          .list_pending_requests(org.organizationId),
        isOrganizationDeviceApprovalsError,
      );

      // 2. Verify the server refused it
      expect(error.variant).toBe("Api");
    },
    TIMEOUT,
  );
});
