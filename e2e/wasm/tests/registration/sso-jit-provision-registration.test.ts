// No Kotlin or Swift counterpart: these tests need the server and client emulators, which only
// `e2e/wasm` has.
import {
  MemberDecryptionType,
  OrganizationUserStatusType,
  PolicyType,
  type JitMasterPasswordRegistrationRequest,
  type TdeRegistrationRequest,
} from "@bitwarden/sdk-internal";

import {
  LOGIN_REQUEST,
  LoginMethod,
  type ClientEmulator,
} from "../../client-emulator/client-emulator";
import type { OrganizationMember } from "../../server-emulator/entities";
import type { SeededOrganization } from "../../server-emulator/server-emulator";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { asB64, asEncString, asUnsignedSharedKey, asUserId } from "../type-assertion-helpers";

const TIMEOUT = 120_000;

/** The organization that provisions the member through SSO. */
const ORGANIZATION = testVectors.organizations.get("example-org");
const SSO_IDENTIFIER = "example-org-sso";

/** A member that SSO provisioned, which has not registered keys yet. */
const EMAIL = "sso-provisioned@test.bitwarden.com";
const PASSWORD = "sso-provisioned-master-password";

/**
 * The flag that sends a registration through `POST /sso-jit-provision-finish/*`. New registrations
 * always create an encryption V2 account, so these tests cover that flow only.
 */
const INVITE_LINK_AUTO_CONFIRM = new Map([["pm-34429-invite-link-auto-confirm", true]]);

/**
 * Registration after an SSO login: the member's client generates the account's keys and registers
 * them, then enrolls the member into the organization's account recovery.
 *
 *   SSO login ── account, no keys, invited ──▶ register keys ──▶ enroll ──▶ sync ─▶ unlock
 *                                                                   │
 *   relogin   ──────────────────────────────────────────────────────┴──── login ─▶ unlock
 */
describe("registration after an SSO login", () => {
  let harness: TestHarness;
  let org: SeededOrganization;
  let organizationId: string;

  beforeEach(() => {
    harness = testHarness();
  }, TIMEOUT);

  afterEach(() => harness.restore());

  /**
   * Seeds the organization with SSO for `memberDecryptionType` and an account recovery policy that
   * enrolls members automatically, then provisions the member as its SSO login does.
   */
  function seed(memberDecryptionType: MemberDecryptionType): void {
    org = harness.server.seedOrganizationTestVector(ORGANIZATION);
    organizationId = String(org.organizationId);
    harness.server.setOrganizationSso(organizationId, {
      identifier: SSO_IDENTIFIER,
      enabled: true,
      memberDecryptionType,
    });
    harness.server.setPolicy(organizationId, PolicyType.ResetPassword, {
      enabled: true,
      data: { autoEnrollEnabled: true },
    });
    harness.server.seedSsoProvisionedUser(organizationId, EMAIL);
  }

  /** The member's client, as the SSO login leaves it: authenticated, with no keys. */
  async function provisionedClient(): Promise<ClientEmulator> {
    const client = harness.newClientEmulator();
    client.local.featureFlags = INVITE_LINK_AUTO_CONFIRM;
    await client.loginWithoutKeys(EMAIL);

    return client;
  }

  /** The organization's public key, as a client fetches it to enroll into account recovery. */
  function organizationPublicKey() {
    const publicKey = harness.server.getOrganization(organizationId).publicKey;
    if (publicKey == null) {
      throw new Error(`organization ${organizationId} has no public key`);
    }

    return asB64(publicKey);
  }

  function membership(): OrganizationMember {
    const { userId } = harness.server.getUser(EMAIL);
    const member = harness.server
      .getOrganization(organizationId)
      .members.find((candidate) => candidate.userId === userId);
    if (member == null) {
      throw new Error(`${EMAIL} is not a member of ${organizationId}`);
    }

    return member;
  }

  /**
   * Checks the server holds an encryption V2 account for the member, with the id of its user key.
   */
  function expectRegisteredEncryptionV2Account(): void {
    const user = harness.server.getUser(EMAIL);
    expect(user.accountCryptographicState).toHaveProperty("V2");
    expect(user.userKeyId).toMatch(/^[0-9a-f]{32}$/);
  }

  /** Checks the server holds an account recovery key containing the member's current user key. */
  function expectEnrolledIntoAccountRecoveryWithCurrentUserKey(): void {
    const member = membership();
    expect(member.accountRecoveryKey).toMatch(/^\d+\./);
    expect(member.accountRecoveryKeyContainedKeyId).toBe(harness.server.getUser(EMAIL).userKeyId);
  }

  /** Checks the server holds no account recovery key for the member. */
  function expectNotEnrolledIntoAccountRecovery(): void {
    const member = membership();
    expect(member.accountRecoveryKey).toBeUndefined();
    expect(member.accountRecoveryKeyContainedKeyId).toBeUndefined();
  }

  describe("with a master password", () => {
    function request(
      overrides: Partial<JitMasterPasswordRegistrationRequest> = {},
    ): JitMasterPasswordRegistrationRequest {
      return {
        org_id: org.organizationId,
        org_public_key: organizationPublicKey(),
        organization_sso_identifier: SSO_IDENTIFIER,
        user_id: asUserId(harness.server.getUser(EMAIL).userId),
        salt: EMAIL,
        master_password: PASSWORD,
        master_password_hint: undefined,
        reset_password_enroll: true,
        ...overrides,
      };
    }

    it(
      "registers the keys and the master password, and enrolls into account recovery",
      async () => {
        seed(MemberDecryptionType.MasterPassword);
        const client = await provisionedClient();

        // 1. Register
        const registered = await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_jit_password_registration(request());

        // 2. Verify server state: an encryption V2 account, an accepted membership, and an account
        //    recovery key that contains the user key the account registered
        expectRegisteredEncryptionV2Account();
        expect(membership().status).toBe(OrganizationUserStatusType.Accepted);
        expectEnrolledIntoAccountRecoveryWithCurrentUserKey();

        // 3. Verify local state: the client unlocks with the user key the registration returned,
        //    and then with the master password it registered
        await client.sync();
        await client.unlockWithUserKey(registered.user_key);
        await client.lock();
        await client.unlock(PASSWORD);

        // 4. Verify server state: a fresh login with the master password unlocks
        const relogin = harness.newClientEmulator();
        await relogin.login(EMAIL, LoginMethod.Password, PASSWORD);
        await relogin.unlock(PASSWORD);
      },
      TIMEOUT,
    );

    it(
      "registers without enrolling into account recovery when the member does not enroll",
      async () => {
        seed(MemberDecryptionType.MasterPassword);
        const client = await provisionedClient();

        // 1. Register without enrolling
        await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_jit_password_registration(request({ reset_password_enroll: false }));

        // 2. Verify server state: an accepted membership without an account recovery key
        expectRegisteredEncryptionV2Account();
        expect(membership().status).toBe(OrganizationUserStatusType.Accepted);
        expectNotEnrolledIntoAccountRecovery();
      },
      TIMEOUT,
    );

    it(
      "leaves the membership invited, and does not enroll, when the invite is not accepted",
      async () => {
        seed(MemberDecryptionType.MasterPassword);
        const client = await provisionedClient();

        // 1. Register for an open invite link, which accepts the invite after the registration
        await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_jit_password_registration(request({ accept_organization_invite: false }));

        // 2. Verify server state: an invited membership without an account recovery key
        expectRegisteredEncryptionV2Account();
        expect(membership().status).toBe(OrganizationUserStatusType.Invited);
        expectNotEnrolledIntoAccountRecovery();
      },
      TIMEOUT,
    );
  });

  describe("with a trusted device", () => {
    function request(overrides: Partial<TdeRegistrationRequest> = {}): TdeRegistrationRequest {
      return {
        org_id: org.organizationId,
        org_public_key: organizationPublicKey(),
        user_id: asUserId(harness.server.getUser(EMAIL).userId),
        device_identifier: LOGIN_REQUEST.device.deviceIdentifier,
        trust_device: true,
        ...overrides,
      };
    }

    it(
      "registers the keys, trusts the device, and enrolls into account recovery",
      async () => {
        seed(MemberDecryptionType.TrustedDeviceEncryption);
        const client = await provisionedClient();

        // 1. Register
        const registered = await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_tde_registration(request());

        // 2. Verify server state: an encryption V2 account, an accepted membership, and an account
        //    recovery key that contains the user key the account registered
        expectRegisteredEncryptionV2Account();
        expect(membership().status).toBe(OrganizationUserStatusType.Accepted);
        expectEnrolledIntoAccountRecoveryWithCurrentUserKey();

        // 3. Verify local state: the client unlocks with the user key the registration returned
        await client.sync();
        await client.unlockWithUserKey(registered.user_key);

        // 4. Verify server state: a fresh login on the trusted device unlocks with the device key
        //    the registration returned and the device keys the server holds, as a login hands
        //    them to the device
        const device = harness.server.getDevice(EMAIL, LOGIN_REQUEST.device.deviceIdentifier);
        const relogin = harness.newClientEmulator();
        await relogin.login(EMAIL, LoginMethod.Unimplemented);
        await relogin.unlockWith({
          deviceKey: {
            device_key: registered.device_key,
            protected_device_private_key: asEncString(device.encryptedPrivateKey!),
            device_protected_user_key: asUnsignedSharedKey(device.encryptedUserKey!),
          },
        });
      },
      TIMEOUT,
    );

    it(
      "registers without trusting the device when the member does not trust it",
      async () => {
        seed(MemberDecryptionType.TrustedDeviceEncryption);
        const client = await provisionedClient();

        // 1. Register without trusting the device
        await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_tde_registration(request({ trust_device: false }));

        // 2. Verify server state: an accepted, enrolled member on a device that holds no keys
        expectRegisteredEncryptionV2Account();
        expect(membership().status).toBe(OrganizationUserStatusType.Accepted);
        expectEnrolledIntoAccountRecoveryWithCurrentUserKey();
        const device = harness.server.getDevice(EMAIL, LOGIN_REQUEST.device.deviceIdentifier);
        expect(device.encryptedUserKey).toBeUndefined();
        expect(device.encryptedPublicKey).toBeUndefined();
        expect(device.encryptedPrivateKey).toBeUndefined();
      },
      TIMEOUT,
    );

    it(
      "leaves the membership invited, and does not enroll, when the invite is not accepted",
      async () => {
        seed(MemberDecryptionType.TrustedDeviceEncryption);
        const client = await provisionedClient();

        // 1. Register for an open invite link, which accepts the invite after the registration
        await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_tde_registration(request({ accept_organization_invite: false }));

        // 2. Verify server state: an invited membership without an account recovery key
        expectRegisteredEncryptionV2Account();
        expect(membership().status).toBe(OrganizationUserStatusType.Invited);
        expectNotEnrolledIntoAccountRecovery();
      },
      TIMEOUT,
    );
  });
});
