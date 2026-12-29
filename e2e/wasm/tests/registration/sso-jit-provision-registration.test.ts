// No Kotlin or Swift counterpart: these tests need the server and client emulators, which only
// `e2e/wasm` has.
import {
  MemberDecryptionType,
  OrganizationUserStatusType,
  OrganizationUserType,
  PolicyType,
  type JitMasterPasswordRegistrationRequest,
  type TdeRegistrationRequest,
} from "@bitwarden/sdk-internal";

import {
  LOGIN_REQUEST,
  LoginMethod,
  type ClientEmulator,
} from "../../client-emulator/client-emulator";
import type { DeviceEntity, OrganizationMember } from "../../server-emulator/entities";
import type { SeededAccount, SeededOrganization } from "../../server-emulator/server-emulator";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { asB64, asEncString, asUnsignedSharedKey, asUserId } from "../type-assertion-helpers";

const TIMEOUT = 120_000;

/** The organization that provisions the member through SSO. */
const ORGANIZATION = testVectors.organizations.get("example-org");
const SSO_IDENTIFIER = "example-org-sso";

/** A member of {@link ORGANIZATION} that the seed makes its Owner, who recovers accounts. */
const OWNER = testVectors.users.withMasterPassword().get("v1-pbkdf2-password");

/** A member that SSO provisioned, which has not registered keys yet. */
const EMAIL = "sso-provisioned@test.bitwarden.com";
const PASSWORD = "sso-provisioned-master-password";
const RECOVERED_PASSWORD = "recovered-master-password";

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
  let provisioned: SeededAccount;

  beforeEach(() => {
    harness = testHarness();
  }, TIMEOUT);

  afterEach(() => harness.restore());

  /**
   * Seeds the organization with SSO for `memberDecryptionType` and an account recovery policy that
   * enrolls members automatically, then provisions the member as its SSO login does.
   */
  function seed(memberDecryptionType: MemberDecryptionType): void {
    org = harness.server.seedOrganizationTestVector(ORGANIZATION, {
      roles: { [OWNER.name]: OrganizationUserType.Owner },
    });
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
    provisioned = harness.server.seedSsoProvisionedUser(organizationId, EMAIL);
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

  /**
   * The member's membership, read from emulator state: `GET /sync` serves only confirmed
   * memberships, and no response carries the key id contained in an account recovery key.
   */
  function membership(): OrganizationMember {
    return harness.server.getOrganizationMember(organizationId, EMAIL);
  }

  /**
   * The device the member registered from, read from emulator state: a client receives the device
   * keys in its login response, which the emulator does not model.
   */
  function registeredDevice(): DeviceEntity {
    return harness.server.getDevice(EMAIL, LOGIN_REQUEST.device.deviceIdentifier);
  }

  /**
   * Checks that `relogin`, a fresh client that unlocked, synced an encryption V2 account with the
   * id of its user key, and holds the user key that the registration returned.
   */
  async function expectRegisteredEncryptionV2Account(
    relogin: ClientEmulator,
    registeredUserKey: string,
  ): Promise<void> {
    expect(await relogin.getPasswordManagerClient().crypto().get_user_encryption_key()).toBe(
      registeredUserKey,
    );
    // No public call exposes the synced account keys or the synced user key id.
    expect(await relogin.bridge.get_account_cryptographic_state()).toHaveProperty("V2");
    expect(await relogin.bridge.get_user_key_id()).toMatch(/^[0-9a-f]{32}$/);
  }

  /**
   * Checks the server holds an account recovery key containing the member's current user key, whose
   * id `relogin` synced.
   */
  async function expectEnrolledIntoAccountRecoveryWithCurrentUserKey(
    relogin: ClientEmulator,
  ): Promise<void> {
    const member = membership();
    expect(member.accountRecoveryKey).toMatch(/^\d+\./);
    // No public call exposes the synced user key id.
    expect(member.accountRecoveryKeyContainedKeyId).toBe(await relogin.bridge.get_user_key_id());
  }

  /**
   * Checks that the Owner can recover the member's account with its account recovery key, and that
   * the member then unlocks the registered user key with the new master password.
   */
  async function expectOwnerRecoversAccount(registeredUserKey: string): Promise<void> {
    const owner = harness.newClientEmulator();
    await owner.login(OWNER.account.email, LoginMethod.Password, OWNER.account.password);
    await owner.unlock(OWNER.account.password);
    await owner.recoverOrganizationMemberAccount(
      org.organizationId,
      membership().organizationUserId,
      RECOVERED_PASSWORD,
    );

    const recovered = harness.newClientEmulator();
    await recovered.login(EMAIL, LoginMethod.Password, RECOVERED_PASSWORD);
    await recovered.unlock(RECOVERED_PASSWORD);
    expect(await recovered.getPasswordManagerClient().crypto().get_user_encryption_key()).toBe(
      registeredUserKey,
    );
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
        user_id: asUserId(provisioned.userId),
        salt: EMAIL,
        master_password: PASSWORD,
        master_password_hint: undefined,
        reset_password_enroll: true,
        ...overrides,
      };
    }

    /** A fresh client that logs in and unlocks with the master password the member registered. */
    async function reloginWithMasterPassword(): Promise<ClientEmulator> {
      const relogin = harness.newClientEmulator();
      await relogin.login(EMAIL, LoginMethod.Password, PASSWORD);
      await relogin.unlock(PASSWORD);

      return relogin;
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

        // 2. Verify local state: the client unlocks with the user key the registration returned,
        //    and then with the master password it registered
        await client.sync();
        await client.unlockWithUserKey(registered.user_key);
        await client.lock();
        await client.unlock(PASSWORD);

        // 3. Verify server state: a fresh login with the master password unlocks an encryption V2
        //    account
        const relogin = await reloginWithMasterPassword();
        await expectRegisteredEncryptionV2Account(relogin, registered.user_key);

        // 4. Verify server state: an accepted membership, and an account recovery key that contains
        //    the user key the account registered
        expect(membership().status).toBe(OrganizationUserStatusType.Accepted);
        await expectEnrolledIntoAccountRecoveryWithCurrentUserKey(relogin);

        // 5. Verify server state: the Owner recovers the account with the account recovery key
        await expectOwnerRecoversAccount(registered.user_key);
      },
      TIMEOUT,
    );

    it(
      "registers without enrolling into account recovery when the member does not enroll",
      async () => {
        seed(MemberDecryptionType.MasterPassword);
        const client = await provisionedClient();

        // 1. Register without enrolling
        const registered = await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_jit_password_registration(request({ reset_password_enroll: false }));

        // 2. Verify server state: an encryption V2 account that a fresh login unlocks, and an
        //    accepted membership without an account recovery key
        const relogin = await reloginWithMasterPassword();
        await expectRegisteredEncryptionV2Account(relogin, registered.user_key);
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
        const registered = await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_jit_password_registration(request({ accept_organization_invite: false }));

        // 2. Verify server state: an encryption V2 account that a fresh login unlocks, and an
        //    invited membership without an account recovery key
        const relogin = await reloginWithMasterPassword();
        await expectRegisteredEncryptionV2Account(relogin, registered.user_key);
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
        user_id: asUserId(provisioned.userId),
        device_identifier: LOGIN_REQUEST.device.deviceIdentifier,
        trust_device: true,
        ...overrides,
      };
    }

    /**
     * A fresh client that logs in and unlocks with the user key the registration returned, so it
     * needs no trusted device.
     */
    async function reloginWithUserKey(userKey: string): Promise<ClientEmulator> {
      const relogin = harness.newClientEmulator();
      await relogin.login(EMAIL, LoginMethod.Unimplemented);
      await relogin.unlockWithUserKey(userKey);

      return relogin;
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

        // 2. Verify local state: the client unlocks with the user key the registration returned
        await client.sync();
        await client.unlockWithUserKey(registered.user_key);

        // 3. Verify server state: a fresh login on the trusted device unlocks an encryption V2
        //    account with the device key the registration returned and the device keys the server
        //    holds
        const device = registeredDevice();
        const relogin = harness.newClientEmulator();
        await relogin.login(EMAIL, LoginMethod.Unimplemented);
        await relogin.unlockWith({
          deviceKey: {
            device_key: registered.device_key,
            protected_device_private_key: asEncString(device.encryptedPrivateKey!),
            device_protected_user_key: asUnsignedSharedKey(device.encryptedUserKey!),
          },
        });
        await expectRegisteredEncryptionV2Account(relogin, registered.user_key);

        // 4. Verify server state: an accepted membership, and an account recovery key that contains
        //    the user key the account registered
        expect(membership().status).toBe(OrganizationUserStatusType.Accepted);
        await expectEnrolledIntoAccountRecoveryWithCurrentUserKey(relogin);

        // 5. Verify server state: the Owner recovers the account with the account recovery key
        await expectOwnerRecoversAccount(registered.user_key);
      },
      TIMEOUT,
    );

    it(
      "registers without trusting the device when the member does not trust it",
      async () => {
        seed(MemberDecryptionType.TrustedDeviceEncryption);
        const client = await provisionedClient();

        // 1. Register without trusting the device
        const registered = await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_tde_registration(request({ trust_device: false }));

        // 2. Verify server state: an encryption V2 account, and an accepted, enrolled member on a
        //    device that holds no keys
        const relogin = await reloginWithUserKey(registered.user_key);
        await expectRegisteredEncryptionV2Account(relogin, registered.user_key);
        expect(membership().status).toBe(OrganizationUserStatusType.Accepted);
        await expectEnrolledIntoAccountRecoveryWithCurrentUserKey(relogin);
        const device = registeredDevice();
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
        const registered = await client
          .getPasswordManagerClient()
          .auth()
          .registration()
          .post_keys_for_tde_registration(request({ accept_organization_invite: false }));

        // 2. Verify server state: an encryption V2 account, and an invited membership without an
        //    account recovery key
        const relogin = await reloginWithUserKey(registered.user_key);
        await expectRegisteredEncryptionV2Account(relogin, registered.user_key);
        expect(membership().status).toBe(OrganizationUserStatusType.Invited);
        expectNotEnrolledIntoAccountRecovery();
      },
      TIMEOUT,
    );
  });
});
