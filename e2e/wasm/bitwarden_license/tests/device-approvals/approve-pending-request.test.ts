// Commercial-only: `commercial().device_approvals()` exists only in the build made with `build.sh -b`.
// No Kotlin or Swift counterpart: `make_device_approval` is only exported to WASM, and these tests
// need the server and client emulators, which only `e2e/wasm` has.
import {
  isDeviceApprovalError,
  OrganizationUserType,
  PureCrypto,
  UnsignedSharedKeyNamespace,
} from "@bitwarden/sdk-internal";

import {
  type AdminApprovalRequest,
  type ClientEmulator,
  LoginMethod,
} from "../../../client-emulator/client-emulator";
import { IGNORED_FIELDS, validateVault } from "../../../client-emulator/validate";
import type { SeededOrganization } from "../../../server-emulator/server-emulator";
import { rotateByPassword } from "../../../tests/user-crypto-management/rotate-helpers";
import { rejection } from "../../../tests/utils";
import { testVectors } from "../../../vectors/test-vectors";

import { approveOrganizationMemberDevice } from "../../client-emulator/device-approvals";
import { commercialTestHarness, type CommercialTestHarness } from "../../test-harness";

const TIMEOUT = 120_000; // KDF + wasm is slow

const ORGANIZATION = testVectors.organizations.get("device-approval-org");

/**
 * The account recovery administrator: a member of {@link ORGANIZATION} that the seed makes its
 * Owner.
 */
const ADMINISTRATOR = testVectors.users.withMasterPassword().get("v1-pbkdf2-password");

/** A member of {@link ORGANIZATION} with a master password and a V1 user key. */
const PASSWORD_MEMBER = testVectors.users.withMasterPassword().get("v1-argon2id-password");

/** A rotation re-encrypts the cipher keys. */
const ROTATED_FIELDS = [...IGNORED_FIELDS, "key"];

describe("approval of a member's pending admin device request", () => {
  let harness: CommercialTestHarness;
  let org: SeededOrganization;

  beforeEach(() => {
    harness = commercialTestHarness();
    org = harness.server.seedOrganizationTestVector(ORGANIZATION, {
      roles: { [ADMINISTRATOR.name]: OrganizationUserType.Owner },
    });
  }, TIMEOUT);

  afterEach(() => harness.restore());

  function enrollInAccountRecovery(memberName: string): void {
    harness.server.seedAccountRecoveryTestVector(
      testVectors.accountRecovery.get(`${ORGANIZATION.name}-${memberName}`),
    );
  }

  /** Upgrades the member to user encryption V2, which leaves its account recovery key on the V1 user key. */
  async function upgradeToUserEncryptionV2(): Promise<void> {
    const member = harness.newClientEmulator();
    await member.login(
      PASSWORD_MEMBER.account.email,
      LoginMethod.Password,
      PASSWORD_MEMBER.account.password,
    );
    await member.unlock(PASSWORD_MEMBER.account.password);
    await rotateByPassword(
      member.getPasswordManagerClient(),
      PASSWORD_MEMBER.account.password,
      "CreateIfNeeded",
    );
  }

  /**
   * Logs the member in on a new device and asks for admin approval. The device stays locked until
   * an admin approves.
   */
  async function requestApprovalFromNewDevice(
    memberName: string,
  ): Promise<{ device: ClientEmulator; request: AdminApprovalRequest }> {
    const device = harness.newClientEmulator();
    if (memberName === PASSWORD_MEMBER.name) {
      await device.login(
        PASSWORD_MEMBER.account.email,
        LoginMethod.Password,
        PASSWORD_MEMBER.account.password,
      );
    } else {
      // Trusted-device accounts log in through SSO, which the SDK does not implement.
      await device.login(org.members[memberName].email, LoginMethod.Unimplemented);
    }

    return { device, request: await device.requestAdminApproval() };
  }

  async function unlockAdministrator(): Promise<ClientEmulator> {
    const administrator = harness.newClientEmulator();
    await administrator.login(
      ADMINISTRATOR.account.email,
      LoginMethod.Password,
      ADMINISTRATOR.account.password,
    );
    await administrator.unlock(ADMINISTRATOR.account.password);

    return administrator;
  }

  function membership(memberName: string) {
    return harness.server.getOrganizationMember(org.organizationId, org.members[memberName].email);
  }

  /**
   * The member's current user key: the recorded user key, or after an upgrade to user encryption
   * V2, the V2 user key that the membership's V2 upgrade token wraps with the recorded V1 user key.
   */
  function currentUserKey(memberName: string, upgraded: boolean): Buffer {
    const recordedUserKey = Buffer.from(
      testVectors.users.get(memberName).rawCryptographicState.userKey,
      "base64",
    );
    if (!upgraded) {
      return recordedUserKey;
    }

    const wrappedV2UserKey = String(membership(memberName).v2UpgradeToken!.wrapped_user_key_2);
    return Buffer.from(PureCrypto.unwrap_symmetric_key(wrappedV2UserKey, recordedUserKey));
  }

  /** The user key that the administrator shared with the device in its answer to `request`. */
  function sharedUserKey(request: AdminApprovalRequest): Buffer {
    const answered = harness.server.db.authRequests.get(request.id)!;
    return Buffer.from(
      PureCrypto.decapsulate_key_unsigned(
        answered.key!,
        Buffer.from(request.privateKey, "base64"),
        UnsignedSharedKeyNamespace.AuthRequest,
      ),
      "base64",
    );
  }

  for (const { name, memberName, upgradeFirst, ignoredFields } of [
    {
      name: "a member with a V1 user key",
      memberName: "v1-argon2id-tde",
      upgradeFirst: false,
      ignoredFields: [],
    },
    {
      name: "a member with a V2 user key",
      memberName: "v2-argon2id-tde",
      upgradeFirst: false,
      ignoredFields: [],
    },
    {
      name: "a member upgraded to user encryption V2",
      memberName: PASSWORD_MEMBER.name,
      upgradeFirst: true,
      ignoredFields: ROTATED_FIELDS,
    },
  ]) {
    it(
      `unlocks the new device of ${name} with the member's current user key`,
      async () => {
        enrollInAccountRecovery(memberName);
        if (upgradeFirst) {
          await upgradeToUserEncryptionV2();
          // The account recovery key holds the V1 user key, and the membership's V2 upgrade token
          // leads from it to the V2 user key.
          expect(membership(memberName).v2UpgradeToken).toBeDefined();
        }

        // 1. The member asks for approval from a new, locked device
        const { device, request } = await requestApprovalFromNewDevice(memberName);

        // 2. The administrator approves the request
        const administrator = await unlockAdministrator();
        await approveOrganizationMemberDevice(administrator, org.organizationId, request.id);

        // 3. Verify server state: the approval holds the member's current user key. The device
        //    would also unlock with the V1 user key after an upgrade, since the SDK unwraps the V2
        //    user key with the account's own V2 upgrade token.
        const stored = harness.server.db.authRequests.get(request.id);
        expect(stored?.approved).toBe(true);
        expect(sharedUserKey(request)).toEqual(currentUserKey(memberName, upgradeFirst));

        // 4. Verify the device unlocks with the shared user key and decrypts the member's vault
        //    and the organization's vault
        await device.unlockWithAdminApproval(request);
        const own = org.members[memberName].seed;
        await validateVault(
          device,
          {
            ...own,
            vault: {
              ciphers: [...(own.vault?.ciphers ?? []), ...(org.seed.vault?.ciphers ?? [])],
              folders: own.vault?.folders,
            },
          },
          ignoredFields,
        );
      },
      TIMEOUT,
    );
  }

  it(
    "does not approve the request of a member whose membership V2 upgrade token was tampered with",
    async () => {
      enrollInAccountRecovery(PASSWORD_MEMBER.name);
      await upgradeToUserEncryptionV2();
      const v2UpgradeToken = membership(PASSWORD_MEMBER.name).v2UpgradeToken!;
      membership(PASSWORD_MEMBER.name).v2UpgradeToken = {
        wrapped_user_key_1: v2UpgradeToken.wrapped_user_key_2,
        wrapped_user_key_2: v2UpgradeToken.wrapped_user_key_1,
      };
      const { request } = await requestApprovalFromNewDevice(PASSWORD_MEMBER.name);

      // 1. The administrator approves the request
      const administrator = await unlockAdministrator();
      const error = await rejection(
        approveOrganizationMemberDevice(administrator, org.organizationId, request.id),
        isDeviceApprovalError,
      );

      // 2. Verify the SDK refused the membership's V2 upgrade token and the request stays pending
      expect(error.variant).toBe("UpgradeTokenUnwrapFailed");
      const stored = harness.server.db.authRequests.get(request.id);
      expect(stored?.approved).toBeNull();
      expect(stored?.key).toBeNull();
    },
    TIMEOUT,
  );
});
