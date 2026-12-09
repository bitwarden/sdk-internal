// No Kotlin or Swift counterpart: account recovery enrollment and recovery are only exported to
// WASM, and these tests need the server and client emulators, which only `e2e/wasm` has.
import {
  isOrganizationUsersManagementError,
  type OrganizationUserId,
  OrganizationUserType,
} from "@bitwarden/sdk-internal";

import { LoginMethod } from "../../client-emulator/client-emulator";
import { validateVault } from "../../client-emulator/validate";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { rejection } from "../utils";

const TIMEOUT = 120_000;

/** The organization whose members enroll here; its recorded public key is the one trusted. */
const ORGANIZATION = testVectors.organizations.get("example-org");

/**
 * The member acting in each test, and its password.
 *
 * `withMasterPassword` because enrollment derives the authentication hash from the member's KDF
 * settings and salt, which only a master-password account has. This particular member is the one
 * the organization vector seeds *without* an account recovery key, so an absent key means not
 * enrolled rather than merely matching what was seeded — the other two members start enrolled,
 * and would make every assertion here pass vacuously.
 */
const MEMBER = "v1-argon2id-password";
const MEMBER_PASSWORD = testVectors.users.withMasterPassword().get(MEMBER).account.password;

// The Rust unit tests cover the crypto and the request building in detail. These tests exist for
// what only the full stack can show: that the enums cross the FFI boundary in their TypeScript
// shape, that the key the member enrolled is the one the organization ends up holding, and that
// withdrawal clears it on the server rather than merely posting an empty request.
describe("account recovery", () => {
  let harness: TestHarness;

  beforeEach(() => {
    harness = testHarness();
  }, TIMEOUT);

  afterEach(() => harness.restore());

  /** Seeds the organization, then logs the member in and unlocks it. */
  async function signedInMember() {
    const seeded = harness.server.seedOrganizationTestVector(ORGANIZATION);
    const member = seeded.members[MEMBER];

    const client = harness.newClientEmulator();
    await client.login(member.email, LoginMethod.Password, MEMBER_PASSWORD);
    await client.unlock(MEMBER_PASSWORD);

    const userId = member.userId as unknown as string;
    // The precondition every test here depends on: this member starts unenrolled.
    expect(hasNoStoredKey(seeded.organizationId as unknown as string, userId)).toBe(true);

    return { seeded, client, userId };
  }

  /** The account recovery key the organization holds for this member, if any. */
  function storedKey(organizationId: string, userId: string): string | undefined {
    return memberRecord(organizationId, userId).accountRecoveryKey;
  }

  /**
   * Whether the organization holds no key at all for this member.
   *
   * Checked as the absence of the property rather than an `undefined` value: a withdrawal that
   * assigned `undefined` instead of removing the key would read back identically through
   * {@link storedKey}, and the assertion would pass on a withdrawal that stored nothing.
   */
  function hasNoStoredKey(organizationId: string, userId: string): boolean {
    return !("accountRecoveryKey" in memberRecord(organizationId, userId));
  }

  function memberRecord(organizationId: string, userId: string) {
    const member = harness.server
      .getOrganization(organizationId)
      .members.find((candidate) => candidate.userId === userId);
    if (member === undefined) {
      throw new Error(`no member ${userId} in organization ${organizationId}`);
    }
    return member;
  }

  it(
    "enrolls the member against the fingerprint it was shown",
    async () => {
      const { seeded, client, userId } = await signedInMember();
      const organizationId = seeded.organizationId;
      const sdk = client.getPasswordManagerClient().organization_users_management();

      // 1. Read the fingerprint the member would be shown and asked to confirm.
      const phrase = await sdk.get_organization_public_key_fingerprint(organizationId);

      // 2. Enroll, passing that phrase back as the trust proof.
      await sdk.enroll_in_account_recovery(
        organizationId,
        { masterPassword: MEMBER_PASSWORD },
        { manuallyTrustedFingerprint: { fingerprintPhrase: phrase } },
      );

      // 3. Verify server state: the organization now holds an encapsulation of the user key.
      const stored = storedKey(organizationId as unknown as string, userId);
      expect(stored).toMatch(/^4\./);
    },
    TIMEOUT,
  );

  it(
    "refuses to enroll against a fingerprint that is not the organization's",
    async () => {
      const { seeded, client, userId } = await signedInMember();
      const organizationId = seeded.organizationId;
      const sdk = client.getPasswordManagerClient().organization_users_management();

      // 1. Enroll against a phrase the organization's key does not derive. The phrase is
      //    well-formed, so this fails the trust check rather than failing to parse — which is
      //    what proves the trust proof is doing the work.
      const error = await rejection(
        sdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: MEMBER_PASSWORD },
          { manuallyTrustedFingerprint: { fingerprintPhrase: "not-this-organizations-phrase" } },
        ),
        isOrganizationUsersManagementError,
      );

      expect(error.variant).toBe("AccountRecoveryMake");

      // 2. Verify server state: the user key never reached a key the member did not confirm.
      expect(hasNoStoredKey(organizationId as unknown as string, userId)).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "enrolls without a fingerprint when the flow cannot show one",
    async () => {
      const { seeded, client, userId } = await signedInMember();
      const organizationId = seeded.organizationId;
      const sdk = client.getPasswordManagerClient().organization_users_management();

      // Auto-enrollment shows the member no prompt, so it has nothing to trust against.
      await sdk.enroll_in_account_recovery(
        organizationId,
        { masterPassword: MEMBER_PASSWORD },
        "untrusted",
      );

      expect(storedKey(organizationId as unknown as string, userId)).toMatch(/^4\./);
    },
    TIMEOUT,
  );

  it(
    "withdraws the member, clearing the key the organization held",
    async () => {
      const { seeded, client, userId } = await signedInMember();
      const organizationId = seeded.organizationId;
      const organization = organizationId as unknown as string;
      const sdk = client.getPasswordManagerClient().organization_users_management();

      // 1. Enroll, so there is a key to remove.
      await sdk.enroll_in_account_recovery(
        organizationId,
        { masterPassword: MEMBER_PASSWORD },
        "untrusted",
      );
      // The round trip is only meaningful if the first half actually stored something.
      expect(storedKey(organization, userId)).toMatch(/^4\./);

      // 2. Withdraw.
      await sdk.withdraw_from_account_recovery(organizationId);

      // 3. Verify server state: the key is gone, not replaced with an empty or unusable one.
      expect(hasNoStoredKey(organization, userId)).toBe(true);
    },
    TIMEOUT,
  );

  it(
    "withdraws a member that was never enrolled without storing anything",
    async () => {
      const { seeded, client, userId } = await signedInMember();
      const organizationId = seeded.organizationId;

      await client
        .getPasswordManagerClient()
        .organization_users_management()
        .withdraw_from_account_recovery(organizationId);

      expect(hasNoStoredKey(organizationId as unknown as string, userId)).toBe(true);
    },
    TIMEOUT,
  );

  // An owner or admin recovers a member's account from the key the member enrolled with. These
  // tests exist for what only the full stack can show: that `AccountRecoveryAction` crosses the
  // FFI boundary in its TypeScript shape, that the admin's unlocked client holds the organization
  // key the recovery needs, and that the password the admin sets is one the member can log in and
  // unlock their own vault with.
  describe("recover_account", () => {
    /** The admin recovering accounts. Seeded enrolled, which plays no part here. */
    const ADMIN = "v1-pbkdf2-password";
    const ADMIN_PASSWORD = testVectors.users.withMasterPassword().get(ADMIN).account.password;

    /** A V2 member the organization vector seeds enrolled, with a key recorded before the SDK. */
    const SEEDED_ENROLLED_MEMBER = "v2-argon2id-blob";
    const SEEDED_ENROLLED_MEMBER_PASSWORD = testVectors.users
      .withMasterPassword()
      .get(SEEDED_ENROLLED_MEMBER).account.password;

    const NEW_PASSWORD = "a new master password an admin set";

    /** Seeds the organization with {@link ADMIN} as an admin, which recovery requires. */
    function seedWithAdmin() {
      return harness.server.seedOrganizationTestVector(ORGANIZATION, {
        roles: { [ADMIN]: OrganizationUserType.Admin },
      });
    }

    /** Logs a member in and unlocks it, which loads the organization key an admin needs. */
    async function unlocked(email: string, password: string) {
      const client = harness.newClientEmulator();
      await client.login(email, LoginMethod.Password, password);
      await client.unlock(password);
      return client;
    }

    /**
     * The id an admin addresses the member's membership by.
     *
     * Read from the server rather than learned through the SDK: the admin console reads it from
     * the member list, which the SDK does not wrap and the emulator does not model.
     */
    function organizationUserId(organizationId: string, userId: string): OrganizationUserId {
      return memberRecord(organizationId, userId)
        .organizationUserId as unknown as OrganizationUserId;
    }

    /** The recovery requests the server received, for what the emulator does not model. */
    function postedRecoveries(organizationId: string) {
      return harness.requests
        .filter(
          (request) =>
            request.method === "PUT" &&
            request.path.startsWith(`/organizations/${organizationId}/users/`) &&
            request.path.endsWith("/recover-account"),
        )
        .map((request) =>
          request.json<{ resetMasterPassword: boolean; resetTwoFactor: boolean }>(),
        );
    }

    /** What the member decrypts: its own vault, plus the organization's ciphers. */
    function memberVault(seeded: ReturnType<typeof seedWithAdmin>, member: string) {
      const own = seeded.members[member].seed.vault;
      return {
        vault: {
          ciphers: [...(own?.ciphers ?? []), ...(seeded.seed.vault?.ciphers ?? [])],
          folders: own?.folders,
        },
      };
    }

    /**
     * Asserts the member can no longer log in with `oldPassword`, and can log in with the password
     * the admin set and decrypt its vault, unchanged.
     */
    async function expectRecoveredWithNewPassword(
      seeded: ReturnType<typeof seedWithAdmin>,
      member: string,
      oldPassword: string,
    ) {
      const { email } = seeded.members[member];

      // The identity server compares a login against the stored authentication hash, so this
      // login succeeds if the recovery did not replace it.
      await expect(
        harness.newClientEmulator().login(email, LoginMethod.Password, oldPassword),
      ).rejects.toThrow("Invalid username or password provided.");

      // The new password unwraps the same user key, so the vault decrypts unchanged.
      const recovered = await unlocked(email, NEW_PASSWORD);
      await validateVault(recovered, memberVault(seeded, member), []);
    }

    it(
      "sets a new master password on a member who enrolled through the SDK",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[MEMBER];
        const userId = member.userId as unknown as string;

        // 1. The member enrolls, trusting the fingerprint it was shown.
        const memberClient = await unlocked(member.email, MEMBER_PASSWORD);
        const memberSdk = memberClient.getPasswordManagerClient().organization_users_management();
        const phrase = await memberSdk.get_organization_public_key_fingerprint(organizationId);
        await memberSdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: MEMBER_PASSWORD },
          { manuallyTrustedFingerprint: { fingerprintPhrase: phrase } },
        );

        // 2. The admin sets the member a new master password.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        await admin
          .getPasswordManagerClient()
          .organization_users_management()
          .recover_account(organizationId, organizationUserId(organization, userId), {
            resetMasterPassword: { newMasterPassword: NEW_PASSWORD, email: member.email },
          });

        // 3. Verify the member logs in with the new password and decrypts their vault.
        await expectRecoveredWithNewPassword(seeded, MEMBER, MEMBER_PASSWORD);
      },
      TIMEOUT,
    );

    it(
      "sets a new master password and resets two-step login on a member enrolled before the SDK",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[SEEDED_ENROLLED_MEMBER];

        // 1. The admin recovers a V2 member from the key the organization was seeded with.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        await admin
          .getPasswordManagerClient()
          .organization_users_management()
          .recover_account(
            organizationId,
            organizationUserId(organization, member.userId as unknown as string),
            {
              resetMasterPasswordAndTwoFactor: {
                newMasterPassword: NEW_PASSWORD,
                email: member.email,
              },
            },
          );

        // 2. Verify server state. Two-step login is not modelled, so the flag is read off the
        //    request.
        expect(postedRecoveries(organization)).toEqual([
          expect.objectContaining({ resetMasterPassword: true, resetTwoFactor: true }),
        ]);

        // 3. Verify the member logs in with the new password and decrypts their vault.
        await expectRecoveredWithNewPassword(
          seeded,
          SEEDED_ENROLLED_MEMBER,
          SEEDED_ENROLLED_MEMBER_PASSWORD,
        );
      },
      TIMEOUT,
    );

    it(
      "resets only two-step login, leaving the member's master password",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[SEEDED_ENROLLED_MEMBER];
        const unlockBefore = harness.server.getUser(member.email).masterPasswordUnlock;

        // 1. The admin resets the member's two-step login.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        await admin
          .getPasswordManagerClient()
          .organization_users_management()
          .recover_account(
            organizationId,
            organizationUserId(organization, member.userId as unknown as string),
            "resetTwoFactor",
          );

        // 2. Verify server state: the request asked for two-step login only, which is not
        //    modelled, and the master password is untouched.
        expect(postedRecoveries(organization)).toEqual([
          expect.objectContaining({ resetMasterPassword: false, resetTwoFactor: true }),
        ]);
        expect(harness.server.getUser(member.email).masterPasswordUnlock).toEqual(unlockBefore);

        // 3. Verify the member still logs in with their own password.
        const memberClient = await unlocked(member.email, SEEDED_ENROLLED_MEMBER_PASSWORD);
        await validateVault(memberClient, memberVault(seeded, SEEDED_ENROLLED_MEMBER), []);
      },
      TIMEOUT,
    );

    it(
      "cannot set a new master password on a member who withdrew",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[MEMBER];
        const userId = member.userId as unknown as string;

        // 1. The member enrolls, then withdraws.
        const memberClient = await unlocked(member.email, MEMBER_PASSWORD);
        const memberSdk = memberClient.getPasswordManagerClient().organization_users_management();
        await memberSdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: MEMBER_PASSWORD },
          "untrusted",
        );
        await memberSdk.withdraw_from_account_recovery(organizationId);
        const unlockBefore = harness.server.getUser(member.email).masterPasswordUnlock;

        // 2. The admin finds no key to open the member's user key with.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        const error = await rejection(
          admin
            .getPasswordManagerClient()
            .organization_users_management()
            .recover_account(organizationId, organizationUserId(organization, userId), {
              resetMasterPassword: { newMasterPassword: NEW_PASSWORD, email: member.email },
            }),
          isOrganizationUsersManagementError,
        );
        expect(error.variant).toBe("MissingField");

        // 3. Verify server state: nothing was posted, and the member's password is unchanged.
        expect(postedRecoveries(organization)).toEqual([]);
        expect(harness.server.getUser(member.email).masterPasswordUnlock).toEqual(unlockBefore);
      },
      TIMEOUT,
    );
  });
});
