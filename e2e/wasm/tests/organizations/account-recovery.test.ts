// No Kotlin or Swift counterpart: account recovery enrollment and recovery are only exported to
// WASM, and these tests need the server and client emulators, which only `e2e/wasm` has.
import {
  isAccountRecoveryMemberError,
  isRecoverAccountError,
  type OrganizationUserId,
  OrganizationUserType,
  PolicyType,
} from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import { IGNORED_FIELDS, validateVault } from "../../client-emulator/validate";
import type { SeededOrganization } from "../../server-emulator/server-emulator";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { rotateByPassword } from "../user-crypto-management/rotate-helpers";
import { rejection } from "../utils";

const TIMEOUT = 120_000;

/** The organization whose members enroll here; its recorded public key is the one trusted. */
const ORGANIZATION = testVectors.organizations.get("example-org");

/**
 * A V1 member, whose account has no user key id on the server, and its password.
 *
 * `withMasterPassword` because enrollment derives the authentication hash from the member's KDF
 * settings and salt, which only a master-password account has.
 */
const V1_MEMBER = "v1-argon2id-password";
const V1_MEMBER_PASSWORD = testVectors.users.withMasterPassword().get(V1_MEMBER).account.password;

/** A V2 member, whose account has a user key id on the server. */
const V2_MEMBER = "v2-argon2id-blob";
const V2_MEMBER_PASSWORD = testVectors.users.withMasterPassword().get(V2_MEMBER).account.password;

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

  /**
   * Seeds the organization with its account recovery policy enabled, which the server requires for
   * enrolling. `autoEnroll` turns on the policy's automatic enrollment, and `roles` overrides the
   * recorded roles of members, keyed by user vector name.
   *
   * `membersEnrolledInAccountRecovery` start enrolled with their recorded account recovery keys,
   * with no contained key id stored, as for a key stored before the server recorded ids.
   */
  function seedOrganization({
    autoEnroll = false,
    membersEnrolledInAccountRecovery = [],
    roles,
  }: {
    autoEnroll?: boolean;
    membersEnrolledInAccountRecovery?: string[];
    roles?: Record<string, OrganizationUserType>;
  } = {}): SeededOrganization {
    const seeded = harness.server.seedOrganizationTestVector(ORGANIZATION, { roles });
    for (const member of membersEnrolledInAccountRecovery) {
      harness.server.seedAccountRecoveryTestVector(accountRecoveryVector(member));
    }
    harness.server.setPolicy(seeded.organizationId, PolicyType.ResetPassword, {
      enabled: true,
      data: { autoEnrollEnabled: autoEnroll },
    });

    return seeded;
  }

  /** The recorded account recovery vector of `member` in {@link ORGANIZATION}. */
  function accountRecoveryVector(member: string) {
    const vector = testVectors.accountRecovery
      .all()
      .find(
        (candidate) =>
          candidate.organizationVectorName === ORGANIZATION.name &&
          candidate.memberVectorName === member,
      );
    if (vector === undefined) {
      throw new Error(`no account recovery vector for ${member} in ${ORGANIZATION.name}`);
    }

    return vector;
  }

  /** Logs `vectorName`'s account in from a new client and unlocks it with `password`. */
  async function signIn(seeded: SeededOrganization, vectorName: string, password: string) {
    const client = harness.newClientEmulator();
    await client.login(seeded.members[vectorName].email, LoginMethod.Password, password);
    await client.unlock(password);

    return client;
  }

  /** Seeds the organization, then logs the member in and unlocks it. */
  async function signedInMember() {
    const seeded = seedOrganization();
    const member = seeded.members[V1_MEMBER];

    const client = harness.newClientEmulator();
    await client.login(member.email, LoginMethod.Password, V1_MEMBER_PASSWORD);
    await client.unlock(V1_MEMBER_PASSWORD);

    const userId = member.userId as unknown as string;
    // The precondition every test here depends on: this member starts unenrolled.
    expect(storedKey(seeded.organizationId as unknown as string, userId)).toBeUndefined();

    return { seeded, client, userId };
  }

  /** The account recovery key the organization holds for this member, if any. */
  function storedKey(organizationId: string, userId: string): string | undefined {
    return memberRecord(organizationId, userId).accountRecoveryKey;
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

  /** The id of the user key the organization's account recovery key for this member contains. */
  function storedContainedKeyId(organizationId: string, userId: string): string | undefined {
    return memberRecord(organizationId, userId).accountRecoveryKeyContainedKeyId;
  }

  /** Rotates the user key, trusting the organization's public key as a member who confirmed it. */
  async function rotateUserKey(client: ClientEmulator, password: string): Promise<void> {
    const sdk = client.getPasswordManagerClient().user_crypto_management();
    const organizations = await sdk.get_untrusted_organization_public_keys("Skip");
    await sdk.rotate_user_keys({
      key_rotation_method: { Password: { password } },
      trusted_emergency_access_public_keys: [],
      trusted_organization_public_keys: organizations.map(
        (organization) => organization.public_key,
      ),
      upgrade_token_action: "Skip",
    });
  }

  describe("enrollment", () => {
    it(
      "enrolls the member against the fingerprint it was shown",
      async () => {
        const seeded = seedOrganization({ membersEnrolledInAccountRecovery: [V2_MEMBER] });
        const organizationId = String(seeded.organizationId);
        const userId = String(seeded.members[V2_MEMBER].userId);
        const seededKey = storedKey(organizationId, userId);
        // The seeded key predates the field, so a stored id can only come from this enrollment.
        expect(storedContainedKeyId(organizationId, userId)).toBeUndefined();
        const client = await signIn(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);
        const sdk = client.getPasswordManagerClient().account_recovery_member();

        // 1. Read the fingerprint the member would be shown and asked to confirm.
        const phrase = await sdk.get_organization_public_key_fingerprint(seeded.organizationId);

        // 2. Enroll, passing that phrase back as the trust proof.
        await sdk.enroll_in_account_recovery(
          seeded.organizationId,
          { masterPassword: V2_MEMBER_PASSWORD },
          { manuallyTrustedFingerprint: { fingerprintPhrase: phrase } },
        );

        // 3. Verify server state: the organization now holds a new encapsulation of the user key,
        //    with the id of the user key it contains.
        expect(storedKey(organizationId, userId)).toMatch(/^4\./);
        expect(storedKey(organizationId, userId)).not.toBe(seededKey);
        expect(storedContainedKeyId(organizationId, userId)).toBe(
          harness.server.getUser(seeded.members[V2_MEMBER].email).userKeyId,
        );
      },
      TIMEOUT,
    );

    it(
      "refuses to enroll against a fingerprint that is not the organization's",
      async () => {
        const { seeded, client, userId } = await signedInMember();
        const organizationId = seeded.organizationId;
        const sdk = client.getPasswordManagerClient().account_recovery_member();

        // 1. Enroll against a phrase the organization's key does not derive. The phrase is
        //    well-formed, so this fails the trust check rather than failing to parse — which is
        //    what proves the trust proof is doing the work.
        const error = await rejection(
          sdk.enroll_in_account_recovery(
            organizationId,
            { masterPassword: V1_MEMBER_PASSWORD },
            { manuallyTrustedFingerprint: { fingerprintPhrase: "not-this-organizations-phrase" } },
          ),
          isAccountRecoveryMemberError,
        );

        expect(error.variant).toBe("AccountRecoveryMake");

        // 2. Verify server state: the user key never reached a key the member did not confirm.
        expect(storedKey(organizationId as unknown as string, userId)).toBeUndefined();
      },
      TIMEOUT,
    );

    it(
      "enrolls without a fingerprint when the flow cannot show one",
      async () => {
        const { seeded, client, userId } = await signedInMember();
        const organizationId = seeded.organizationId;
        const sdk = client.getPasswordManagerClient().account_recovery_member();

        // Auto-enrollment shows the member no prompt, so it has nothing to trust against.
        await sdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: V1_MEMBER_PASSWORD },
          "untrusted",
        );

        expect(storedKey(organizationId as unknown as string, userId)).toMatch(/^4\./);
      },
      TIMEOUT,
    );

    it(
      "enrolls a member whose account has no user key id, storing no contained key id",
      async () => {
        const { seeded, client, userId } = await signedInMember();
        const organizationId = String(seeded.organizationId);
        expect(harness.server.getUser(seeded.members[V1_MEMBER].email).userKeyId).toBeUndefined();

        // 1. Enroll
        await client
          .getPasswordManagerClient()
          .account_recovery_member()
          .enroll_in_account_recovery(
            seeded.organizationId,
            { masterPassword: V1_MEMBER_PASSWORD },
            "untrusted",
          );

        // 2. Verify server state: the key is stored, and no id, since the server had none to
        //    compare with
        expect(storedKey(organizationId, userId)).toMatch(/^4\./);
        expect(storedContainedKeyId(organizationId, userId)).toBeUndefined();

        // 3. Verify the client still sent the id it derives from its V1 user key. Without this,
        //    the steps above would also pass for a client that sent no id.
        const posted = harness.requests.find(
          (request) =>
            request.route ===
            `PUT /organizations/${organizationId}/users/${userId}/reset-password-enrollment`,
        );
        expect(posted?.json()).toMatchObject({
          resetPasswordKeyContainedKeyId: expect.stringMatching(/^[0-9a-f]{32}$/),
        });
      },
      TIMEOUT,
    );

    it(
      "stores the contained key id once the member backfilled its user key id",
      async () => {
        const { seeded, client, userId } = await signedInMember();
        const organizationId = String(seeded.organizationId);
        const sdk = client.getPasswordManagerClient();

        // 1. Backfill the user key id, as the encrypted migrator does
        await sdk.user_crypto_management().user_key_id_backfill();

        // 2. Enroll
        await sdk
          .account_recovery_member()
          .enroll_in_account_recovery(
            seeded.organizationId,
            { masterPassword: V1_MEMBER_PASSWORD },
            "untrusted",
          );

        // 3. Verify server state: the id the V1 user key derives matched the backfilled one
        const userKeyId = harness.server.getUser(seeded.members[V1_MEMBER].email).userKeyId;
        expect(userKeyId).toEqual(expect.any(String));
        expect(storedContainedKeyId(organizationId, userId)).toBe(userKeyId);
      },
      TIMEOUT,
    );

    /**
     * A client unlocked before the member rotated the user key on another device still holds the
     * old user key, and would hand the organization a key that no longer opens the vault. The
     * server logs the member's other devices out on such a rotation, so the client logs in again.
     *
     *   stale    ── unlock ─────────────────────────── enroll ✗ ── login ─▶ unlock ─▶ enroll ✓
     *   rotating ── unlock ─▶ rotate ─┘ (the server now knows the new user key id)
     */
    it(
      "refuses an enrollment from a client that holds a rotated user key, until it logs in again",
      async () => {
        const seeded = seedOrganization({ membersEnrolledInAccountRecovery: [V2_MEMBER] });
        const organizationId = String(seeded.organizationId);
        const userId = String(seeded.members[V2_MEMBER].userId);
        const stale = await signIn(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);

        // 1. Rotate the user key on another device
        const rotating = await signIn(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);
        await rotateUserKey(rotating, V2_MEMBER_PASSWORD);
        const rotated = { ...memberRecord(organizationId, userId) };
        const rotatedUserKeyId = harness.server.getUser(seeded.members[V2_MEMBER].email).userKeyId;
        expect(rotated.accountRecoveryKeyContainedKeyId).toBe(rotatedUserKeyId);

        // 2. Enroll from the stale client
        const error = await rejection(
          stale
            .getPasswordManagerClient()
            .account_recovery_member()
            .enroll_in_account_recovery(
              seeded.organizationId,
              { masterPassword: V2_MEMBER_PASSWORD },
              "untrusted",
            ),
          isAccountRecoveryMemberError,
        );

        // 3. Verify the server refused it for the user key it contains, and kept the key the
        //    rotation stored
        expect(error.variant).toBe("Api");
        expect(error.message).toContain("does not contain the current user key");
        expect(memberRecord(organizationId, userId)).toEqual(rotated);

        // 4. Log the stale client in again on the same device, which brings it onto the new user
        //    key, and enroll again
        await stale.login(
          seeded.members[V2_MEMBER].email,
          LoginMethod.Password,
          V2_MEMBER_PASSWORD,
        );
        await stale.unlock(V2_MEMBER_PASSWORD);
        await stale
          .getPasswordManagerClient()
          .account_recovery_member()
          .enroll_in_account_recovery(
            seeded.organizationId,
            { masterPassword: V2_MEMBER_PASSWORD },
            "untrusted",
          );

        // 5. Verify server state: the new key contains the rotated user key
        expect(storedKey(organizationId, userId)).not.toBe(rotated.accountRecoveryKey);
        expect(storedContainedKeyId(organizationId, userId)).toBe(rotatedUserKeyId);
      },
      TIMEOUT,
    );

    /**
     * A V1 to V2 upgrade on another device does not log the member's other devices out: a client
     * that still holds the V1 user key syncs the V2 upgrade token, and re-initializes onto the V2
     * user key with it, as the clients do.
     *
     *   stale     ── unlock (V1) ──────────────────────── enroll ✗ ── sync ─▶ reinit ─▶ enroll ✓
     *   upgrading ── unlock (V1) ─▶ upgrade to V2 ─┘ (the server now knows the V2 user key id)
     */
    it(
      "refuses an enrollment from a client that holds the V1 user key after a V2 upgrade, until it syncs the upgrade",
      async () => {
        const seeded = seedOrganization();
        const organizationId = String(seeded.organizationId);
        const email = seeded.members[V1_MEMBER].email;
        const userId = String(seeded.members[V1_MEMBER].userId);
        const stale = await signIn(seeded, V1_MEMBER, V1_MEMBER_PASSWORD);

        // 1. Upgrade the user key to V2 on another device
        const upgrading = await signIn(seeded, V1_MEMBER, V1_MEMBER_PASSWORD);
        await rotateByPassword(
          upgrading.getPasswordManagerClient(),
          V1_MEMBER_PASSWORD,
          "CreateIfNeeded",
        );
        const upgradedUserKeyId = harness.server.getUser(email).userKeyId;
        expect(upgradedUserKeyId).toEqual(expect.any(String));

        // 2. Enroll from the stale client, which sends the id it derives from its V1 user key
        const error = await rejection(
          stale
            .getPasswordManagerClient()
            .account_recovery_member()
            .enroll_in_account_recovery(
              seeded.organizationId,
              { masterPassword: V1_MEMBER_PASSWORD },
              "untrusted",
            ),
          isAccountRecoveryMemberError,
        );

        // 3. Verify the server refused it for the user key it contains, and stored nothing
        expect(error.variant).toBe("Api");
        expect(error.message).toContain("does not contain the current user key");
        expect(storedKey(organizationId, userId)).toBeUndefined();

        // 4. Sync the upgrade, re-initialize onto the V2 user key, and enroll again
        await stale.sync();
        await stale.reinit();
        await stale
          .getPasswordManagerClient()
          .account_recovery_member()
          .enroll_in_account_recovery(
            seeded.organizationId,
            { masterPassword: V1_MEMBER_PASSWORD },
            "untrusted",
          );

        // 5. Verify server state: the key contains the V2 user key
        expect(storedKey(organizationId, userId)).toMatch(/^4\./);
        expect(storedContainedKeyId(organizationId, userId)).toBe(upgradedUserKeyId);
      },
      TIMEOUT,
    );
  });

  describe("withdrawal", () => {
    it(
      "withdraws the member, clearing the key the organization held",
      async () => {
        const { seeded, client, userId } = await signedInMember();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const sdk = client.getPasswordManagerClient().account_recovery_member();

        // 1. Enroll, so there is a key to remove.
        await sdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: V1_MEMBER_PASSWORD },
          "untrusted",
        );
        // The round trip is only meaningful if the first half actually stored something.
        expect(storedKey(organization, userId)).toMatch(/^4\./);

        // 2. Withdraw.
        await sdk.withdraw_from_account_recovery(organizationId);

        // 3. Verify server state: the key is gone, not replaced with an empty or unusable one, and
        //    no contained key id is stored.
        expect(storedKey(organization, userId)).toBeUndefined();
        expect(storedContainedKeyId(organization, userId)).toBeUndefined();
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
          .account_recovery_member()
          .withdraw_from_account_recovery(organizationId);

        expect(storedKey(organizationId as unknown as string, userId)).toBeUndefined();
      },
      TIMEOUT,
    );

    it(
      "withdraws a member whose account has a user key id, clearing the key and its contained key id",
      async () => {
        const seeded = seedOrganization();
        const organizationId = String(seeded.organizationId);
        const userId = String(seeded.members[V2_MEMBER].userId);
        const client = await signIn(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);
        const sdk = client.getPasswordManagerClient().account_recovery_member();
        await sdk.enroll_in_account_recovery(
          seeded.organizationId,
          { masterPassword: V2_MEMBER_PASSWORD },
          "untrusted",
        );
        // The withdrawal is only meaningful if the enrollment stored an id.
        expect(storedContainedKeyId(organizationId, userId)).toEqual(expect.any(String));

        // 1. Withdraw
        await sdk.withdraw_from_account_recovery(seeded.organizationId);

        // 2. Verify server state: neither the key nor its id remains
        expect(storedKey(organizationId, userId)).toBeUndefined();
        expect(storedContainedKeyId(organizationId, userId)).toBeUndefined();
      },
      TIMEOUT,
    );

    it(
      "refuses to withdraw the member while the policy enrolls members automatically",
      async () => {
        const seeded = seedOrganization({
          autoEnroll: true,
          membersEnrolledInAccountRecovery: [V2_MEMBER],
        });
        const organizationId = String(seeded.organizationId);
        const userId = String(seeded.members[V2_MEMBER].userId);
        const enrolled = { ...memberRecord(organizationId, userId) };
        const client = await signIn(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);

        // 1. Withdraw
        const error = await rejection(
          client
            .getPasswordManagerClient()
            .account_recovery_member()
            .withdraw_from_account_recovery(seeded.organizationId),
          isAccountRecoveryMemberError,
        );

        // 2. Verify the server refused it and kept the key
        expect(error.variant).toBe("Api");
        expect(memberRecord(organizationId, userId)).toEqual(enrolled);
      },
      TIMEOUT,
    );
  });

  describe("key rotation", () => {
    it(
      "stores the id of the new user key when an enrolled member rotates",
      async () => {
        const seeded = seedOrganization({ membersEnrolledInAccountRecovery: [V2_MEMBER] });
        const organizationId = String(seeded.organizationId);
        const userId = String(seeded.members[V2_MEMBER].userId);
        // The seeded key predates the field, so a stored id can only come from the rotation.
        expect(storedContainedKeyId(organizationId, userId)).toBeUndefined();
        const email = seeded.members[V2_MEMBER].email;
        const seededUserKeyId = harness.server.getUser(email).userKeyId;
        const client = await signIn(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);

        // 1. Rotate the user key
        await rotateUserKey(client, V2_MEMBER_PASSWORD);

        // 2. Verify server state: the re-wrapped key contains the new user key
        const userKeyId = harness.server.getUser(email).userKeyId;
        expect(userKeyId).not.toBe(seededUserKeyId);
        expect(storedContainedKeyId(organizationId, userId)).toBe(userKeyId);
      },
      TIMEOUT,
    );
  });

  // An owner or admin recovers a member's account from the key the member enrolled with. These
  // tests exist for what only the full stack can show: that `AccountRecoveryAction` crosses the
  // FFI boundary in its TypeScript shape, that the admin's unlocked client holds the organization
  // key the recovery needs, and that the password the admin sets is one the member can log in and
  // unlock their own vault with.
  describe("recover_account", () => {
    /** The admin recovering accounts. */
    const ADMIN = "v1-pbkdf2-password";
    const ADMIN_PASSWORD = testVectors.users.withMasterPassword().get(ADMIN).account.password;

    const NEW_PASSWORD = "a new master password an admin set";

    /**
     * Seeds the organization with {@link ADMIN} as an admin, which recovery requires, and
     * {@link V2_MEMBER} enrolled with a key recorded before the SDK.
     */
    function seedWithAdmin(): SeededOrganization {
      return seedOrganization({
        roles: { [ADMIN]: OrganizationUserType.Admin },
        membersEnrolledInAccountRecovery: [V2_MEMBER],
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
    function memberVault(seeded: SeededOrganization, member: string) {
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
      seeded: SeededOrganization,
      member: string,
      oldPassword: string,
      ignoredFields: readonly string[] = [],
    ) {
      const { email } = seeded.members[member];

      // The identity server compares a login against the stored authentication hash, so this
      // login succeeds if the recovery did not replace it.
      await expect(
        harness.newClientEmulator().login(email, LoginMethod.Password, oldPassword),
      ).rejects.toThrow("Invalid username or password provided.");

      // The new password unwraps the same user key, so the vault decrypts unchanged.
      const recovered = await unlocked(email, NEW_PASSWORD);
      await validateVault(recovered, memberVault(seeded, member), ignoredFields);
    }

    it(
      "sets a new master password on a member who enrolled through the SDK",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[V1_MEMBER];
        const userId = member.userId as unknown as string;

        // 1. The member enrolls, trusting the fingerprint it was shown.
        const memberClient = await unlocked(member.email, V1_MEMBER_PASSWORD);
        const memberSdk = memberClient.getPasswordManagerClient().account_recovery_member();
        const phrase = await memberSdk.get_organization_public_key_fingerprint(organizationId);
        await memberSdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: V1_MEMBER_PASSWORD },
          { manuallyTrustedFingerprint: { fingerprintPhrase: phrase } },
        );

        // 2. The admin sets the member a new master password.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        await admin
          .getPasswordManagerClient()
          .account_recovery_administrator()
          .recover_account(organizationId, organizationUserId(organization, userId), {
            type: "resetMasterPassword",
            newMasterPassword: NEW_PASSWORD,
            email: member.email,
          });

        // 3. Verify the member logs in with the new password and decrypts their vault.
        await expectRecoveredWithNewPassword(seeded, V1_MEMBER, V1_MEMBER_PASSWORD);
      },
      TIMEOUT,
    );

    it(
      "sets a new master password and resets two-step login on a member enrolled before the SDK",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[V2_MEMBER];

        // 1. The admin recovers a V2 member from the key the organization was seeded with.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        await admin
          .getPasswordManagerClient()
          .account_recovery_administrator()
          .recover_account(
            organizationId,
            organizationUserId(organization, member.userId as unknown as string),
            {
              type: "resetMasterPasswordAndTwoFactor",
              newMasterPassword: NEW_PASSWORD,
              email: member.email,
            },
          );

        // 2. Verify server state. Two-step login is not modelled, so the flag is read off the
        //    request.
        expect(postedRecoveries(organization)).toEqual([
          expect.objectContaining({ resetMasterPassword: true, resetTwoFactor: true }),
        ]);

        // 3. Verify the member logs in with the new password and decrypts their vault.
        await expectRecoveredWithNewPassword(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);
      },
      TIMEOUT,
    );

    it(
      "sets a new master password on a member who upgraded to user encryption V2 after enrolling",
      async () => {
        const seeded = seedOrganization({
          roles: { [ADMIN]: OrganizationUserType.Admin },
          membersEnrolledInAccountRecovery: [V1_MEMBER],
        });
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[V1_MEMBER];

        // 1. The member upgrades to user encryption V2. The account recovery key still holds the
        //    V1 user key, and the membership's V2 upgrade token holds the V2 one.
        const upgrading = await unlocked(member.email, V1_MEMBER_PASSWORD);
        await rotateByPassword(
          upgrading.getPasswordManagerClient(),
          V1_MEMBER_PASSWORD,
          "CreateIfNeeded",
        );
        // Without a token the recovery takes the path the other tests cover, and the verify step
        // below would pass on it too. Read from the emulator: no client request returns a
        // membership's upgrade token.
        expect(memberRecord(organization, String(member.userId)).v2UpgradeToken).toBeDefined();

        // 2. The admin sets the member a new master password.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        await admin
          .getPasswordManagerClient()
          .account_recovery_administrator()
          .recover_account(
            organizationId,
            organizationUserId(organization, member.userId as unknown as string),
            { type: "resetMasterPassword", newMasterPassword: NEW_PASSWORD, email: member.email },
          );

        // 3. Verify the new password unlocks the V2 user key, which the vault is now encrypted
        //    with. The rotation re-encrypted the cipher keys.
        await expectRecoveredWithNewPassword(seeded, V1_MEMBER, V1_MEMBER_PASSWORD, [
          ...IGNORED_FIELDS,
          "key",
        ]);
      },
      TIMEOUT,
    );

    it(
      "resets only two-step login, leaving the member's master password",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[V2_MEMBER];

        // 1. The admin resets the member's two-step login.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        await admin
          .getPasswordManagerClient()
          .account_recovery_administrator()
          .recover_account(
            organizationId,
            organizationUserId(organization, member.userId as unknown as string),
            { type: "resetTwoFactor" },
          );

        // 2. Verify the request asked for two-step login only. The emulator does not model
        //    two-step login, so the flag is read off the request.
        expect(postedRecoveries(organization)).toEqual([
          expect.objectContaining({ resetMasterPassword: false, resetTwoFactor: true }),
        ]);

        // 3. Verify server state: a fresh client still logs in with the member's own password
        //    and decrypts their vault.
        const memberClient = await unlocked(member.email, V2_MEMBER_PASSWORD);
        await validateVault(memberClient, memberVault(seeded, V2_MEMBER), []);
      },
      TIMEOUT,
    );

    it(
      "cannot set a new master password on a member who withdrew",
      async () => {
        const seeded = seedWithAdmin();
        const organizationId = seeded.organizationId;
        const organization = organizationId as unknown as string;
        const member = seeded.members[V1_MEMBER];
        const userId = member.userId as unknown as string;

        // 1. The member enrolls, then withdraws.
        const memberClient = await unlocked(member.email, V1_MEMBER_PASSWORD);
        const memberSdk = memberClient.getPasswordManagerClient().account_recovery_member();
        await memberSdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: V1_MEMBER_PASSWORD },
          "untrusted",
        );
        await memberSdk.withdraw_from_account_recovery(organizationId);

        // 2. The admin tries to set the member a new master password.
        const admin = await unlocked(seeded.members[ADMIN].email, ADMIN_PASSWORD);
        const error = await rejection(
          admin
            .getPasswordManagerClient()
            .account_recovery_administrator()
            .recover_account(organizationId, organizationUserId(organization, userId), {
              type: "resetMasterPassword",
              newMasterPassword: NEW_PASSWORD,
              email: member.email,
            }),
          isRecoverAccountError,
        );

        // 3. Verify the SDK refused it: the server returned no key to open the member's user
        //    key with, so no recovery request was sent.
        expect(error.variant).toBe("MissingField");
        expect(postedRecoveries(organization)).toEqual([]);

        // 4. Verify server state: a fresh client still logs in with the member's own password
        //    and decrypts their vault.
        const relogin = await unlocked(member.email, V1_MEMBER_PASSWORD);
        await validateVault(relogin, memberVault(seeded, V1_MEMBER), []);
      },
      TIMEOUT,
    );
  });
});
