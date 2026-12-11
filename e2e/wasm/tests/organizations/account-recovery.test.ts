// No Kotlin or Swift counterpart: account recovery enrollment is only exported to WASM, and these
// tests need the server and client emulators, which only `e2e/wasm` has.
import { isAccountRecoveryMemberError, PolicyType } from "@bitwarden/sdk-internal";

import { LoginMethod, type ClientEmulator } from "../../client-emulator/client-emulator";
import type { SeededOrganization } from "../../server-emulator/server-emulator";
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

/**
 * A V2 member, whose account has a user key id on the server. The organization vector seeds it
 * enrolled, with no contained key id stored, as for a key stored before the server recorded ids.
 */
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
   * enrolling. `autoEnroll` turns on the policy's automatic enrollment.
   */
  function seedOrganization(autoEnroll = false): SeededOrganization {
    const seeded = harness.server.seedOrganizationTestVector(ORGANIZATION);
    harness.server.setPolicy(seeded.organizationId, PolicyType.ResetPassword, {
      enabled: true,
      data: { autoEnrollEnabled: autoEnroll },
    });

    return seeded;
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
      const sdk = client.getPasswordManagerClient().account_recovery_member();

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
      const sdk = client.getPasswordManagerClient().account_recovery_member();

      // 1. Enroll against a phrase the organization's key does not derive. The phrase is
      //    well-formed, so this fails the trust check rather than failing to parse — which is
      //    what proves the trust proof is doing the work.
      const error = await rejection(
        sdk.enroll_in_account_recovery(
          organizationId,
          { masterPassword: MEMBER_PASSWORD },
          { manuallyTrustedFingerprint: { fingerprintPhrase: "not-this-organizations-phrase" } },
        ),
        isAccountRecoveryMemberError,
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
      const sdk = client.getPasswordManagerClient().account_recovery_member();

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
      const sdk = client.getPasswordManagerClient().account_recovery_member();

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
        .account_recovery_member()
        .withdraw_from_account_recovery(organizationId);

      expect(hasNoStoredKey(organizationId as unknown as string, userId)).toBe(true);
    },
    TIMEOUT,
  );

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

  describe("contained key id", () => {
    it(
      "stores the id of the member's current user key",
      async () => {
        const seeded = seedOrganization();
        const organizationId = String(seeded.organizationId);
        const userId = String(seeded.members[V2_MEMBER].userId);
        // The seeded key predates the field, so a stored id can only come from this enrollment.
        expect(storedContainedKeyId(organizationId, userId)).toBeUndefined();
        const client = await signIn(seeded, V2_MEMBER, V2_MEMBER_PASSWORD);

        // 1. Enroll again, replacing the seeded key
        await client
          .getPasswordManagerClient()
          .account_recovery_member()
          .enroll_in_account_recovery(
            seeded.organizationId,
            { masterPassword: V2_MEMBER_PASSWORD },
            "untrusted",
          );

        // 2. Verify server state: the key contains the user key the server knows as current
        const userKeyId = harness.server.getUser(seeded.members[V2_MEMBER].email).userKeyId;
        expect(userKeyId).toEqual(expect.any(String));
        expect(storedContainedKeyId(organizationId, userId)).toBe(userKeyId);
      },
      TIMEOUT,
    );

    it(
      "enrolls a member whose account has no user key id, storing no contained key id",
      async () => {
        const { seeded, client, userId } = await signedInMember();
        const organizationId = String(seeded.organizationId);
        expect(harness.server.getUser(seeded.members[MEMBER].email).userKeyId).toBeUndefined();

        // 1. Enroll
        await client
          .getPasswordManagerClient()
          .account_recovery_member()
          .enroll_in_account_recovery(
            seeded.organizationId,
            { masterPassword: MEMBER_PASSWORD },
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
            { masterPassword: MEMBER_PASSWORD },
            "untrusted",
          );

        // 3. Verify server state: the id the V1 user key derives matched the backfilled one
        const userKeyId = harness.server.getUser(seeded.members[MEMBER].email).userKeyId;
        expect(userKeyId).toEqual(expect.any(String));
        expect(storedContainedKeyId(organizationId, userId)).toBe(userKeyId);
      },
      TIMEOUT,
    );

    it(
      "removes the contained key id on withdrawal",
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
        const member = memberRecord(organizationId, userId);
        expect("accountRecoveryKey" in member).toBe(false);
        expect("accountRecoveryKeyContainedKeyId" in member).toBe(false);
      },
      TIMEOUT,
    );

    /**
     * A client unlocked before the member rotated the user key on another device still holds the
     * old user key, and would hand the organization a key that no longer opens the vault.
     *
     *   stale    ── unlock ─────────────────────────── enroll ✗ ── sync ─▶ lock ─▶ unlock ─▶ enroll ✓
     *   rotating ── unlock ─▶ rotate ─┘ (the server now knows the new user key id)
     */
    it(
      "refuses an enrollment from a client that holds a rotated user key, until it unlocks again",
      async () => {
        const seeded = seedOrganization();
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

        // 3. Verify the server refused it and kept the key the rotation stored
        expect(error.variant).toBe("Api");
        expect(memberRecord(organizationId, userId)).toEqual(rotated);

        // 4. Bring the stale client onto the new user key, and enroll again
        await stale.sync();
        await stale.lock();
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

    it(
      "stores the id of the new user key when an enrolled member rotates",
      async () => {
        const seeded = seedOrganization();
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

  describe("automatic enrollment policy", () => {
    it(
      "refuses to withdraw the member while the policy enrolls members automatically",
      async () => {
        const seeded = seedOrganization(true);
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
});
