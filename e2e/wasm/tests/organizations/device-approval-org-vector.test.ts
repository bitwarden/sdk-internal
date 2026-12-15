// No Kotlin or Swift counterpart: seeding an organization vector needs the server and client
// emulators, which only `e2e/wasm` has.
import { LoginMethod } from "../../client-emulator/client-emulator";
import { validateVault } from "../../client-emulator/validate";
import type { SeedAccount, SeededOrganization } from "../../server-emulator/server-emulator";
import { testHarness, type TestHarness } from "../../test-harness";
import { hasMasterPassword, unlockMethodName } from "../../vectors/load";
import { testVectors } from "../../vectors/test-vectors";

const TIMEOUT = 120_000; // KDF + wasm is slow

const ORGANIZATION = testVectors.organizations.get("device-approval-org");

/** Every unlock method of every member, since each is a separate way to reach the organization key. */
const MEMBER_UNLOCKS = ORGANIZATION.members.flatMap((member) => {
  const vector = testVectors.users.get(member.userVectorName);
  return vector.unlockMethods.map((method) => ({
    name: vector.name,
    methodName: unlockMethodName(method),
    vector,
    method,
  }));
});

describe("device-approval-org vector", () => {
  let harness: TestHarness;
  let org: SeededOrganization;

  beforeEach(() => {
    harness = testHarness();
    org = harness.server.seedOrganizationTestVector(ORGANIZATION);
  });

  afterEach(() => harness.restore());

  it("has an admin, a master-password member and two members without one", () => {
    const withoutMasterPassword = ORGANIZATION.members
      .map((member) => testVectors.users.get(member.userVectorName))
      .filter((vector) => !hasMasterPassword(vector))
      .map((vector) => vector.name);

    expect(ORGANIZATION.members.map((member) => member.userVectorName)).toEqual([
      "v1-pbkdf2-password",
      "v1-argon2id-password",
      "v1-argon2id-tde",
      "v2-argon2id-tde",
    ]);
    expect(withoutMasterPassword).toEqual(["v1-argon2id-tde", "v2-argon2id-tde"]);
  });

  it("has an account recovery enrollment for every member, which seeding stores", () => {
    const enrollments = testVectors.accountRecovery
      .all()
      .filter((vector) => vector.organizationVectorName === ORGANIZATION.name);

    expect(enrollments.map((vector) => vector.memberVectorName).sort()).toEqual(
      ORGANIZATION.members.map((member) => member.userVectorName).sort(),
    );

    for (const enrollment of enrollments) {
      harness.server.seedAccountRecoveryTestVector(enrollment);
      const email = org.members[enrollment.memberVectorName].email;
      expect(
        harness.server.getOrganizationMember(org.organizationId, email).accountRecoveryKey,
      ).toBe(enrollment.accountRecoveryKey);
    }
  });

  it.each(MEMBER_UNLOCKS)(
    "$name decrypts the organization's vault after unlocking via $methodName",
    async ({ vector, method }) => {
      const member = org.members[vector.name];
      const client = harness.newClientEmulator();

      // 1. Log in and unlock as the member
      // Only password login is implemented; trusted-device accounts skip authentication.
      if (hasMasterPassword(vector)) {
        await client.login(member.email, LoginMethod.Password, vector.account.password);
      } else {
        await client.login(member.email, LoginMethod.Unimplemented);
      }
      await client.unlockWith(method);

      // 2. Verify the member decrypts its own ciphers and the organization's
      // Nothing has been written, so nothing may differ.
      const expected: SeedAccount = {
        ...member.seed,
        vault: {
          ciphers: [...(member.seed.vault?.ciphers ?? []), ...(org.seed.vault?.ciphers ?? [])],
          folders: member.seed.vault?.folders,
        },
      };
      await validateVault(client, expected, []);

      // 3. Verify the organization's ciphers arrived: `validateVault` only compares those that did
      const { successes } = await client.getPasswordManagerClient().vault().ciphers().get_all();
      const decrypted = successes.map((cipher) => String(cipher.id));
      expect(org.seed.vault?.ciphers?.length).toBeGreaterThan(0);
      for (const cipher of org.seed.vault?.ciphers ?? []) {
        expect(decrypted).toContain(cipher.id);
      }
    },
    TIMEOUT,
  );
});
