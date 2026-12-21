// No Kotlin or Swift counterpart: these tests need the server and client emulators, which only
// `e2e/wasm` has.
import { LoginMethod } from "../../client-emulator/client-emulator";
import { validateCiphers } from "../../client-emulator/validate";
import { testHarness } from "../../test-harness";
import type { OrganizationVector } from "../../vectors/load";
import { testVectors } from "../../vectors/test-vectors";

const TIMEOUT = 120_000;

/** Every member of every organization vector, by name. */
const MEMBERSHIPS = testVectors.organizations.all().flatMap((organization) =>
  organization.members.map((member) => ({
    organization,
    organizationName: organization.name,
    memberName: member.userVectorName,
  })),
);

/** Seeds `organization`, then signs `memberName` in and decrypts its own and the organization's ciphers. */
async function validateMembership(
  organization: OrganizationVector,
  memberName: string,
): Promise<void> {
  const harness = testHarness();

  try {
    const seeded = harness.server.seedOrganizationTestVector(organization);
    const member = seeded.members[memberName];
    const password = testVectors.users.withMasterPassword().get(memberName).account.password;

    const client = harness.newClientEmulator();
    await client.login(member.email, LoginMethod.Password, password);
    await client.unlock(password);

    const ciphers = [...(member.seed.vault?.ciphers ?? []), ...(seeded.seed.vault?.ciphers ?? [])];
    validateCiphers(await client.getPasswordManagerClient().vault().ciphers().get_all(), {
      vault: { ciphers },
    });
  } finally {
    harness.restore();
  }
}

describe("organization vectors", () => {
  /**
   * We provide indefinite support for these test vectors. Any regression here means we dropped
   * support for some organization data.
   */
  it("loads the expected set of vectors", () => {
    expect(
      testVectors.organizations
        .all()
        .map((vector) => vector.name)
        .sort(),
    ).toEqual(["example-org", "pq-members-org"]);
  });

  it.each(MEMBERSHIPS)(
    "$memberName decrypts the $organizationName vault",
    ({ organization, memberName }) => validateMembership(organization, memberName),
    TIMEOUT,
  );
});
