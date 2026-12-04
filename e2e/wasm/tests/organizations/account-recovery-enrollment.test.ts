import { ClientSettings, PasswordManagerClient } from "@bitwarden/sdk-internal";

import { HttpMock, installHttpMock } from "../../server-emulator/http-mock";
import { TEST_ORGANIZATION_ID } from "../org-fixtures";
import {
  TEST_EMAIL,
  TEST_PASSWORD,
  TEST_USER_ID,
  makeOrgAccountClient,
  makeStateBridge,
  seedMasterPasswordUnlockData,
} from "../utils";

// Nothing listens here; every request is served by the fetch mock. A concrete host keeps the
// SDK's request URLs parseable and makes an unmocked route fail loudly rather than escape to
// the network.
const SETTINGS: ClientSettings = {
  apiUrl: "http://localhost:4000",
  identityUrl: "http://localhost:4000/identity",
};

const ORG = TEST_ORGANIZATION_ID as unknown as string;
const PUBLIC_KEY = `GET /organizations/${ORG}/public-key`;
const ENROLL = `PUT /organizations/${ORG}/users/${TEST_USER_ID as unknown as string}/reset-password-enrollment`;

// A real RSA public key, so the SDK parses it and derives a genuine fingerprint rather than
// being handed one. The phrase below is what `fingerprint()` produces for this key and
// `TEST_ORGANIZATION_ID`; it is the string a member would be shown and asked to confirm.
const ORG_PUBLIC_KEY =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2bCXaRQkCzI4b35uYBSRaacZoiEvou0BrqXYFHpXy/IxOvTObRFGEQ1hpbB8frAXb0MEygg2t4HAAZfhDV8AsagOsrU+1+GEF8YhprauYwRCiGIHnrWgUA5hnt+RysLlhoAKTdj9bpI1MP1pW4aQuLM6Ir/bKVwYDD8pp6vg0BFQrBfPwdEzz1/btSJNFouNjOsxl3KBqLpXLxp9UvVSvZ431vPVA/7HMlZ1WoCNe4ILix2M1uSIA1BVJRPyd0c2TciL/mBixiAMU6Lo13SNMNVNwUbwaCs+RkOvoMVdA8/qOFAQqWw7wkdOR7XGjG1qBz8Y/WPahre84xt9pPGiXwIDAQAB";
const ORG_FINGERPRINT = "liver-amply-railing-marathon-armless";

const publicKeyReply =
  (publicKey: string = ORG_PUBLIC_KEY) =>
  () => ({
    json: { object: "organizationPublicKey", publicKey },
  });

// The Rust unit tests cover the crypto and the request building in detail. These tests exist to
// prove the FFI-specific concerns: the enums cross the boundary in their TypeScript shape, the
// key store the client unlocked is the one whose user key is enrolled, and the trust check still
// refuses a swapped key once the whole stack is wired together.
describe("account recovery enrollment", () => {
  let client: PasswordManagerClient;
  let mock: HttpMock;

  beforeEach(async () => {
    // Enrollment shares the member's user key, so the client must be unlocked.
    const stateBridge = makeStateBridge();
    client = await makeOrgAccountClient(stateBridge, SETTINGS);
    await seedMasterPasswordUnlockData(stateBridge, { pBKDF2: { iterations: 600_000 } });
  });

  afterEach(() => {
    expect(mock.unmatched.map((request) => request.route)).toEqual([]);
    mock.restore();
  });

  describe("get_organization_public_key_fingerprint", () => {
    it("returns the phrase derived from the organization's public key", async () => {
      mock = installHttpMock({ [PUBLIC_KEY]: publicKeyReply() });

      const phrase = await client
        .organization_users_management()
        .get_organization_public_key_fingerprint(TEST_ORGANIZATION_ID);

      expect(mock.routes()).toEqual([PUBLIC_KEY]);
      expect(phrase).toBe(ORG_FINGERPRINT);
    });

    it("rejects with a typed error when the key is not a public key", async () => {
      mock = installHttpMock({ [PUBLIC_KEY]: publicKeyReply("bm90LWEta2V5") });

      await expect(
        client
          .organization_users_management()
          .get_organization_public_key_fingerprint(TEST_ORGANIZATION_ID),
      ).rejects.toMatchObject({
        name: "OrganizationUsersManagementError",
        variant: "InvalidOrganizationPublicKey",
      });
    });
  });

  describe("enroll_in_account_recovery", () => {
    it("posts the account recovery key and the derived hash for a confirmed fingerprint", async () => {
      mock = installHttpMock({ [PUBLIC_KEY]: publicKeyReply(), [ENROLL]: () => ({}) });

      await expect(
        client
          .organization_users_management()
          .enroll_in_account_recovery(
            TEST_ORGANIZATION_ID,
            { masterPassword: TEST_PASSWORD },
            { manuallyTrustedFingerprint: { fingerprintPhrase: ORG_FINGERPRINT } },
          ),
      ).resolves.toBeUndefined();

      expect(mock.routes()).toEqual([PUBLIC_KEY, ENROLL]);

      const body = mock.bodyFor(ENROLL) as Record<string, string>;
      // An RSA-encapsulated key, which is what the organization stores as the reset password key.
      expect(body.resetPasswordKey).toMatch(/^4\./);
      // The password itself must never leave the SDK; only the derived hash is posted.
      expect(body.masterPasswordHash).not.toBe(TEST_PASSWORD);
      expect(body.masterPasswordHash).toEqual(expect.any(String));
    });

    it("sends a one-time code unchanged as the verification", async () => {
      mock = installHttpMock({ [PUBLIC_KEY]: publicKeyReply(), [ENROLL]: () => ({}) });

      await client
        .organization_users_management()
        .enroll_in_account_recovery(TEST_ORGANIZATION_ID, { otp: "123456" }, "untrusted");

      const body = mock.bodyFor(ENROLL) as Record<string, string>;
      // The server verifies a one-time code through the same field as the master password hash.
      expect(body.masterPasswordHash).toBe("123456");
      expect(body.resetPasswordKey).toMatch(/^4\./);
    });

    it("refuses a swapped public key and posts nothing", async () => {
      // A real, different RSA key: the enrollment must fail the fingerprint check, not merely
      // fail to parse, which is what proves the trust proof is doing the work.
      const swapped =
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxe0jDK/JROL6DxZUZR9OhsSHjp++oKzwIQRuudro0kuWGeJ8YiG82v4Xwliiz9LwCs6Km5TDmwpXSPWjdzhCBjcFzrcg4oyWXfh4nA3OSkyYl6y5x5RaZb4B6EI6G2lwtp7Yfu8byEKo1mRC+j2H5oltdtGVQ3e60odVuW3CBIG9lpeVJJgn0wxguQQ/zmgK7Xdi63foegmn5GhepgVxh6u5HS+u0v76ggicW+oHWxYcMaEAVhuKjrECe32yzomLMqE9gq1MU0HLm/i3O04CqXAXsx6ZKf4joY15VfjGlRmJK0ADwXUwanvV+STadi3rRBDeKySQjgsltg/hg1jm3wIDAQAB";
      mock = installHttpMock({ [PUBLIC_KEY]: publicKeyReply(swapped) });

      await expect(
        client
          .organization_users_management()
          .enroll_in_account_recovery(
            TEST_ORGANIZATION_ID,
            { otp: "123456" },
            { manuallyTrustedFingerprint: { fingerprintPhrase: ORG_FINGERPRINT } },
          ),
      ).rejects.toMatchObject({
        name: "OrganizationUsersManagementError",
        variant: "AccountRecoveryMake",
      });

      // The user key must not reach a key the member did not confirm.
      expect(mock.called(ENROLL)).toBe(false);
    });
  });
});
