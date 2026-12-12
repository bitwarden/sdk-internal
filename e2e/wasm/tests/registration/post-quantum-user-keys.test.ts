// The Kotlin and Swift suites have no counterpart: they lack the server and client emulators this
// test registers, logs in and unlocks against.

import { EmergencyAccessType } from "@bitwarden/sdk-internal";

import { SETTINGS } from "../../client-emulator/local-state";
import { LoginMethod } from "../../client-emulator/client-emulator";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { asB64, asEmergencyAccessId } from "../type-assertion-helpers";
import { makePasswordManagerClient, makeStateBridge } from "../utils";

/** A real KDF derivation on registration and on unlock. */
const TIMEOUT = 120_000;

const POST_QUANTUM_FLAG = "post-quantum-e2e-crypto-m1";

const EMAIL = "pq-registration@test.bitwarden.com";
const PASSWORD = "correct horse battery staple";
const WAIT_TIME_DAYS = 7;

/** The first byte of an SPKI DER public key: a SEQUENCE. */
const DER_SEQUENCE = 0x30;

/** CBOR major type 5 (map), which a COSE_Key is: initial bytes 0xa0 through 0xbf. */
const CBOR_MAP_MASK = 0xe0;
const CBOR_MAP = 0xa0;

enum PublicKeyEncoding {
  Spki = "SPKI DER",
  CoseKey = "COSE_Key",
}

function encodingOf(publicKey: string): PublicKeyEncoding {
  const [first] = Buffer.from(publicKey, "base64");
  if (first === DER_SEQUENCE) {
    return PublicKeyEncoding.Spki;
  }
  if ((first & CBOR_MAP_MASK) === CBOR_MAP) {
    return PublicKeyEncoding.CoseKey;
  }

  throw new Error(`unrecognised public key encoding, first byte ${first}`);
}

/** Registers {@link EMAIL} with the flag as the server's /config reports it. */
async function register(flag: boolean): Promise<void> {
  const registrationClient = makePasswordManagerClient(makeStateBridge(), SETTINGS);
  await registrationClient.platform().load_flags(new Map([[POST_QUANTUM_FLAG, flag]]));
  await registrationClient.auth().registration().post_keys_for_user_password_registration({
    email: EMAIL,
    salt: EMAIL,
    master_password: PASSWORD,
    master_password_hint: undefined,
    email_verification_token: undefined,
    sales_assisted_token: undefined,
    organization_user_id: undefined,
    org_invite_token: undefined,
    org_sponsored_free_family_plan_token: undefined,
    accept_emergency_access_invite_token: undefined,
    accept_emergency_access_id: undefined,
    provider_invite_token: undefined,
    provider_user_id: undefined,
    open_org_invite: undefined,
  });
}

describe("post-quantum user key pairs on registration", () => {
  let harness: TestHarness;

  beforeEach(() => {
    harness = testHarness();
  });

  afterEach(() => harness.restore());

  it.each([
    { flag: false, encoding: PublicKeyEncoding.Spki },
    { flag: true, encoding: PublicKeyEncoding.CoseKey },
  ])(
    "with $flag flag registers a $encoding key pair that unlocks",
    async ({ flag, encoding }) => {
      // 1. Register with the flag as the server's /config reports it.
      await register(flag);

      // 2. The server holds the public key in the encoding of the algorithm the flag picks.
      const user = harness.server.getUser(EMAIL);
      expect(encodingOf(user.publicKey)).toEqual(encoding);

      // 3. A fresh client logs in, syncs and unlocks. Unlock verifies the signed public key against
      // the private key.
      const client = harness.newClientEmulator();
      await client.login(EMAIL, LoginMethod.Password, PASSWORD);
      await client.unlock(PASSWORD);

      // 4. The unlocked client encrypts and decrypts with the registered user key.
      const folders = client.getPasswordManagerClient().vault().folders();
      const folder = folders.encrypt({
        id: undefined,
        name: "pq",
        revisionDate: new Date().toISOString(),
      });
      expect(folders.decrypt(folder).name).toEqual("pq");
    },
    TIMEOUT,
  );

  it(
    "a grantor confirms emergency access to a grantee registered with the flag",
    async () => {
      await register(true);
      const grantorVector = testVectors.users.withMasterPassword().get("v1-pbkdf2-password");
      const grantor = harness.server.seedUserTestVector(grantorVector);

      const grantorEmulator = harness.newClientEmulator();
      await grantorEmulator.login(
        grantor.email,
        LoginMethod.Password,
        grantorVector.account.password,
      );
      await grantorEmulator.unlock(grantorVector.account.password);
      const grantorClient = grantorEmulator.getPasswordManagerClient().emergency_access();

      const granteeEmulator = harness.newClientEmulator();
      await granteeEmulator.login(EMAIL, LoginMethod.Password, PASSWORD);
      await granteeEmulator.unlock(PASSWORD);
      const granteeClient = granteeEmulator.getPasswordManagerClient().emergency_access();

      // 1. The grantor invites; the grantee accepts with the token the invite email carries.
      await grantorClient.invite(EMAIL, EmergencyAccessType.View, WAIT_TIME_DAYS);
      const invite = harness.server.inviteEmailFor(EMAIL);
      const id = asEmergencyAccessId(invite.id);
      await granteeClient.accept(id, invite.token);

      // 2. The grantor seals their user key to the grantee's COSE_Key public key.
      const granteePublicKey = harness.server.getUser(EMAIL).publicKey;
      expect(encodingOf(granteePublicKey)).toEqual(PublicKeyEncoding.CoseKey);
      await grantorClient.confirm(id, asB64(granteePublicKey));

      // 3. The grantee decrypts the grantor's vault with the sealed key.
      await granteeClient.initiate(id);
      await grantorClient.approve(id);
      const result = await granteeClient.view_vault_items(id);
      expect(result.successes).toHaveLength(grantor.ciphers().length);
    },
    TIMEOUT,
  );
});
