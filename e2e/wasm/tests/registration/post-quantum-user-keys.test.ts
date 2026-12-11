// The Kotlin and Swift suites have no counterpart: they lack the server and client emulators this
// test registers, logs in and unlocks against.

import { SETTINGS } from "../../client-emulator/local-state";
import { LoginMethod } from "../../client-emulator/client-emulator";
import { testHarness, type TestHarness } from "../../test-harness";
import { makePasswordManagerClient, makeStateBridge } from "../utils";

/** A real KDF derivation on registration and on unlock. */
const TIMEOUT = 120_000;

const POST_QUANTUM_FLAG = "post-quantum-e2e-crypto-m1";

const EMAIL = "pq-registration@test.bitwarden.com";
const PASSWORD = "correct horse battery staple";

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
});
