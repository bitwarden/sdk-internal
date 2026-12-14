import {
  isEncryptionSettingsError,
  PublicKeyEncryptionAlgorithm,
  PureCrypto,
  type SymmetricKey,
  type TrustedDeviceKeys,
} from "@bitwarden/sdk-internal";

import { type ClientEmulator, LoginMethod } from "../../client-emulator/client-emulator";
import { DEVICE_IDENTIFIER } from "../../client-emulator/local-state";
import { testHarness, type TestHarness } from "../../test-harness";
import { testVectors } from "../../vectors/test-vectors";
import { rejection } from "../utils";

const VECTOR = testVectors.users.withMasterPassword().get("v1-pbkdf2-min-iterations");
const TIMEOUT = 120_000;

/** Decodes a base64 key, as `PureCrypto` takes raw key bytes. */
const bytes = (key: string) => Buffer.from(key, "base64");

/** Trusts the device for `userKey` the way the server stores it; returns the device key too. */
function trustDevice(userKey: string): { deviceKey: SymmetricKey; keys: TrustedDeviceKeys } {
  const deviceKey = PureCrypto.make_aes256_cbc_hmac_key();
  const privateKey = PureCrypto.make_public_key_encryption_private_key(
    PublicKeyEncryptionAlgorithm.RsaOaepSha1,
  );
  const publicKey = PureCrypto.derive_public_key_encryption_public_key(privateKey);

  return {
    deviceKey,
    keys: {
      encryptedPrivateKey: PureCrypto.wrap_public_key_encryption_private_key(
        privateKey,
        bytes(deviceKey),
      ) as never,
      encryptedUserKey: PureCrypto.encapsulate_key_unsigned(bytes(userKey), publicKey) as never,
    },
  };
}

describe("trusted device", { timeout: TIMEOUT }, () => {
  let harness: TestHarness;
  let client: ClientEmulator;
  let userKey: string;
  let userId: string;

  beforeEach(async () => {
    harness = testHarness();
    const seeded = harness.server.seedUserTestVector(VECTOR);
    userId = seeded.userId;
    client = harness.newClientEmulator();
    await client.login(seeded.email, LoginMethod.Password, VECTOR.account.password);
    await client.unlock(VECTOR.account.password);
    userKey = await client.getPasswordManagerClient().crypto().get_user_encryption_key();
  }, TIMEOUT);

  afterEach(() => harness.restore());

  it("unlocks with the device key in state", async () => {
    const { deviceKey, keys } = trustDevice(userKey);
    await client.bridge.set_device_key(deviceKey);
    await client.lock();

    await client.unlockWith({ trustedDevice: { trusted_device: keys } });

    expect(await client.getPasswordManagerClient().crypto().get_user_encryption_key()).toEqual(
      userKey,
    );
  });

  it("does not unlock an untrusted device", async () => {
    const { keys } = trustDevice(userKey);
    await client.lock();

    const error = await rejection(
      client.unlockWith({ trustedDevice: { trusted_device: keys } }),
      isEncryptionSettingsError,
    );

    expect(error.variant).toBe("TrustedDeviceUnlockNotAvailable");
  });

  it("removes a device key that does not match", async () => {
    const { keys } = trustDevice(userKey);
    await client.bridge.set_device_key(PureCrypto.make_aes256_cbc_hmac_key());
    await client.lock();

    const error = await rejection(
      client.unlockWith({ trustedDevice: { trusted_device: keys } }),
      isEncryptionSettingsError,
    );

    expect(error.variant).toBe("TrustedDeviceUnlockNotAvailable");
    expect(await client.bridge.get_device_key()).toBeNull();
  });

  it("reports lost trust when a device key is stored", async () => {
    await client.bridge.set_device_key(PureCrypto.make_aes256_cbc_hmac_key());

    await client
      .getPasswordManagerClient()
      .user_crypto_management()
      .device_trust()
      .record_trust_loss();

    expect(harness.server.db.lostDeviceTrust).toEqual([userId]);
  });

  it("does not report lost trust without a device key", async () => {
    await client
      .getPasswordManagerClient()
      .user_crypto_management()
      .device_trust()
      .record_trust_loss();

    expect(harness.server.db.lostDeviceTrust).toEqual([]);
  });

  describe("trust choice", () => {
    it("trusts the device on the next unlock and unlocks with it", async () => {
      const deviceTrust = client.getPasswordManagerClient().user_crypto_management().device_trust();
      await deviceTrust.set_trust_choice("Trust");
      await client.lock();

      await client.unlock(VECTOR.account.password);

      const trusted = harness.server.db.trustedDevices.get(DEVICE_IDENTIFIER);
      expect(trusted?.userId).toBe(userId);
      expect(await client.bridge.get_device_key()).not.toBeNull();
      expect(
        await client
          .getPasswordManagerClient()
          .user_crypto_management()
          .device_trust()
          .trust_choice(),
      ).toBeUndefined();

      await client.lock();
      await client.unlockWith({
        trustedDevice: {
          trusted_device: {
            encryptedPrivateKey: trusted!.encryptedPrivateKey as never,
            encryptedUserKey: trusted!.encryptedUserKey as never,
          },
        },
      });
      expect(await client.getPasswordManagerClient().crypto().get_user_encryption_key()).toEqual(
        userKey,
      );
    });

    it("does not trust the device without the choice", async () => {
      await client
        .getPasswordManagerClient()
        .user_crypto_management()
        .device_trust()
        .set_trust_choice("DontTrust");
      await client.lock();

      await client.unlock(VECTOR.account.password);

      expect(harness.server.db.trustedDevices.size).toBe(0);
      expect(await client.bridge.get_device_key()).toBeNull();
      expect(
        await client
          .getPasswordManagerClient()
          .user_crypto_management()
          .device_trust()
          .trust_choice(),
      ).toBe("DontTrust");
    });
  });
});
