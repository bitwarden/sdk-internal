import { isCryptoSyncError } from "@bitwarden/sdk-internal";

import { PRIVATE_KEY, encstring, makeStateBridge, makeV2AccountClient, rejection } from "../utils";
import { CHANGED_KDF_PARAMS, SYNC_VECTOR, SYNC_VECTOR_USER_KEY_ID } from "./crypto-sync-fixtures";

describe("crypto sync handler", () => {
  describe("state", () => {
    it("applies a full sync payload to state", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);

      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);

      expect(await bridge.get_masterpassword_unlock_data()).toEqual(
        SYNC_VECTOR.userDecryption!.masterPasswordUnlock,
      );
      expect(await bridge.get_v2_upgrade_token()).toEqual(
        SYNC_VECTOR.userDecryption!.v2UpgradeToken,
      );
      expect(await bridge.get_account_cryptographic_state()).toEqual(
        SYNC_VECTOR.accountCryptographicState,
      );
      expect(await bridge.get_kdf_config()).toEqual(
        SYNC_VECTOR.userDecryption!.masterPasswordUnlock!.kdf,
      );
      // The handler stores the list
      expect(await bridge.get_webauthn_prf_unlock_data()).toEqual({
        options: SYNC_VECTOR.userDecryption!.webAuthnPrfOptions,
      });
      expect(await bridge.get_user_key_id()).toEqual(SYNC_VECTOR_USER_KEY_ID);
    });

    it("clears the stored user key id when the server reports none", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);
      expect(await bridge.get_user_key_id()).toBeTruthy();

      // An absent key id means the server has none recorded for this user key, so a previously
      // stored one no longer describes anything.
      const { userKeyId: _dropped, ...userDecryption } = SYNC_VECTOR.userDecryption!;
      await client.crypto_sync_handler().on_sync({ ...SYNC_VECTOR, userDecryption });

      expect(await bridge.get_user_key_id()).toBeFalsy();
    });

    it("clears stored webauthn prf options when the server reports none", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);
      expect(await bridge.get_webauthn_prf_unlock_data()).toBeTruthy();

      // No PRF-capable credentials are left on the account.
      const { webAuthnPrfOptions: _dropped, ...userDecryption } = SYNC_VECTOR.userDecryption!;
      await client.crypto_sync_handler().on_sync({ ...SYNC_VECTOR, userDecryption });

      expect(await bridge.get_webauthn_prf_unlock_data()).toBeFalsy();
    });

    it("clears stored webauthn prf options when the server reports an empty list", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);

      // An empty list means the same thing as an absent one.
      const userDecryption = { ...SYNC_VECTOR.userDecryption!, webAuthnPrfOptions: [] };
      await client.crypto_sync_handler().on_sync({ ...SYNC_VECTOR, userDecryption });

      expect(await bridge.get_webauthn_prf_unlock_data()).toBeFalsy();
    });

    it("clears a stored upgrade token when the server reports none", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);
      expect(await bridge.get_v2_upgrade_token()).toBeTruthy();

      // An absent token means the V1 to V2 upgrade is no longer outstanding.
      const { v2UpgradeToken: _dropped, ...userDecryption } = SYNC_VECTOR.userDecryption!;
      await client.crypto_sync_handler().on_sync({ ...SYNC_VECTOR, userDecryption });

      expect(await bridge.get_v2_upgrade_token()).toBeFalsy();
    });

    it("clears stored master password unlock data when the server reports none", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);
      expect(await bridge.get_masterpassword_unlock_data()).toBeTruthy();

      // An absent unlock method means the account no longer has a master password.
      const { masterPasswordUnlock: _dropped, ...userDecryption } = SYNC_VECTOR.userDecryption!;
      await client.crypto_sync_handler().on_sync({ ...SYNC_VECTOR, userDecryption });

      expect(await bridge.get_masterpassword_unlock_data()).toBeFalsy();
    });

    it("keeps the stored kdf settings when the server reports no master password", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);

      // The kdf only reaches the client as part of the master password unlock data, but an account
      // without a master password still has kdf settings — PIN unlock derives from them.
      const { masterPasswordUnlock: _dropped, ...userDecryption } = SYNC_VECTOR.userDecryption!;
      await client.crypto_sync_handler().on_sync({ ...SYNC_VECTOR, userDecryption });

      expect(await bridge.get_kdf_config()).toEqual(
        SYNC_VECTOR.userDecryption!.masterPasswordUnlock!.kdf,
      );
    });

    it("updates the stored kdf settings when the server reports new ones", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);

      const masterPasswordUnlock = {
        ...SYNC_VECTOR.userDecryption!.masterPasswordUnlock!,
        kdf: CHANGED_KDF_PARAMS,
      };
      await client.crypto_sync_handler().on_sync({
        ...SYNC_VECTOR,
        userDecryption: { ...SYNC_VECTOR.userDecryption!, masterPasswordUnlock },
      });

      expect(await bridge.get_kdf_config()).toEqual(CHANGED_KDF_PARAMS);
    });
  });

  describe("downgrade", () => {
    it("rejects a V2 to V1 replay with RefusedReplay and keeps state", async () => {
      const bridge = makeStateBridge();
      const client = await makeV2AccountClient(bridge);
      await client.crypto_sync_handler().on_sync(SYNC_VECTOR);

      // A replayed V1 payload, with user decryption options that must not be applied either.
      const { userKeyId: _dropped, ...userDecryption } = SYNC_VECTOR.userDecryption!;
      const error = await rejection(
        client.crypto_sync_handler().on_sync({
          userDecryption,
          accountCryptographicState: { V1: { private_key: encstring(PRIVATE_KEY) } },
        }),
        isCryptoSyncError,
      );

      expect(error.variant).toBe("RefusedReplay");
      expect(await bridge.get_account_cryptographic_state()).toEqual(
        SYNC_VECTOR.accountCryptographicState,
      );
      expect(await bridge.get_user_key_id()).toEqual(SYNC_VECTOR_USER_KEY_ID);
    });
  });
});
