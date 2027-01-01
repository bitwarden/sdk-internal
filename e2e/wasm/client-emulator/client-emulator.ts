// The client side of a test: the state a real client persists, plus the two operations that move an
// account into it — a sync from the server, and an unlock.

import type {
  ClientSettings,
  InitUserCryptoMethod,
  Kdf,
  LoginClient,
  LoginRequest,
  OrganizationId,
  PasswordManagerClient,
  SymmetricKey,
  WasmStateBridge,
} from "@bitwarden/sdk-internal";

import { CHROME_BROWSER_DEVICE_TYPE } from "../server-emulator/devices";
import { AccountKeysResponse } from "../server-emulator/dto/account-keys";
import {
  AUTH_REQUEST_TYPE_ADMIN_APPROVAL,
  type AuthRequestResponse,
} from "../server-emulator/dto/auth-requests";
import { KdfModel, toKdf } from "../server-emulator/dto/kdf";
import type {
  OrganizationUserResetPasswordDetailsResponse,
  OrganizationUserResetPasswordRequest,
} from "../server-emulator/dto/organization-keys";
import { PolicyResponse } from "../server-emulator/dto/policies";
import { ProfileOrganizationResponse, type SyncResponse } from "../server-emulator/dto/sync";
import { CipherResponse, FolderResponse } from "../server-emulator/dto/vault";
import type { ServerEmulator } from "../server-emulator/server-emulator";
import { asB64, asEncString, asKeyId, asUnsignedSharedKey } from "../tests/type-assertion-helpers";

import { LocalState } from "./local-state";

import { makePasswordManagerClient, makeStateBridge } from "../tests/utils";

/** How a client gets to the point where it may sync an account down. */
export enum LoginMethod {
  /** Prelogin, then the password grant — what a real password client does. */
  Password = "password",

  /** Skips authentication entirely, for accounts for that real login is not implemented. Note this only works when using the emulator */
  Unimplemented = "unimplemented",
}

/**
 * The device a test logs in from. Its identifier selects the trusted device encryption (TDE)
 * enrollment that a login returns, and an admin approval request sends its device type.
 */
export const LOGIN_REQUEST: LoginRequest = {
  clientId: "web",
  device: {
    deviceType: "ChromeBrowser",
    deviceIdentifier: "integration-test-device",
    deviceName: "Integration Tests",
    devicePushToken: undefined,
  },
};

/** What a client keeps after asking an admin to approve its device. */
export interface AdminApprovalRequest {
  id: string;
  /** The phrase the device shows the member. */
  fingerprint: string;
  /** Opens the user key an admin shares back. */
  privateKey: string;
  accessCode: string;
}

export class ClientEmulator {
  readonly local: LocalState;

  private client: PasswordManagerClient | undefined;

  private preloginKdf: Kdf | undefined;

  /**
   * @param settings where the SDK points, which is also where this client's own requests go.
   * @param server the emulator, when there is one. Only {@link LoginMethod.Unimplemented} needs it.
   */
  constructor(
    readonly settings: ClientSettings,
    private readonly server?: ServerEmulator,
    private readonly loginRequest: LoginRequest = LOGIN_REQUEST,
  ) {
    this.local = new LocalState(settings);
  }

  /** The state bridge this client persists to. */
  get bridge(): WasmStateBridge {
    return this.local.bridge;
  }

  /**
   * Simulates a sync from server to client, handled by the current client, locked or not.
   *
   * Everything comes off the response: the account this client belongs to is whichever one its
   * token authenticates, not something the caller names.
   */
  async sync(): Promise<void> {
    const response = await fetch(`${this.settings.apiUrl}/sync?excludeDomains=true`, {
      headers: { Authorization: `Bearer ${this.local.token}` },
    });
    if (!response.ok) {
      throw new Error(`sync answered ${response.status}: ${await response.text()}`);
    }

    const synced: SyncResponse = await response.json();

    this.local.setIdentity({ userId: synced.profile.id, email: synced.profile.email });
    this.local.organizationKeys = Object.fromEntries(
      synced.profile.organizations.map((organization) => [organization.id, organization.key]),
    );
    const unlock = synced.userDecryption.masterPasswordUnlock;
    const { v2UpgradeToken, userKeyId } = synced.userDecryption;

    if (synced.profile.accountKeys == null) {
      throw new Error("the synced account has no keys; register them before syncing");
    }
    const accountKeys = AccountKeysResponse.fromAccountKeysResponse(synced.profile.accountKeys);

    // A login syncs before there is any client, so start from a locked one.
    this.client ??= this.local.locked();
    await this.client.crypto_sync_handler().on_sync({
      accountCryptographicState: accountKeys.toAccountCryptographicState(),
      userDecryption: {
        masterPasswordUnlock:
          unlock === null
            ? undefined
            : {
                masterKeyWrappedUserKey: asEncString(unlock.masterKeyEncryptedUserKey),
                salt: unlock.salt,
                kdf: toKdf(unlock.kdf),
                containedKeyId:
                  unlock.containedKeyId === null ? undefined : asKeyId(unlock.containedKeyId),
              },
        v2UpgradeToken:
          v2UpgradeToken === undefined
            ? undefined
            : {
                wrapped_user_key_1: asEncString(v2UpgradeToken.wrappedUserKey1),
                wrapped_user_key_2: asEncString(v2UpgradeToken.wrappedUserKey2),
              },
        userKeyId: userKeyId === undefined ? undefined : asKeyId(userKeyId),
      },
    });

    // Quirk, the crypto sync handler writes the kdf only when the account has no master-password
    // but clients always write it. The KDF a real client learns at `POST /accounts/prelogin`.
    if (unlock === null) {
      if (this.preloginKdf === undefined) {
        throw new Error(
          "the synced account has no master-password unlock data and no prelogin KDF",
        );
      }

      await this.local.bridge.set_kdf_config(this.preloginKdf);
    }

    await this.local.seedVault({
      ciphers: await Promise.all(
        synced.ciphers.map(async (cipher) =>
          CipherResponse.toCipher(cipher, (await this.local.ciphers.get(cipher.id)) ?? undefined),
        ),
      ),
      folders: synced.folders.map(FolderResponse.toFolder),
      organizations: synced.profile.organizations.map((organization) =>
        ProfileOrganizationResponse.toProfileOrganization(organization, synced.profile.id),
      ),
      policies: synced.policies.map(PolicyResponse.toPolicy),
    });
  }

  /**
   * Logs an account in and syncs it down. Leaves the client locked.
   *
   * {@link LoginMethod.Password} authenticates against the identity emulator first and so needs
   * the account's password; {@link LoginMethod.Unimplemented} goes straight to the sync.
   */
  async login(email: string, method: LoginMethod, password?: string): Promise<void> {
    if (method === LoginMethod.Password) {
      if (password === undefined) {
        throw new Error(`a password login for ${email} needs a password`);
      }

      await this.authenticate(email, password);
    } else {
      if (this.server === undefined) {
        throw new Error(`${method} needs the server emulator; a real server cannot mint a token`);
      }

      // Prelogin still runs: it is unauthenticated, so a client with no master password reaches it
      // too, and it is the only place an account learns its KDF.
      this.preloginKdf = (await this.loginClient().get_password_prelogin(email)).kdf;
      const { deviceIdentifier } = this.loginRequest.device;
      this.local.setAccessToken(this.server.identity.issueToken(email, deviceIdentifier));
      this.local.trustedDeviceOption = this.server.identity.trustedDeviceOption(
        email,
        deviceIdentifier,
      );
    }

    await this.sync();
  }

  /**
   * Logs in an account that an SSO login provisioned without keys, and leaves it as that login
   * does: authenticated on this device, with nothing to sync or unlock until the client registers
   * the account's keys. The client loads the host's feature flags, as it does from `/config`.
   */
  async loginWithoutKeys(email: string): Promise<void> {
    if (this.server == null) {
      throw new Error("an SSO login needs the server emulator; a real server cannot mint a token");
    }

    this.preloginKdf = (await this.loginClient().get_password_prelogin(email)).kdf;
    this.local.setAccessToken(
      this.server.identity.issueToken(email, this.loginRequest.device.deviceIdentifier),
    );
    this.client = this.local.locked();
    await this.client.platform().load_flags(this.local.featureFlags);
  }

  /**
   * Prelogin, then the password grant.
   *
   * The login client is unauthenticated and carries no account, so it runs on a bridge of its own
   * rather than this client's state.
   */
  private async authenticate(email: string, password: string): Promise<void> {
    const login = this.loginClient();

    const preloginResponse = await login.get_password_prelogin(email);
    const response = await login.login_via_password({
      loginRequest: this.loginRequest,
      email,
      password,
      preloginResponse,
    });

    this.preloginKdf = preloginResponse.kdf;
    this.local.setAccessToken(response.Authenticated.accessToken);
  }

  /** An unauthenticated login client, which carries no account and so runs on a bridge of its own. */
  private loginClient(): LoginClient {
    return makePasswordManagerClient(makeStateBridge(), this.settings).auth().login();
  }

  /**
   * Asks the member's organization admins to approve this device. Needs a login, not an unlock.
   *
   * The SDK generates the key pair, fingerprint phrase and access code; sending the request is the
   * client's job, as it is in the real clients.
   */
  async requestAdminApproval(): Promise<AdminApprovalRequest> {
    const { device } = this.loginRequest;
    if (device.deviceType !== "ChromeBrowser") {
      throw new Error(`no Device-Type number known for device type ${device.deviceType}`);
    }

    const { email } = this.local.account;
    // The device is locked, so it has no client of its own yet. Generating the keys needs no
    // account, so a fresh client on a bridge of its own does it.
    const authRequest = await makePasswordManagerClient(makeStateBridge(), this.settings)
      .auth()
      .new_auth_request(email);

    const response = await fetch(`${this.settings.apiUrl}/auth-requests/admin-request`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.local.token}`,
        "Content-Type": "application/json",
        "Device-Type": String(CHROME_BROWSER_DEVICE_TYPE),
        "Device-Identifier": device.deviceIdentifier,
      },
      body: JSON.stringify({
        email,
        publicKey: authRequest.publicKey,
        deviceIdentifier: device.deviceIdentifier,
        accessCode: authRequest.accessCode,
        type: AUTH_REQUEST_TYPE_ADMIN_APPROVAL,
      }),
    });
    if (!response.ok) {
      throw new Error(`admin-request answered ${response.status}: ${await response.text()}`);
    }

    const created: { id: string } = await response.json();

    return {
      id: created.id,
      fingerprint: authRequest.fingerprint,
      privateKey: authRequest.privateKey,
      accessCode: authRequest.accessCode,
    };
  }

  /**
   * Unlocks with the user key that an admin shared when approving `request`, as the device that
   * made the request does after the approval.
   */
  async unlockWithAdminApproval(request: AdminApprovalRequest): Promise<void> {
    const response = await fetch(`${this.settings.apiUrl}/auth-requests/${request.id}`, {
      headers: { Authorization: `Bearer ${this.local.token}` },
    });
    if (!response.ok) {
      throw new Error(`auth-requests answered ${response.status}: ${await response.text()}`);
    }
    const answered: AuthRequestResponse = await response.json();
    if (!answered.requestApproved || answered.key === null) {
      throw new Error(`auth request ${request.id} is not approved`);
    }

    await this.unlockWith({
      authRequest: {
        request_private_key: asB64(request.privateKey),
        protected_user_key: asUnsignedSharedKey(answered.key),
      },
    });
  }

  /**
   * Unlocks with the master password, against the unlock data the sync left behind.
   *
   * The password is the caller's to supply — it is the one thing neither emulator holds.
   */
  async unlock(password: string): Promise<void> {
    this.client = await this.local.unlock(await this.masterPasswordUnlock(password));
  }

  /**
   * Unlocks the client this emulator already holds with the master password, keeping the instance.
   *
   * This is the unlock that follows `PasswordManagerClient.unlock().lock()`, which locks a client in
   * place where {@link lock} replaces it.
   */
  async unlockInPlace(password: string): Promise<void> {
    await this.local.unlock(
      await this.masterPasswordUnlock(password),
      this.getPasswordManagerClient(),
    );
  }

  private async masterPasswordUnlock(password: string): Promise<InitUserCryptoMethod> {
    const unlockData = await this.local.bridge.get_masterpassword_unlock_data();
    if (unlockData === null) {
      throw new Error("local state holds no master-password unlock data; sync one down first");
    }

    return { masterPasswordUnlock: { password, master_password_unlock: unlockData } };
  }

  /**
   * Stores the device key of a trusted device, as a client does when it trusts the device.
   *
   * A new account gets its device key from `post_keys_for_tde_registration`, the only method in the
   * WASM bindings that trusts a device. For an account from a test vector, the test passes the
   * device key that `ServerEmulator.seedTrustedDevice` returns.
   */
  async storeDeviceKey(deviceKey: SymmetricKey): Promise<void> {
    await this.local.bridge.set_device_key(deviceKey);
  }

  /**
   * Unlocks with the stored device key and the enrollment that the last login returned.
   *
   * The SDK does not write the user key to the state bridge for this unlock method, so this method
   * writes it. Without the user key there, the encrypted migrator treats the client as locked.
   */
  async unlockWithDeviceKey(): Promise<void> {
    const deviceKey = await this.local.bridge.get_device_key();
    const { encryptedPrivateKey, encryptedUserKey } = this.local.trustedDeviceOption;
    if (deviceKey === null || encryptedPrivateKey === undefined || encryptedUserKey === undefined) {
      throw new Error("this device is not trusted");
    }

    await this.unlockWith({
      deviceKey: {
        device_key: String(deviceKey),
        protected_device_private_key: encryptedPrivateKey,
        device_protected_user_key: encryptedUserKey,
      },
    });

    const userKey = await this.getPasswordManagerClient().crypto().get_user_encryption_key();
    await this.local.bridge.set_user_key(userKey as unknown as SymmetricKey);
  }

  /** Brings a client up with an unlock method the test supplies rather than the account's own. */
  async unlockWith(method: InitUserCryptoMethod): Promise<void> {
    this.client = await this.local.unlock(method);
  }

  /** The unlocked client. Throws before an unlock, since there is nothing to drive yet. */
  getPasswordManagerClient(): PasswordManagerClient {
    if (this.client === undefined) {
      throw new Error("no client; unlock first");
    }

    return this.client;
  }

  /** Unlocks from a user key the client already holds, as a keyless login leaves it. */
  async unlockWithUserKey(userKey: string): Promise<void> {
    this.client = await this.local.unlock({ decryptedKey: { decrypted_user_key: userKey } });
  }

  /**
   * Re-initializes an unlocked client after the cryptographic keys changed after a sync.
   */
  async reinit(): Promise<void> {
    const accountCryptographicState = await this.local.bridge.get_account_cryptographic_state();
    const upgradeToken = await this.local.bridge.get_v2_upgrade_token();
    if (accountCryptographicState === null || upgradeToken === null) {
      throw new Error("local state holds no upgraded key material; sync one down first");
    }

    await this.getPasswordManagerClient()
      .crypto()
      .reinit_user_crypto({ accountCryptographicState, upgradeToken });
  }

  /** Drops the user key but keeps session-scoped state, as a process reload does */
  async lock(): Promise<void> {
    await this.local.clearEphemeral("ProcessReload");

    // The client is part of that state: an unlocked one kept across a lock would still decrypt, so
    // it is replaced by a fresh locked one.
    this.client = this.local.locked();
  }

  /** Drops session-scoped state too, such as the ephemeral PIN envelope, as reopening the app does. */
  async restart(): Promise<void> {
    await this.local.clearEphemeral("Restart");
    this.client = this.local.locked();
  }

  /**
   * Recovers an organization member's account with a new master password, as an account recovery
   * administrator does in the web client: reads the member's account recovery details, makes the
   * new master password data with the SDK, and sends it to the server.
   */
  async recoverOrganizationMemberAccount(
    organizationId: OrganizationId,
    organizationUserId: string,
    newMasterPassword: string,
  ): Promise<void> {
    const membershipUrl = `${this.settings.apiUrl}/organizations/${organizationId}/users/${organizationUserId}`;
    const detailsResponse = await fetch(`${membershipUrl}/reset-password-details`, {
      headers: { Authorization: `Bearer ${this.local.token}` },
    });
    if (!detailsResponse.ok) {
      throw new Error(
        `reset-password-details answered ${detailsResponse.status}: ${await detailsResponse.text()}`,
      );
    }
    const details: OrganizationUserResetPasswordDetailsResponse = await detailsResponse.json();
    if (details.resetPasswordKey === null || details.encryptedPrivateKey === null) {
      throw new Error("the organization member is not enrolled in account recovery");
    }

    const { authenticationData, unlockData } = this.getPasswordManagerClient()
      .account_recovery_administrator()
      .make_account_recovery_master_password(organizationId, {
        wrappedOrganizationPrivateKey: asEncString(details.encryptedPrivateKey),
        accountRecoveryKey: details.resetPasswordKey,
        v2UpgradeToken:
          details.v2UpgradeToken === null
            ? undefined
            : {
                wrapped_user_key_1: asEncString(details.v2UpgradeToken.wrappedUserKey1),
                wrapped_user_key_2: asEncString(details.v2UpgradeToken.wrappedUserKey2),
              },
        kdf: toKdf({
          kdfType: details.kdf,
          iterations: details.kdfIterations,
          memory: details.kdfMemory ?? undefined,
          parallelism: details.kdfParallelism ?? undefined,
        }),
        salt: details.masterPasswordSalt,
        newMasterPassword,
      });

    const request: OrganizationUserResetPasswordRequest = {
      resetMasterPassword: true,
      resetTwoFactor: false,
      authenticationData: {
        kdf: KdfModel.fromKdf(authenticationData.kdf),
        masterPasswordAuthenticationHash: authenticationData.masterPasswordAuthenticationHash,
        salt: authenticationData.salt,
      },
      unlockData: {
        kdf: KdfModel.fromKdf(unlockData.kdf),
        masterKeyWrappedUserKey: unlockData.masterKeyWrappedUserKey,
        salt: unlockData.salt,
      },
    };
    const recoverResponse = await fetch(`${membershipUrl}/recover-account`, {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${this.local.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(request),
    });
    if (!recoverResponse.ok) {
      throw new Error(
        `recover-account answered ${recoverResponse.status}: ${await recoverResponse.text()}`,
      );
    }
  }
}
