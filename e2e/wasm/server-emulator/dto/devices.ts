// The request and response models of a user's devices.

import type { DeviceEntity } from "../entities";
import { isTrusted } from "../devices";

/**
 * `DeviceKeysRequestModel` — the body of `PUT /devices/:identifier/keys`, and the device keys of
 * `POST /sso-jit-provision-finish/trusted-device`.
 */
export class DeviceKeysRequest {
  encryptedUserKey!: string;
  encryptedPublicKey!: string;
  encryptedPrivateKey!: string;
}

/** `DeviceResponseModel`. It leaves out the encrypted private key, as the server does. */
export class DeviceResponse {
  object!: "device";
  id!: string;
  name!: string;
  type!: number;
  identifier!: string;
  creationDate!: string;
  isTrusted!: boolean;
  encryptedUserKey!: string | null;
  encryptedPublicKey!: string | null;

  static fromDevice(device: DeviceEntity): DeviceResponse {
    return {
      object: "device",
      id: device.id,
      name: device.name,
      type: device.type,
      identifier: device.identifier,
      creationDate: device.creationDate,
      isTrusted: isTrusted(device),
      encryptedUserKey: device.encryptedUserKey == null ? null : String(device.encryptedUserKey),
      encryptedPublicKey:
        device.encryptedPublicKey == null ? null : String(device.encryptedPublicKey),
    };
  }
}
