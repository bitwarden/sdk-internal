// Device rules that several services share.

import type { Database } from "./database";
import type { DeviceEntity, TrustedDeviceEntity, UserEntity } from "./entities";

/** The number the server knows the `SDK` device type by, which a client sends as `Device-Type`. */
export const SDK_DEVICE_TYPE = 21;

/** Whether the server holds a complete trusted device encryption (TDE) enrollment for `device`. */
export function isTrusted(device: DeviceEntity): device is TrustedDeviceEntity {
  return (
    device.encryptedUserKey !== null &&
    device.encryptedPublicKey !== null &&
    device.encryptedPrivateKey !== null
  );
}

/** The device of `user` with this identifier. An identifier is unique only within one account. */
export function deviceOf(
  db: Database,
  user: UserEntity,
  identifier: string,
): DeviceEntity | undefined {
  const [device] = db.devices.filter(
    (candidate) => candidate.userId === user.userId && candidate.identifier === identifier,
  );

  return device;
}

/** The devices of `user` that hold a TDE enrollment. */
export function trustedDevicesOf(db: Database, user: UserEntity): TrustedDeviceEntity[] {
  return db.devices.filter((device) => device.userId === user.userId).filter(isTrusted);
}
