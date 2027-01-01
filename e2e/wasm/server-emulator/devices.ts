// Device rules that several services share.

import type { Database } from "./database";
import type { DeviceKeysRequest } from "./dto/devices";
import type { DeviceEntity, TrustedDeviceEntity, UserEntity } from "./entities";

import { asEncString, asUnsignedSharedKey } from "../tests/type-assertion-helpers";

/** The server's `DeviceType.ChromeBrowser`, which the client emulator logs in as. */
export const CHROME_BROWSER_DEVICE_TYPE = 9;

/** Whether the server holds a complete trusted device encryption (TDE) enrollment for `device`. */
export function isTrusted(device: DeviceEntity): device is TrustedDeviceEntity {
  return (
    device.encryptedUserKey != null &&
    device.encryptedPublicKey != null &&
    device.encryptedPrivateKey != null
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

/** The device of `user` with this identifier, recorded now if the account has not used it before. */
export function recordDevice(db: Database, user: UserEntity, identifier: string): DeviceEntity {
  const known = deviceOf(db, user, identifier);
  if (known != null) {
    return known;
  }

  const device: DeviceEntity = {
    id: db.devices.newId(),
    userId: user.userId,
    identifier,
    name: identifier,
    type: CHROME_BROWSER_DEVICE_TYPE,
    creationDate: db.revisions.current(),
  };
  db.devices.set(device.id, device);

  return device;
}

/** Stores a TDE enrollment for `device`, which makes it trusted. */
export function storeDeviceKeys(device: DeviceEntity, posted: DeviceKeysRequest): void {
  device.encryptedUserKey = asUnsignedSharedKey(posted.encryptedUserKey);
  device.encryptedPublicKey = asEncString(posted.encryptedPublicKey);
  device.encryptedPrivateKey = asEncString(posted.encryptedPrivateKey);
}

/** The devices of `user` that hold a TDE enrollment. */
export function trustedDevicesOf(db: Database, user: UserEntity): TrustedDeviceEntity[] {
  return db.devices.filter((device) => device.userId === user.userId).filter(isTrusted);
}
