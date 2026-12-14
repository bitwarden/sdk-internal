/** `DeviceKeysRequestModel`: the keys that trust a device. */
export interface DeviceKeysRequest {
  /** The user key, encapsulated to the device public key. */
  encryptedUserKey: string;
  /** The device public key, encrypted with the user key. */
  encryptedPublicKey: string;
  /** The device private key, encrypted with the device key. */
  encryptedPrivateKey: string;
}
