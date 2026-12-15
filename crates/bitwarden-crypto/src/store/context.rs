use std::{
    cell::Cell,
    sync::{RwLockReadGuard, RwLockWriteGuard},
};

use coset::iana::KeyOperation;
use serde::Serialize;
use zeroize::Zeroizing;

use super::{CipherSuite, KeyStoreInner};
use crate::{
    BitwardenLegacyKeyBytes, ContentFormat, CoseEncrypt0Bytes, CoseKeyBytes, CoseSerializable,
    CryptoError, EncString, KeyDecryptable, KeyEncryptable, KeyId, KeySlotId, KeySlotIds, LocalId,
    Pkcs8PrivateKeyBytes, PrivateKey, PublicKey, PublicKeyEncryptionAlgorithm, Result, Signature,
    SignatureAlgorithm, SignedObject, SignedPublicKey, SignedPublicKeyMessage, SigningKey,
    SymmetricCryptoKey, SymmetricKeyAlgorithm, VerifyingKey, derive_shareable_key,
    error::UnsupportedOperationError, hazmat::symmetric_encryption::Aes256CbcHmacSha256, signing,
    store::backend::StoreBackend,
};

/// The context of a crypto operation using [super::KeyStore]
///
/// This will usually be accessed from an implementation of [crate::Decryptable] or
/// [crate::CompositeEncryptable], [crate::PrimitiveEncryptable],
/// but can also be obtained
/// through [super::KeyStore::context]
///
/// This context contains access to the user keys stored in the [super::KeyStore] (sometimes
/// referred to as `global keys`) and it also contains it's own individual secure backend for key
/// storage. Keys stored in this individual backend are usually referred to as `local keys`, they
/// will be cleared when this context goes out of scope and is dropped and they do not affect either
/// the global [super::KeyStore] or other instances of contexts.
///
/// This context-local storage is recommended for ephemeral and temporary keys that are decrypted
/// during the course of a decrypt/encrypt operation, but won't be used after the operation itself
/// is complete.
///
/// ```rust
/// # use bitwarden_crypto::*;
/// # key_slot_ids! {
/// #     #[symmetric]
/// #     pub enum SymmKeySlotIds {
/// #         User,
/// #         #[local]
/// #         Local(LocalId),
/// #     }
/// #     #[private]
/// #     pub enum PrivateKeySlotIds {
/// #         UserPrivate,
/// #         #[local]
/// #         Local(LocalId),
/// #     }
/// #     #[signing]
/// #     pub enum SigningKeySlotIds {
/// #         UserSigning,
/// #         #[local]
/// #         Local(LocalId),
/// #     }
/// #     pub Ids => SymmKeySlotIds, PrivateKeySlotIds, SigningKeySlotIds;
/// # }
/// struct Data {
///     key: EncString,
///     name: String,
/// }
/// # impl IdentifyKey<SymmKeySlotIds> for Data {
/// #    fn key_identifier(&self) -> SymmKeySlotIds {
/// #        SymmKeySlotIds::User
/// #    }
/// # }
///
///
/// impl CompositeEncryptable<Ids, SymmKeySlotIds, EncString> for Data {
///     fn encrypt_composite(&self, ctx: &mut KeyStoreContext<Ids>, key: SymmKeySlotIds) -> Result<EncString, CryptoError> {
///         let local_key_id = ctx.unwrap_symmetric_key(key, &self.key)?;
///         self.name.encrypt(ctx, local_key_id)
///     }
/// }
/// ```
#[must_use]
pub struct KeyStoreContext<'a, Ids: KeySlotIds> {
    pub(super) global_keys: GlobalKeys<'a, Ids>,

    pub(super) local_symmetric_keys: Box<dyn StoreBackend<Ids::Symmetric>>,
    pub(super) local_private_keys: Box<dyn StoreBackend<Ids::Private>>,
    pub(super) local_signing_keys: Box<dyn StoreBackend<Ids::Signing>>,

    pub(super) security_state_version: u64,

    pub(super) cipher_suite: CipherSuite,

    // Make sure the context is !Send & !Sync
    pub(super) _phantom: std::marker::PhantomData<(Cell<()>, RwLockReadGuard<'static, ()>)>,
}

/// A KeyStoreContext is usually limited to a read only access to the global keys,
/// which allows us to have multiple read only contexts at the same time and do multitheaded
/// encryption/decryption. We also have the option to create a read/write context, which allows us
/// to modify the global keys, but only allows one context at a time. This is controlled by a
/// [std::sync::RwLock] on the global keys, and this struct stores both types of guards.
pub(crate) enum GlobalKeys<'a, Ids: KeySlotIds> {
    ReadOnly(RwLockReadGuard<'a, KeyStoreInner<Ids>>),
    ReadWrite(RwLockWriteGuard<'a, KeyStoreInner<Ids>>),
}

impl<Ids: KeySlotIds> GlobalKeys<'_, Ids> {
    /// Get a shared reference to the underlying `KeyStoreInner`.
    ///
    /// This returns a shared reference regardless of whether the global keys were locked
    /// for read-only or read-write access. Callers who need mutable access should use
    /// `get_mut` which will return an error when the context is read-only.
    pub fn get(&self) -> &KeyStoreInner<Ids> {
        match self {
            GlobalKeys::ReadOnly(keys) => keys,
            GlobalKeys::ReadWrite(keys) => keys,
        }
    }

    /// Get a mutable reference to the underlying `KeyStoreInner`.
    ///
    /// This will succeed only when the context was created with write access. If the
    /// context is read-only an error (`CryptoError::ReadOnlyKeyStore`) is returned.
    ///
    /// # Errors
    /// Returns [`CryptoError::ReadOnlyKeyStore`] when attempting to get mutable access from
    /// a read-only context.
    pub fn get_mut(&mut self) -> Result<&mut KeyStoreInner<Ids>> {
        match self {
            GlobalKeys::ReadOnly(_) => Err(CryptoError::ReadOnlyKeyStore),
            GlobalKeys::ReadWrite(keys) => Ok(keys),
        }
    }
}

impl<Ids: KeySlotIds> KeyStoreContext<'_, Ids> {
    /// Clears all the local keys stored in this context
    /// This will not affect the global keys even if this context has write access.
    /// To clear the global keys, you need to use [super::KeyStore::clear] instead.
    pub fn clear_local(&mut self) {
        self.local_symmetric_keys.clear();
        self.local_private_keys.clear();
        self.local_signing_keys.clear();
    }

    /// Returns the version of the security state of the key context. This describes the user's
    /// encryption version and can be used to disable certain old / dangerous format features
    /// safely.
    pub fn get_security_state_version(&self) -> u64 {
        self.security_state_version
    }

    /// Returns the [CipherSuite] this context operates under, which determines the algorithms
    /// operations are allowed to use in the current environment.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher_suite
    }

    /// Remove all symmetric keys from the context for which the predicate returns false
    /// This will also remove the keys from the global store if this context has write access
    pub fn retain_symmetric_keys(&mut self, f: fn(Ids::Symmetric) -> bool) {
        if let Ok(keys) = self.global_keys.get_mut() {
            keys.symmetric_keys.retain(f);
        }
        self.local_symmetric_keys.retain(f);
    }

    /// Remove all private keys from the context for which the predicate returns false
    /// This will also remove the keys from the global store if this context has write access
    pub fn retain_private_keys(&mut self, f: fn(Ids::Private) -> bool) {
        if let Ok(keys) = self.global_keys.get_mut() {
            keys.private_keys.retain(f);
        }
        self.local_private_keys.retain(f);
    }

    /// Drop a symmetric key from the context by its identifier.
    /// This will also remove the key from the global store if this context has write access and the
    /// key is not local.
    pub fn drop_symmetric_key(&mut self, key_id: Ids::Symmetric) -> Result<()> {
        if key_id.is_local() {
            self.local_symmetric_keys.remove(key_id);
        } else {
            self.global_keys.get_mut()?.symmetric_keys.remove(key_id);
        }
        Ok(())
    }

    /// Drop a private key from the context by its identifier.
    /// This will also remove the key from the global store if this context has write access and the
    /// key is not local.
    pub fn drop_private_key(&mut self, key_id: Ids::Private) -> Result<()> {
        if key_id.is_local() {
            self.local_private_keys.remove(key_id);
        } else {
            self.global_keys.get_mut()?.private_keys.remove(key_id);
        }
        Ok(())
    }

    /// Drop a signing key from the context by its identifier.
    /// This will also remove the key from the global store if this context has write access and the
    /// key is not local.
    pub fn drop_signing_key(&mut self, key_id: Ids::Signing) -> Result<()> {
        if key_id.is_local() {
            self.local_signing_keys.remove(key_id);
        } else {
            self.global_keys.get_mut()?.signing_keys.remove(key_id);
        }
        Ok(())
    }

    // TODO: All these encrypt x key with x key look like they need to be made generic,
    // but I haven't found the best way to do that yet.

    /// Decrypt a symmetric key into the context by using an already existing symmetric key
    ///
    /// # Arguments
    ///
    /// * `wrapping_key` - The key id used to decrypt the `wrapped_key`. It must already exist in
    ///   the context
    /// * `new_key_id` - The key id where the decrypted key will be stored. If it already exists, it
    ///   will be overwritten
    /// * `wrapped_key` - The key to decrypt
    #[bitwarden_logging::instrument(err, fields(wrapping_key = ?wrapping_key))]
    pub fn unwrap_symmetric_key(
        &mut self,
        wrapping_key: Ids::Symmetric,
        wrapped_key: &EncString,
    ) -> Result<Ids::Symmetric> {
        let wrapping_key = self.get_symmetric_key(wrapping_key)?;

        let key = match (wrapped_key, wrapping_key) {
            (EncString::Aes256Cbc_B64 { .. }, SymmetricCryptoKey::Aes256CbcKey(_)) => {
                return Err(CryptoError::OperationNotSupported(
                    UnsupportedOperationError::DecryptionNotImplementedForKey,
                ));
            }
            (
                EncString::Aes256Cbc_HmacSha256_B64 { iv, mac, data },
                SymmetricCryptoKey::Aes256CbcHmacKey(key),
            ) => SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(
                Aes256CbcHmacSha256::decrypt(iv, data, mac, key.as_composite_key())
                    .map_err(|_| CryptoError::Decrypt)?,
            ))?,
            (
                EncString::Cose_Encrypt0_B64 { data },
                SymmetricCryptoKey::XChaCha20Poly1305Key(key),
            ) => {
                let (content_bytes, content_format) =
                    crate::cose::symmetric::decrypt_xchacha20_poly1305(
                        &CoseEncrypt0Bytes::from(data.clone()),
                        key,
                    )?;
                match content_format {
                    ContentFormat::BitwardenLegacyKey => {
                        SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(content_bytes))?
                    }
                    ContentFormat::CoseKey => SymmetricCryptoKey::try_from_cose(&content_bytes)?,
                    _ => return Err(CryptoError::InvalidKey),
                }
            }
            (EncString::Cose_Encrypt0_B64 { data }, SymmetricCryptoKey::XAes256GcmKey(key)) => {
                let (content_bytes, content_format) = crate::cose::symmetric::decrypt_xaes256_gcm(
                    &CoseEncrypt0Bytes::from(data.clone()),
                    key,
                )?;
                match content_format {
                    ContentFormat::BitwardenLegacyKey => {
                        SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(content_bytes))?
                    }
                    ContentFormat::CoseKey => SymmetricCryptoKey::try_from_cose(&content_bytes)?,
                    _ => return Err(CryptoError::InvalidKey),
                }
            }
            (EncString::Cose_Encrypt0_B64 { data }, SymmetricCryptoKey::Aes256CbcHmacKey(key)) => {
                let (content_bytes, content_format) =
                    crate::cose::symmetric::decrypt_aes256_cbc_hmac_aead(
                        &CoseEncrypt0Bytes::from(data.clone()),
                        key,
                    )?;
                match content_format {
                    ContentFormat::BitwardenLegacyKey => {
                        SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(content_bytes))?
                    }
                    ContentFormat::CoseKey => SymmetricCryptoKey::try_from_cose(&content_bytes)?,
                    _ => return Err(CryptoError::InvalidKey),
                }
            }
            (EncString::Unparseable { .. }, _) => return Err(CryptoError::UnparseableEncString),
            _ => {
                tracing::warn!(
                    "Unsupported unwrap operation for the given key and data {:?}, {:?}",
                    wrapping_key,
                    wrapped_key
                );
                return Err(CryptoError::InvalidKey);
            }
        };

        let new_key_id = Ids::Symmetric::new_local(LocalId::new());

        #[allow(deprecated)]
        self.set_symmetric_key(new_key_id, key)?;

        // Returning the new key identifier for convenience
        Ok(new_key_id)
    }

    /// Move a symmetric key from a local identifier to a global identifier within the context
    ///
    /// The key value is copied to `to` and the original identifier `from` is removed.
    ///
    /// # Errors
    /// Returns an error if the source key does not exist or if setting the destination key
    /// fails (for example due to read-only global store).
    pub fn persist_symmetric_key(
        &mut self,
        from: Ids::Symmetric,
        to: Ids::Symmetric,
    ) -> Result<()> {
        if !from.is_local() || to.is_local() {
            return Err(CryptoError::InvalidKeyStoreOperation);
        }
        let key = self.get_symmetric_key(from)?.to_owned();
        self.drop_symmetric_key(from)?;
        #[allow(deprecated)]
        self.set_symmetric_key(to, key)?;
        Ok(())
    }

    /// Move a private key from a local identifier to a global identifier within the context
    ///
    /// The key value is copied to `to` and the original identifier `from` is removed.
    ///
    /// # Errors
    /// Returns an error if the source key does not exist or if setting the destination key
    /// fails (for example due to read-only global store).
    pub fn persist_private_key(&mut self, from: Ids::Private, to: Ids::Private) -> Result<()> {
        if !from.is_local() || to.is_local() {
            return Err(CryptoError::InvalidKeyStoreOperation);
        }
        let key = self.get_private_key(from)?.to_owned();
        self.drop_private_key(from)?;
        #[allow(deprecated)]
        self.set_private_key(to, key)?;
        Ok(())
    }

    /// Move a signing key from a local identifier to a global identifier within the context
    ///
    /// The key value at `from` will be copied to `to` and the original `from` will be removed.
    ///
    /// # Errors
    /// Returns an error if the source key does not exist or updating the destination fails.
    pub fn persist_signing_key(&mut self, from: Ids::Signing, to: Ids::Signing) -> Result<()> {
        if !from.is_local() || to.is_local() {
            return Err(CryptoError::InvalidKeyStoreOperation);
        }
        let key = self.get_signing_key(from)?.to_owned();
        self.drop_signing_key(from)?;
        #[allow(deprecated)]
        self.set_signing_key(to, key)?;
        Ok(())
    }

    /// Wrap (encrypt) a signing key with a symmetric key.
    ///
    /// The signing key identified by `key_to_wrap` will be serialized to COSE and encrypted
    /// with the symmetric `wrapping_key`, returning an `EncString` suitable for storage or
    /// transport.
    ///
    /// # Errors
    /// Returns an error if either key id does not exist or the encryption fails.
    pub fn wrap_signing_key(
        &self,
        wrapping_key: Ids::Symmetric,
        key_to_wrap: Ids::Signing,
    ) -> Result<EncString> {
        let wrapping_key = self.get_symmetric_key(wrapping_key)?;
        let signing_key = self.get_signing_key(key_to_wrap)?.to_owned();
        signing_key.to_cose().encrypt_with_key(wrapping_key)
    }

    /// Wrap (encrypt) a private key with a symmetric key.
    ///
    /// The private key identified by `key_to_wrap` will be serialized to DER (PKCS#8) and
    /// encrypted with `wrapping_key`, returning an `EncString` suitable for storage.
    ///
    /// # Errors
    /// Returns an error if the keys are missing or serialization/encryption fails.
    pub fn wrap_private_key(
        &self,
        wrapping_key: Ids::Symmetric,
        key_to_wrap: Ids::Private,
    ) -> Result<EncString> {
        let wrapping_key = self.get_symmetric_key(wrapping_key)?;
        let private_key = self.get_private_key(key_to_wrap)?.to_owned();
        private_key.to_der()?.encrypt_with_key(wrapping_key)
    }

    /// Decrypt and import a previously wrapped private key into the context.
    ///
    /// The `wrapped_key` will be decrypted using `wrapping_key` and parsed as a PKCS#8
    /// private key; the resulting key will be inserted as a local private key and the
    /// new local identifier returned.
    ///
    /// # Errors
    /// Returns an error if decryption or parsing fails.
    #[bitwarden_logging::instrument(err, fields(wrapping_key = ?wrapping_key))]
    pub fn unwrap_private_key(
        &mut self,
        wrapping_key: Ids::Symmetric,
        wrapped_key: &EncString,
    ) -> Result<Ids::Private> {
        let wrapping_key = self.get_symmetric_key(wrapping_key)?;
        let private_key_bytes: Vec<u8> = wrapped_key.decrypt_with_key(wrapping_key)?;
        let private_key = PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(private_key_bytes))?;
        Ok(self.add_local_private_key(private_key))
    }

    /// Decrypt and import a previously wrapped signing key into the context.
    ///
    /// The wrapped COSE key will be decrypted with `wrapping_key` and parsed into a
    /// `SigningKey` which is inserted as a local signing key. The new local identifier
    /// is returned.
    ///
    /// # Errors
    /// Returns an error if decryption or parsing fails.
    pub fn unwrap_signing_key(
        &mut self,
        wrapping_key: Ids::Symmetric,
        wrapped_key: &EncString,
    ) -> Result<Ids::Signing> {
        let wrapping_key = self.get_symmetric_key(wrapping_key)?;
        let signing_key_bytes: Vec<u8> = wrapped_key.decrypt_with_key(wrapping_key)?;
        let signing_key = SigningKey::from_cose(&CoseKeyBytes::from(signing_key_bytes))?;
        Ok(self.add_local_signing_key(signing_key))
    }

    /// Return the verifying (public) key corresponding to a signing key identifier.
    ///
    /// This converts the stored `SigningKey` into a `VerifyingKey` suitable for
    /// signature verification operations.
    ///
    /// # Errors
    /// Returns an error if the signing key id does not exist.
    pub fn get_verifying_key(&self, signing_key_id: Ids::Signing) -> Result<VerifyingKey> {
        let signing_key = self.get_signing_key(signing_key_id)?;
        Ok(signing_key.to_verifying_key())
    }

    /// Return the public key corresponding to an private key identifier.
    ///
    /// This converts the stored private key into its public key representation.
    ///
    /// # Errors
    /// Returns an error if the private key id does not exist.
    pub fn get_public_key(&self, private_key_id: Ids::Private) -> Result<PublicKey> {
        let private_key = self.get_private_key(private_key_id)?;
        Ok(private_key.to_public_key())
    }

    /// Encrypt and return a symmetric key from the context by using an already existing symmetric
    /// key
    ///
    /// # Arguments
    ///
    /// * `wrapping_key` - The key id used to wrap (encrypt) the `key_to_wrap`. It must already
    ///   exist in the context
    /// * `key_to_wrap` - The key id to wrap. It must already exist in the context
    pub fn wrap_symmetric_key(
        &self,
        wrapping_key: Ids::Symmetric,
        key_to_wrap: Ids::Symmetric,
    ) -> Result<EncString> {
        use SymmetricCryptoKey::*;

        let wrapping_key_instance = self.get_symmetric_key(wrapping_key)?;
        let key_to_wrap_instance = self.get_symmetric_key(key_to_wrap)?;
        // `Aes256CbcHmacKey` can wrap keys by encrypting their byte serialization obtained using
        // `SymmetricCryptoKey::to_encoded()`. General-purpose COSE wrapping keys serialize the
        // wrapped key without padding and authenticate whether it is a legacy key or a COSE key
        // through the content format.
        match (wrapping_key_instance, key_to_wrap_instance) {
            (
                Aes256CbcHmacKey(_),
                Aes256CbcHmacKey(_)
                | Aes256CbcKey(_)
                | XChaCha20Poly1305Key(_)
                | Aes256GcmKey(_)
                | XAes256GcmKey(_),
            ) => self.encrypt_data_with_symmetric_key(
                wrapping_key,
                key_to_wrap_instance
                    .to_encoded()
                    .as_ref()
                    .to_vec()
                    .as_slice(),
                ContentFormat::BitwardenLegacyKey,
            ),
            (XChaCha20Poly1305Key(_), _) | (XAes256GcmKey(_), _) => {
                let encoded = key_to_wrap_instance.to_encoded_raw();
                let content_format = encoded.content_format();
                self.encrypt_data_with_symmetric_key(
                    wrapping_key,
                    Into::<Vec<u8>>::into(encoded).as_slice(),
                    content_format,
                )
            }
            _ => Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::EncryptionNotImplementedForKey,
            )),
        }
    }

    /// Returns `true` if the context has a symmetric key with the given identifier
    pub fn has_symmetric_key(&self, key_id: Ids::Symmetric) -> bool {
        self.get_symmetric_key(key_id).is_ok()
    }

    /// Returns `true` if the context has a private key with the given identifier
    pub fn has_private_key(&self, key_id: Ids::Private) -> bool {
        self.get_private_key(key_id).is_ok()
    }

    /// Returns `true` if the context has a signing key with the given identifier
    pub fn has_signing_key(&self, key_id: Ids::Signing) -> bool {
        self.get_signing_key(key_id).is_ok()
    }

    /// Generate a new random symmetric key and store it in the context
    pub fn generate_symmetric_key(&mut self) -> Ids::Symmetric {
        self.add_local_symmetric_key(SymmetricCryptoKey::make_aes256_cbc_hmac_key())
    }

    /// Generate a new symmetric encryption key using the specified algorithm and store it in the
    /// context as a local key
    pub fn make_symmetric_key(&mut self, algorithm: SymmetricKeyAlgorithm) -> Ids::Symmetric {
        self.add_local_symmetric_key(SymmetricCryptoKey::make(algorithm))
    }

    /// Makes a new private encryption key using the current default algorithm, and stores it in
    /// the context as a local key
    pub fn make_private_key(&mut self, algorithm: PublicKeyEncryptionAlgorithm) -> Ids::Private {
        self.add_local_private_key(PrivateKey::make(algorithm))
    }

    /// Makes a new signing key using the current default algorithm, and stores it in the context as
    /// a local key
    pub fn make_signing_key(&mut self, algorithm: SignatureAlgorithm) -> Ids::Signing {
        self.add_local_signing_key(SigningKey::make(algorithm))
    }

    /// Derive a shareable key using hkdf from secret and name and store it in the context.
    ///
    /// A specialized variant of this function was called `CryptoService.makeSendKey` in the
    /// Bitwarden `clients` repository.
    pub fn derive_shareable_key(
        &mut self,
        secret: Zeroizing<[u8; 16]>,
        name: &str,
        info: Option<&str>,
    ) -> Result<Ids::Symmetric> {
        let key_id = Ids::Symmetric::new_local(LocalId::new());
        #[allow(deprecated)]
        self.set_symmetric_key(
            key_id,
            SymmetricCryptoKey::Aes256CbcHmacKey(derive_shareable_key(secret, name, info)),
        )?;
        Ok(key_id)
    }

    /// Return a reference to a symmetric key stored in the context.
    ///
    /// Deprecated: intended only for internal use and tests. This exposes the underlying
    /// `SymmetricCryptoKey` reference directly and should not be used by external code. Use
    /// the higher-level APIs (for example encryption/decryption helpers) or `get_symmetric_key`
    /// internally when possible.
    ///
    /// # Errors
    /// Returns [`CryptoError::MissingKeyId`] if the key id does not exist in the context.
    #[deprecated(note = "This function should ideally never be used outside this crate")]
    pub fn dangerous_get_symmetric_key(
        &self,
        key_id: Ids::Symmetric,
    ) -> Result<&SymmetricCryptoKey> {
        self.get_symmetric_key(key_id)
    }

    /// Return the key id if the symmetric key exists in the context
    pub fn get_symmetric_key_id(&self, key_slot_id: Ids::Symmetric) -> Option<KeyId> {
        let Ok(key) = self.get_symmetric_key(key_slot_id) else {
            return None;
        };
        key.key_id()
    }

    /// Returns the key ID of a signing key stored in the context.
    ///
    /// # Errors
    /// Returns [`CryptoError::MissingKeyId`] if the key id does not exist in the context.
    pub fn get_signing_key_id(&self, key_id: Ids::Signing) -> Result<KeyId> {
        Ok(self.get_signing_key(key_id)?.key_id().clone())
    }

    /// Returns the algorithm of a private key stored in the context.
    ///
    /// # Errors
    /// Returns [`CryptoError::MissingKeyId`] if the key id does not exist in the context.
    pub fn get_private_key_algorithm(
        &self,
        key_id: Ids::Private,
    ) -> Result<PublicKeyEncryptionAlgorithm> {
        Ok(self.get_private_key(key_id)?.algorithm())
    }

    /// Return a reference to a signing key stored in the context.
    ///
    /// Deprecated: intended only for internal use and tests. This exposes the underlying
    /// `SigningKey` reference directly and should not be used by external code. Use the
    /// higher-level APIs (for example signing helpers) or `get_signing_key` internally when
    /// possible
    ///
    /// # Errors
    /// Returns [`CryptoError::MissingKeyId`] if the key id does not exist in
    /// the context.
    #[deprecated(note = "This function should ideally never be used outside this crate")]
    pub fn dangerous_get_signing_key(&self, key_id: Ids::Signing) -> Result<&SigningKey> {
        self.get_signing_key(key_id)
    }

    /// Return a reference to an asymmetric (private) key stored in the context.
    ///
    /// Deprecated: intended only for internal use and tests. This exposes the underlying
    /// `PrivateKey` reference directly and should not be used by external code. Prefer
    /// using the public key via `get_public_key` or other higher-level APIs instead.
    ///
    /// # Errors
    /// Returns [`CryptoError::MissingKeyId`] if the key id does not exist in the context.
    #[deprecated(note = "This function should ideally never be used outside this crate")]
    pub fn dangerous_get_private_key(&self, key_id: Ids::Private) -> Result<&PrivateKey> {
        self.get_private_key(key_id)
    }

    /// Makes a signed public key from a private key and signing key stored in context.
    /// Signing a public key asserts ownership, and makes the claim to other users that if they want
    /// to share with you, they can use this public key.
    pub fn make_signed_public_key(
        &self,
        private_key_id: Ids::Private,
        signing_key_id: Ids::Signing,
    ) -> Result<SignedPublicKey> {
        let public_key = self.get_private_key(private_key_id)?.to_public_key();
        let signing_key = self.get_signing_key(signing_key_id)?;
        let signed_public_key =
            SignedPublicKeyMessage::from_public_key(&public_key)?.sign(signing_key)?;
        Ok(signed_public_key)
    }

    pub(crate) fn get_symmetric_key(&self, key_id: Ids::Symmetric) -> Result<&SymmetricCryptoKey> {
        if key_id.is_local() {
            self.local_symmetric_keys.get(key_id)
        } else {
            self.global_keys.get().symmetric_keys.get(key_id)
        }
        .ok_or_else(|| crate::CryptoError::MissingKeyId(format!("{key_id:?}")))
    }

    pub(super) fn get_private_key(&self, key_id: Ids::Private) -> Result<&PrivateKey> {
        if key_id.is_local() {
            self.local_private_keys.get(key_id)
        } else {
            self.global_keys.get().private_keys.get(key_id)
        }
        .ok_or_else(|| crate::CryptoError::MissingKeyId(format!("{key_id:?}")))
    }

    pub(super) fn get_signing_key(&self, key_id: Ids::Signing) -> Result<&SigningKey> {
        if key_id.is_local() {
            self.local_signing_keys.get(key_id)
        } else {
            self.global_keys.get().signing_keys.get(key_id)
        }
        .ok_or_else(|| crate::CryptoError::MissingKeyId(format!("{key_id:?}")))
    }

    /// Set a symmetric key in the context.
    ///
    /// # Errors
    /// Returns [`CryptoError::ReadOnlyKeyStore`] if the context does not have write access when
    /// attempting to modify the global store.
    #[deprecated(note = "This function should ideally never be used outside this crate")]
    pub fn set_symmetric_key(
        &mut self,
        key_id: Ids::Symmetric,
        key: SymmetricCryptoKey,
    ) -> Result<()> {
        self.set_symmetric_key_internal(key_id, key)
    }

    pub(crate) fn set_symmetric_key_internal(
        &mut self,
        key_id: Ids::Symmetric,
        key: SymmetricCryptoKey,
    ) -> Result<()> {
        if key_id.is_local() {
            self.local_symmetric_keys.upsert(key_id, key);
        } else {
            self.global_keys
                .get_mut()?
                .symmetric_keys
                .upsert(key_id, key);
        }
        Ok(())
    }

    /// Add a new symmetric key to the local context, returning a new unique identifier for it.
    pub fn add_local_symmetric_key(&mut self, key: SymmetricCryptoKey) -> Ids::Symmetric {
        let key_id = Ids::Symmetric::new_local(LocalId::new());
        self.local_symmetric_keys.upsert(key_id, key);
        key_id
    }

    /// Get the type of a symmetric key stored in the context.
    pub fn get_symmetric_key_algorithm(
        &self,
        key_id: Ids::Symmetric,
    ) -> Result<SymmetricKeyAlgorithm> {
        let key = self.get_symmetric_key(key_id)?;
        match key {
            // Note this is dropped soon
            SymmetricCryptoKey::Aes256CbcKey(_) => Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::EncryptionNotImplementedForKey,
            )),
            SymmetricCryptoKey::Aes256CbcHmacKey(_) => Ok(SymmetricKeyAlgorithm::Aes256CbcHmac),
            SymmetricCryptoKey::XChaCha20Poly1305Key(_) => {
                Ok(SymmetricKeyAlgorithm::XChaCha20Poly1305)
            }
            SymmetricCryptoKey::Aes256GcmKey(_) => Ok(SymmetricKeyAlgorithm::Aes256Gcm),
            SymmetricCryptoKey::XAes256GcmKey(_) => Ok(SymmetricKeyAlgorithm::XAes256Gcm),
        }
    }

    /// Returns `true` if the given symmetric key uses V1 (Aes256CbcHmac) encryption.
    #[bitwarden_logging::instrument(err, fields(key_id = ?key_id))]
    pub fn is_v1_symmetric_key(&self, key_id: Ids::Symmetric) -> Result<bool> {
        let algorithm = self.get_symmetric_key_algorithm(key_id)?;
        Ok(algorithm == SymmetricKeyAlgorithm::Aes256CbcHmac)
    }

    /// Set a private key in the context.
    ///
    /// # Errors
    /// Returns [`CryptoError::ReadOnlyKeyStore`] if attempting to write to the global store when
    /// the context is read-only.
    #[deprecated(note = "This function should ideally never be used outside this crate")]
    pub fn set_private_key(&mut self, key_id: Ids::Private, key: PrivateKey) -> Result<()> {
        if key_id.is_local() {
            self.local_private_keys.upsert(key_id, key);
        } else {
            self.global_keys.get_mut()?.private_keys.upsert(key_id, key);
        }
        Ok(())
    }

    /// Add a new private key to the local context, returning a new unique identifier for it.
    pub fn add_local_private_key(&mut self, key: PrivateKey) -> Ids::Private {
        let key_id = Ids::Private::new_local(LocalId::new());
        self.local_private_keys.upsert(key_id, key);
        key_id
    }

    /// Sets a signing key in the context
    ///
    /// # Errors
    /// Returns [`CryptoError::ReadOnlyKeyStore`] if attempting to write to the global store when
    /// the context is read-only.
    #[deprecated(note = "This function should ideally never be used outside this crate")]
    pub fn set_signing_key(&mut self, key_id: Ids::Signing, key: SigningKey) -> Result<()> {
        if key_id.is_local() {
            self.local_signing_keys.upsert(key_id, key);
        } else {
            self.global_keys.get_mut()?.signing_keys.upsert(key_id, key);
        }
        Ok(())
    }

    /// Add a new signing key to the local context, returning a new unique identifier for it.
    pub fn add_local_signing_key(&mut self, key: SigningKey) -> Ids::Signing {
        let key_id = Ids::Signing::new_local(LocalId::new());
        self.local_signing_keys.upsert(key_id, key);
        key_id
    }

    #[bitwarden_logging::instrument(err, level = "debug", fields(key = ?key))]
    pub(crate) fn decrypt_data_with_symmetric_key(
        &self,
        key: Ids::Symmetric,
        data: &EncString,
    ) -> Result<Vec<u8>> {
        let key = self.get_symmetric_key(key)?;

        match (data, key) {
            (EncString::Aes256Cbc_B64 { .. }, SymmetricCryptoKey::Aes256CbcKey(_)) => {
                Err(CryptoError::OperationNotSupported(
                    UnsupportedOperationError::DecryptionNotImplementedForKey,
                ))
            }
            (
                EncString::Aes256Cbc_HmacSha256_B64 { iv, mac, data },
                SymmetricCryptoKey::Aes256CbcHmacKey(key),
            ) => Aes256CbcHmacSha256::decrypt(iv, data, mac, key.as_composite_key())
                .map_err(|_| CryptoError::Decrypt),
            (
                EncString::Cose_Encrypt0_B64 { data },
                SymmetricCryptoKey::XChaCha20Poly1305Key(key),
            ) => {
                let (data, _) = crate::cose::symmetric::decrypt_xchacha20_poly1305(
                    &CoseEncrypt0Bytes::from(data.clone()),
                    key,
                )?;
                Ok(data)
            }
            (EncString::Cose_Encrypt0_B64 { data }, SymmetricCryptoKey::XAes256GcmKey(key)) => {
                let (data, _) = crate::cose::symmetric::decrypt_xaes256_gcm(
                    &CoseEncrypt0Bytes::from(data.clone()),
                    key,
                )?;
                Ok(data)
            }
            (EncString::Cose_Encrypt0_B64 { data }, SymmetricCryptoKey::Aes256CbcHmacKey(key)) => {
                let (data, _) = crate::cose::symmetric::decrypt_aes256_cbc_hmac_aead(
                    &CoseEncrypt0Bytes::from(data.clone()),
                    key,
                )?;
                Ok(data)
            }
            (EncString::Unparseable { .. }, _) => Err(CryptoError::UnparseableEncString),
            _ => {
                tracing::warn!("Unsupported decryption operation for the given key and data");
                Err(CryptoError::InvalidKey)
            }
        }
    }

    pub(crate) fn encrypt_data_with_symmetric_key(
        &self,
        key: Ids::Symmetric,
        data: &[u8],
        content_format: ContentFormat,
    ) -> Result<EncString> {
        let key = self.get_symmetric_key(key)?;
        match key {
            SymmetricCryptoKey::Aes256CbcKey(_) => Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::EncryptionNotImplementedForKey,
            )),
            SymmetricCryptoKey::Aes256CbcHmacKey(key) => EncString::encrypt_aes256_hmac(data, key),
            SymmetricCryptoKey::XChaCha20Poly1305Key(key) => {
                if !key.supported_operations.contains(&KeyOperation::Encrypt) {
                    return Err(CryptoError::KeyOperationNotSupported(KeyOperation::Encrypt));
                }
                EncString::encrypt_xchacha20_poly1305(data, key, content_format)
            }
            SymmetricCryptoKey::Aes256GcmKey(_) => Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::EncryptionNotImplementedForKey,
            )),
            SymmetricCryptoKey::XAes256GcmKey(key) => {
                if !key.supported_operations.contains(&KeyOperation::Encrypt) {
                    return Err(CryptoError::KeyOperationNotSupported(KeyOperation::Encrypt));
                }
                EncString::encrypt_xaes256_gcm(data, key, content_format)
            }
        }
    }

    /// Signs the given data using the specified signing key, for the given
    /// [crate::SigningNamespace] and returns the signature and the serialized message. See
    /// [crate::SigningKey::sign]
    pub fn sign<Message: Serialize>(
        &self,
        key: Ids::Signing,
        message: &Message,
        namespace: &crate::SigningNamespace,
    ) -> Result<SignedObject> {
        self.get_signing_key(key)?.sign(message, namespace)
    }

    /// Signs the given data using the specified signing key, for the given
    /// [crate::SigningNamespace] and returns the signature and the serialized message. See
    /// [crate::SigningKey::sign_detached]
    #[allow(unused)]
    pub(crate) fn sign_detached<Message: Serialize>(
        &self,
        key: Ids::Signing,
        message: &Message,
        namespace: &crate::SigningNamespace,
    ) -> Result<(Signature, signing::SerializedMessage)> {
        self.get_signing_key(key)?.sign_detached(message, namespace)
    }

    /// A test helper to assert that the symmetric keys corresponding to the given identifiers are
    /// equal.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn assert_symmetric_keys_equal(&self, key_id_1: Ids::Symmetric, key_id_2: Ids::Symmetric) {
        let key_1 = self
            .get_symmetric_key(key_id_1)
            .expect("Key 1 should exist in context");
        let key_2 = self
            .get_symmetric_key(key_id_2)
            .expect("Key 2 should exist in context");
        if key_1 != key_2 {
            panic!(
                "Symmetric keys with ids {:?} and {:?} are not equal",
                key_id_1, key_id_2,
            );
        }
    }

    /// A test helper to assert that the symmetric keys corresponding to the given identifiers are
    /// not equal.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn assert_symmetric_keys_not_equal(
        &self,
        key_id_1: Ids::Symmetric,
        key_id_2: Ids::Symmetric,
    ) {
        let key_1 = self
            .get_symmetric_key(key_id_1)
            .expect("Key 1 should exist in context");
        let key_2 = self
            .get_symmetric_key(key_id_2)
            .expect("Key 2 should exist in context");
        if key_1 == key_2 {
            panic!(
                "Symmetric keys with ids {:?} and {:?} are equal",
                key_id_1, key_id_2,
            );
        }
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use serde::{Deserialize, Serialize};

    use crate::{
        CompositeEncryptable, CryptoError, Decryptable, EncString, PublicKeyEncryptionAlgorithm,
        SignatureAlgorithm, SigningKey, SigningNamespace, SymmetricCryptoKey,
        SymmetricKeyAlgorithm,
        store::{
            KeyStore,
            tests::{Data, DataView},
        },
        traits::tests::{TestIds, TestSigningKey, TestSymmKey},
    };

    #[test]
    fn test_set_signing_key() {
        let store: KeyStore<TestIds> = KeyStore::default();

        // Generate and insert a key
        let key_a0_id = TestSigningKey::A(0);
        let key_a0 = SigningKey::make(SignatureAlgorithm::MlDsa44);
        store
            .context_mut()
            .set_signing_key(key_a0_id, key_a0)
            .unwrap();
    }

    #[test]
    fn test_get_signing_key_id() {
        let store: KeyStore<TestIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let expected_id = key.key_id().clone();
        ctx.set_signing_key(TestSigningKey::A(0), key).unwrap();

        assert_eq!(
            ctx.get_signing_key_id(TestSigningKey::A(0)).unwrap(),
            expected_id
        );
    }

    #[test]
    fn test_get_signing_key_id_missing_key() {
        let store: KeyStore<TestIds> = KeyStore::default();
        let ctx = store.context();

        assert!(matches!(
            ctx.get_signing_key_id(TestSigningKey::A(0)),
            Err(CryptoError::MissingKeyId(_))
        ));
    }

    #[test]
    fn test_get_private_key_algorithm() {
        let store: KeyStore<TestIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let key_id = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);

        assert!(matches!(
            ctx.get_private_key_algorithm(key_id),
            Ok(PublicKeyEncryptionAlgorithm::RsaOaepSha1)
        ));
    }

    #[test]
    fn test_set_keys_for_encryption() {
        let store: KeyStore<TestIds> = KeyStore::default();

        // Generate and insert a key
        let key_a0_id = TestSymmKey::A(0);
        let mut ctx = store.context_mut();
        let local_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        ctx.persist_symmetric_key(local_key_id, TestSymmKey::A(0))
            .unwrap();

        assert!(ctx.has_symmetric_key(key_a0_id));

        // Encrypt some data with the key
        let data = DataView("Hello, World!".to_string(), key_a0_id);
        let _encrypted: Data = data.encrypt_composite(&mut ctx, key_a0_id).unwrap();
    }

    #[test]
    fn test_key_encryption() {
        let store: KeyStore<TestIds> = KeyStore::default();

        let mut ctx = store.context();

        // Generate and insert a key
        let key_1_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);

        assert!(ctx.has_symmetric_key(key_1_id));

        // Generate and insert a new key
        let key_2_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);

        assert!(ctx.has_symmetric_key(key_2_id));

        // Encrypt the new key with the old key
        let key_2_enc = ctx.wrap_symmetric_key(key_1_id, key_2_id).unwrap();

        // Decrypt the new key with the old key in a different identifier
        let new_key_id = ctx.unwrap_symmetric_key(key_1_id, &key_2_enc).unwrap();

        // Now `key_2_id` and `new_key_id` contain the same key, so we should be able to encrypt
        // with one and decrypt with the other

        let data = DataView("Hello, World!".to_string(), key_2_id);
        let encrypted = data.encrypt_composite(&mut ctx, key_2_id).unwrap();

        let decrypted1 = encrypted.decrypt(&mut ctx, key_2_id).unwrap();
        let decrypted2 = encrypted.decrypt(&mut ctx, new_key_id).unwrap();

        // Assert that the decrypted data is the same
        assert_eq!(decrypted1.0, decrypted2.0);
    }

    #[test]
    fn test_wrap_unwrap() {
        let store: KeyStore<TestIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let cbc = TestSymmKey::A(1);
        let xchacha = TestSymmKey::A(2);
        let aes_gcm = TestSymmKey::A(3);
        let xaes = TestSymmKey::A(4);
        for (id, key) in [
            (
                cbc,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            ),
            (
                xchacha,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XChaCha20Poly1305),
            ),
            (
                aes_gcm,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256Gcm),
            ),
            (
                xaes,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm),
            ),
        ] {
            ctx.set_symmetric_key(id, key).unwrap();
        }

        for (wrapping_key, wrapped_key) in [
            (cbc, cbc),
            (cbc, xchacha),
            (xchacha, cbc),
            (xchacha, xchacha),
            (xaes, cbc),
            (xaes, xchacha),
            (xaes, aes_gcm),
            (xaes, xaes),
            (cbc, xaes),
            (xchacha, xaes),
        ] {
            let encrypted = ctx.wrap_symmetric_key(wrapping_key, wrapped_key).unwrap();
            let unwrapped = ctx.unwrap_symmetric_key(wrapping_key, &encrypted).unwrap();
            ctx.assert_symmetric_keys_equal(unwrapped, wrapped_key);
        }
    }

    #[test]
    fn test_signing() {
        let store: KeyStore<TestIds> = KeyStore::default();

        // Generate and insert a key
        let key_a0_id = TestSigningKey::A(0);
        let key_a0 = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let verifying_key = key_a0.to_verifying_key();
        store
            .context_mut()
            .set_signing_key(key_a0_id, key_a0)
            .unwrap();

        assert!(store.context().has_signing_key(key_a0_id));

        // Sign some data with the key
        #[derive(Serialize, Deserialize)]
        struct TestData {
            data: String,
        }
        let signed_object = store
            .context()
            .sign(
                key_a0_id,
                &TestData {
                    data: "Hello".to_string(),
                },
                &SigningNamespace::ExampleNamespace,
            )
            .unwrap();
        let payload: Result<TestData, CryptoError> =
            signed_object.verify_and_unwrap(&verifying_key, &SigningNamespace::ExampleNamespace);
        assert!(payload.is_ok());

        let (signature, serialized_message) = store
            .context()
            .sign_detached(
                key_a0_id,
                &TestData {
                    data: "Hello".to_string(),
                },
                &SigningNamespace::ExampleNamespace,
            )
            .unwrap();
        assert!(signature.verify(
            serialized_message.as_bytes(),
            &verifying_key,
            &SigningNamespace::ExampleNamespace
        ))
    }

    #[test]
    fn test_encrypt_fails_when_operation_not_allowed() {
        use coset::iana::KeyOperation;
        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();
        let key_id = TestSymmKey::A(0);
        // Key with only Decrypt allowed
        let key = SymmetricCryptoKey::XChaCha20Poly1305Key(crate::XChaCha20Poly1305Key {
            key_id: [0u8; 16].into(),
            enc_key: Box::pin([0u8; 32].into()),
            supported_operations: vec![KeyOperation::Decrypt],
        });
        ctx.set_symmetric_key(key_id, key).unwrap();
        let data = DataView("should fail".to_string(), key_id);
        let result = data.encrypt_composite(&mut ctx, key_id);
        assert!(
            matches!(
                result,
                Err(CryptoError::KeyOperationNotSupported(KeyOperation::Encrypt))
            ),
            "Expected encrypt to fail with KeyOperationNotSupported",
        );
    }

    #[test]
    fn test_xaes_data_roundtrip_and_encrypt_operation() {
        use coset::iana::KeyOperation;

        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();
        let key_id = TestSymmKey::A(0);
        ctx.set_symmetric_key(
            key_id,
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm),
        )
        .unwrap();

        let plaintext = b"data encrypted directly by the key store";
        let encrypted = ctx
            .encrypt_data_with_symmetric_key(key_id, plaintext, crate::ContentFormat::OctetStream)
            .unwrap();
        assert_eq!(
            ctx.decrypt_data_with_symmetric_key(key_id, &encrypted)
                .unwrap(),
            plaintext
        );

        let no_encrypt = TestSymmKey::A(1);
        ctx.set_symmetric_key(
            no_encrypt,
            SymmetricCryptoKey::XAes256GcmKey(crate::XAes256GcmKey {
                key_id: [1; 16].into(),
                enc_key: Box::pin([1; 32].into()),
                supported_operations: vec![KeyOperation::Decrypt],
            }),
        )
        .unwrap();
        assert!(matches!(
            ctx.encrypt_data_with_symmetric_key(
                no_encrypt,
                plaintext,
                crate::ContentFormat::OctetStream,
            ),
            Err(CryptoError::KeyOperationNotSupported(KeyOperation::Encrypt))
        ));
    }

    #[test]
    fn test_xaes_key_store_rejects_unsupported_inputs() {
        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();
        let xaes = TestSymmKey::A(0);
        ctx.set_symmetric_key(
            xaes,
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::XAes256Gcm),
        )
        .unwrap();

        let non_key = ctx
            .encrypt_data_with_symmetric_key(xaes, b"not a key", crate::ContentFormat::OctetStream)
            .unwrap();
        assert!(matches!(
            ctx.unwrap_symmetric_key(xaes, &non_key),
            Err(CryptoError::InvalidKey)
        ));

        let legacy_data =
            EncString::encrypt_aes256_hmac(b"data", &crate::derive_symmetric_key("test key"))
                .unwrap();
        assert!(matches!(
            ctx.decrypt_data_with_symmetric_key(xaes, &legacy_data),
            Err(CryptoError::InvalidKey)
        ));
    }

    #[test]
    fn test_move_key() {
        let store: KeyStore<TestIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        // Generate and insert a key
        let key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);

        assert!(ctx.has_symmetric_key(key));

        // Move the key to a new identifier
        let new_key_id = TestSymmKey::A(1);
        ctx.persist_symmetric_key(key, new_key_id).unwrap();

        // Ensure the old key id is gone and the new `one has the key
        assert!(!ctx.has_symmetric_key(key));
        assert!(ctx.has_symmetric_key(new_key_id));
    }

    #[test]
    fn test_encrypt_decrypt_data_fails_when_key_is_type_0() {
        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();

        let key_id = TestSymmKey::A(0);
        let key = SymmetricCryptoKey::Aes256CbcKey(crate::Aes256CbcKey {
            enc_key: Box::pin([0u8; 32].into()),
        });
        ctx.set_symmetric_key_internal(key_id, key).unwrap();

        let data_to_encrypt: Vec<u8> = vec![1, 2, 3, 4, 5];
        let result = ctx.encrypt_data_with_symmetric_key(
            key_id,
            &data_to_encrypt,
            crate::ContentFormat::OctetStream,
        );
        assert!(
            matches!(
                result,
                Err(CryptoError::OperationNotSupported(
                    crate::error::UnsupportedOperationError::EncryptionNotImplementedForKey
                ))
            ),
            "Expected encrypt to fail when using deprecated type 0 keys",
        );

        let data_to_decrypt = EncString::Aes256Cbc_B64 {
            iv: [0; 16],
            data: data_to_encrypt,
        }; // dummy value; shouldn't matter
        let result = ctx.decrypt_data_with_symmetric_key(key_id, &data_to_decrypt);
        assert!(
            matches!(
                result,
                Err(CryptoError::OperationNotSupported(
                    crate::error::UnsupportedOperationError::DecryptionNotImplementedForKey
                ))
            ),
            "Expected decrypt to fail when using deprecated type 0 keys",
        );
    }

    /// An unparseable `EncString` must fail at decryption time, with a precise error.
    #[test]
    fn test_decrypt_and_unwrap_fail_for_unparseable_enc_string() {
        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();

        let key_id = TestSymmKey::A(0);
        ctx.set_symmetric_key_internal(key_id, SymmetricCryptoKey::make_aes256_cbc_hmac_key())
            .unwrap();

        let unparseable: EncString = "2.AAECAw==|Y3Q=|AAECAw==".parse().unwrap();

        assert!(matches!(
            ctx.decrypt_data_with_symmetric_key(key_id, &unparseable),
            Err(CryptoError::UnparseableEncString)
        ));
        assert!(matches!(
            ctx.unwrap_symmetric_key(key_id, &unparseable),
            Err(CryptoError::UnparseableEncString)
        ));
    }

    #[test]
    fn test_wrap_unwrap_key_fails_when_key_is_type_0() {
        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();

        let wrapping_key_id = TestSymmKey::A(0);
        let wrapping_key = SymmetricCryptoKey::Aes256CbcKey(crate::Aes256CbcKey {
            enc_key: Box::pin([0u8; 32].into()),
        });
        ctx.set_symmetric_key_internal(wrapping_key_id, wrapping_key)
            .unwrap();

        let key_to_wrap_id = TestSymmKey::A(1);
        let key_to_wrap = SymmetricCryptoKey::make_aes256_cbc_hmac_key();
        ctx.set_symmetric_key_internal(key_to_wrap_id, key_to_wrap)
            .unwrap();

        let result = ctx.wrap_symmetric_key(wrapping_key_id, key_to_wrap_id);
        assert!(
            matches!(
                result,
                Err(CryptoError::OperationNotSupported(
                    crate::error::UnsupportedOperationError::EncryptionNotImplementedForKey
                ))
            ),
            "Expected encrypt to fail when using deprecated type 0 keys",
        );

        let wrapped_key = &EncString::Aes256Cbc_B64 {
            iv: [0; 16],
            data: vec![0],
        }; // dummy value; shouldn't matter
        let result = ctx.unwrap_symmetric_key(wrapping_key_id, wrapped_key);
        assert!(
            matches!(
                result,
                Err(CryptoError::OperationNotSupported(
                    crate::error::UnsupportedOperationError::DecryptionNotImplementedForKey
                ))
            ),
            "Expected decrypt to fail when using deprecated type 0 keys",
        );
    }

    /// Type 7 EncString sealed with [`aes_cbc_hmac_key`]; same vector as in `enc_string`.
    const AES256_CBC_HMAC_COSE_ENC_STRING: &str = "7.g1g/owE6AAERegN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFCsTs/7Lgh6WRgNHdGZULjpoQVQXYJbsJat2eG+9CcclU7mqVhwKiZITE/+y7LqmpX+A+QS7iZ3Ng/0/+zZnW/TFQ//5t5qnJl6p0GV3t804h4rSfwEGtXvI27//Uaup0KEq+XU8kwx5m4VSq8JarD48spPgxlrmpLncTpFgIh+Z6YDPc300PsAbOj+bHT+dSLFH7cRHA==";
    const AES256_CBC_HMAC_COSE_PLAINTEXT: &str = "Type 7 AES-256-CBC-HMAC test vector";

    /// Type 7 EncString wrapping [`wrapped_cbc_hmac_key`] with [`aes_cbc_hmac_key`].
    const AES256_CBC_HMAC_COSE_WRAPPED_KEY: &str = "7.g1g+owE6AAERegN4ImFwcGxpY2F0aW9uL3guYml0d2FyZGVuLmxlZ2FjeS1rZXkEUKxOz/suCHpZGA0d0ZlQuOmhBVA/xHqu2ZfcJysRNmVH5qYlWHBIVgSz8gOKwZsPx3fPmRMza6dheBgQND7/vHtmRYVCp8UGYoT8WT2bgSl2vJy5QY782m9IzoXCLdLl21G0lGTRuwJtAOGfNwx1C8HR1ph44rgUug7rAP2qCc6Dfji2IXL6Y4qxblTC3LoelNcQsDgI";

    /// Type 2 key with `enc_key = 0..32`, `mac_key = 32..64`.
    fn aes_cbc_hmac_key() -> SymmetricCryptoKey {
        SymmetricCryptoKey::Aes256CbcHmacKey(crate::Aes256CbcHmacKey::new(
            &std::array::from_fn(|i| i as u8),
            &std::array::from_fn(|i| (i + 32) as u8),
        ))
    }

    /// Type 2 key with `enc_key = 64..96`, `mac_key = 96..128`.
    fn wrapped_cbc_hmac_key() -> SymmetricCryptoKey {
        SymmetricCryptoKey::Aes256CbcHmacKey(crate::Aes256CbcHmacKey::new(
            &std::array::from_fn(|i| (i + 64) as u8),
            &std::array::from_fn(|i| (i + 96) as u8),
        ))
    }

    #[test]
    #[ignore = "Generates test vectors; run manually"]
    fn generate_aes256_cbc_hmac_wrapped_key_vector() {
        let wrapping_key = aes_cbc_hmac_key();
        let SymmetricCryptoKey::Aes256CbcHmacKey(key) = &wrapping_key else {
            unreachable!();
        };
        let protected_header = coset::HeaderBuilder::from(crate::ContentFormat::BitwardenLegacyKey)
            .key_id(key.key_id().as_slice().to_vec())
            .build();
        let message = crate::cose::symmetric::encrypt_cose0(
            crate::cose::symmetric::CoseContentEncryptionAlgorithm::Aes256CbcHmacSha256Aead,
            coset::CoseEncrypt0Builder::new(),
            protected_header,
            wrapped_cbc_hmac_key().to_encoded().as_ref(),
            key.as_composite_key(),
        )
        .unwrap();
        let enc_string = EncString::Cose_Encrypt0_B64 {
            data: coset::CborSerializable::to_vec(message).unwrap(),
        };
        println!(
            "const AES256_CBC_HMAC_COSE_WRAPPED_KEY: &str = \"{}\";",
            enc_string.to_string()
        );
    }

    #[test]
    fn test_decrypt_type7_data_with_type2_key() {
        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();
        let key_id = TestSymmKey::A(0);
        ctx.set_symmetric_key(key_id, aes_cbc_hmac_key()).unwrap();

        let enc_string: EncString = AES256_CBC_HMAC_COSE_ENC_STRING.parse().unwrap();
        let decrypted = ctx
            .decrypt_data_with_symmetric_key(key_id, &enc_string)
            .unwrap();
        assert_eq!(decrypted, AES256_CBC_HMAC_COSE_PLAINTEXT.as_bytes());
    }

    #[test]
    fn test_unwrap_type7_key_with_type2_key() {
        let store = KeyStore::<TestIds>::default();
        let mut ctx = store.context_mut();
        let wrapping_key_id = TestSymmKey::A(0);
        let expected_key_id = TestSymmKey::A(1);
        ctx.set_symmetric_key(wrapping_key_id, aes_cbc_hmac_key())
            .unwrap();
        ctx.set_symmetric_key(expected_key_id, wrapped_cbc_hmac_key())
            .unwrap();

        let wrapped_key: EncString = AES256_CBC_HMAC_COSE_WRAPPED_KEY.parse().unwrap();
        let unwrapped_key_id = ctx
            .unwrap_symmetric_key(wrapping_key_id, &wrapped_key)
            .unwrap();
        ctx.assert_symmetric_keys_equal(unwrapped_key_id, expected_key_id);
    }
}
