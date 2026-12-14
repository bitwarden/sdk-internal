//! Functionality for re-encrypting unlock (decryption) methods during user key rotation.
//! During key-rotation, a new user-key is sampled. The unlock module then creates a set of newly
//! encrypted copies, one for each decryption/unlock method.
use std::str::FromStr;

use bitwarden_api_api::models::{
    self, CommonUnlockDataRequestModel, EmergencyAccessKeyDataResponseModel,
    EmergencyAccessWithIdRequestModel, MasterPasswordUnlockAndAuthenticationDataModel,
    OrganizationPasswordResetKeyDataResponseModel, OrganizationUserAccountRecoveryRequestModel,
    OtherDeviceKeysUpdateRequestModel, UnlockDataRequestModel, V2UpgradeTokenRequestModel,
    WebAuthnLoginRotateKeyRequestModel,
};
use bitwarden_core::{
    key_management::{
        KeySlotIds, MasterPasswordAuthenticationData, MasterPasswordUnlockData, SymmetricKeySlotId,
        V2UpgradeToken,
    },
    require,
};
use bitwarden_crypto::{
    CoseKeyThumbprintExt, Kdf, KeyStoreContext, PublicKey, SpkiPublicKeyBytes, UnsignedSharedKey,
};
use bitwarden_crypto_identity::{Fingerprint, FingerprintEntityType};
use bitwarden_encoding::B64;
use bitwarden_organization_crypto::{account_recovery::AccountRecovery, trust_proof::TrustProof};
use serde::{Deserialize, Serialize};
use tracing::{debug, debug_span, error, info};

use crate::key_rotation::{
    KeyRotationDataParseError, partial_rotateable_keyset::PartialRotateableKeyset,
};

/// The data necessary to re-share the user-key to a V1 emergency access membership. Note: The
/// Public-key must be verified/trusted. Further, there is no sender authentication possible here.
#[derive(Serialize, Deserialize, Clone)]
#[bitwarden_ffi::wasm_record]
pub struct V1EmergencyAccessMembership {
    pub id: uuid::Uuid,
    pub grantee_id: uuid::Uuid,
    pub name: String,
    pub public_key: PublicKey,
    /// The fingerprint of `public_key`, for the user to verify before trusting it.
    pub fingerprint: Fingerprint,
}

impl TryFrom<EmergencyAccessKeyDataResponseModel> for V1EmergencyAccessMembership {
    type Error = KeyRotationDataParseError;

    fn try_from(ea: EmergencyAccessKeyDataResponseModel) -> Result<Self, Self::Error> {
        let grantee_id = require!(ea.grantee_id);
        let public_key = parse_public_key(&require!(ea.public_key))?;

        Ok(Self {
            id: require!(ea.id),
            grantee_id,
            // The name can be null if a user does not set a name; fall back to the email and
            // then to "Unknown" so we always have a non-empty display name.
            name: ea
                .grantee_name
                .or(ea.grantee_email)
                .unwrap_or_else(|| "Unknown".to_string()),
            fingerprint: Fingerprint::derive(FingerprintEntityType::User, grantee_id, &public_key)?,
            public_key,
        })
    }
}

/// The data necessary to re-share the user-key to a V1 organization membership. Note: The
/// Public-key must be verified/trusted. Further, there is no sender authentication possible here.
#[derive(Serialize, Deserialize, Clone)]
#[bitwarden_ffi::wasm_record]
pub struct V1OrganizationMembership {
    pub organization_id: uuid::Uuid,
    pub name: String,
    pub public_key: PublicKey,
    /// The fingerprint of `public_key`, for the user to verify before trusting it.
    pub fingerprint: Fingerprint,
}

impl TryFrom<OrganizationPasswordResetKeyDataResponseModel> for V1OrganizationMembership {
    type Error = KeyRotationDataParseError;

    fn try_from(o: OrganizationPasswordResetKeyDataResponseModel) -> Result<Self, Self::Error> {
        let organization_id = require!(o.organization_id);
        let public_key = parse_public_key(&require!(o.organization_public_key))?;

        Ok(Self {
            organization_id,
            name: require!(o.organization_name),
            fingerprint: Fingerprint::derive(
                FingerprintEntityType::Organization,
                organization_id,
                &public_key,
            )?,
            public_key,
        })
    }
}

#[cfg(test)]
impl V1EmergencyAccessMembership {
    /// Builds a membership with the fingerprint of `public_key`.
    pub(crate) fn for_test(
        id: uuid::Uuid,
        grantee_id: uuid::Uuid,
        name: &str,
        public_key: PublicKey,
    ) -> Self {
        Self {
            id,
            grantee_id,
            name: name.to_string(),
            fingerprint: Fingerprint::derive(FingerprintEntityType::User, grantee_id, &public_key)
                .expect("fingerprint derives"),
            public_key,
        }
    }
}

#[cfg(test)]
impl V1OrganizationMembership {
    /// Builds a membership with the fingerprint of `public_key`.
    pub(crate) fn for_test(organization_id: uuid::Uuid, name: &str, public_key: PublicKey) -> Self {
        Self {
            organization_id,
            name: name.to_string(),
            fingerprint: Fingerprint::derive(
                FingerprintEntityType::Organization,
                organization_id,
                &public_key,
            )
            .expect("fingerprint derives"),
            public_key,
        }
    }
}

fn parse_public_key(public_key_b64: &str) -> Result<PublicKey, KeyRotationDataParseError> {
    Ok(PublicKey::from_der(&SpkiPublicKeyBytes::from(
        B64::from_str(public_key_b64)?.into_bytes(),
    ))?)
}

#[derive(Debug)]
pub(super) enum ReencryptError {
    /// Failed to update the unlock data for the master password
    MasterPasswordDerivation,
    /// Failed to update the unlock data for TDE/PRF-Passkey
    KeysetUnlockDataReencryption,
    /// Failed to update the unlock data for emergency access or organization membership
    KeySharingError,
    /// Failed to wrap the user key with the Key Connector key
    KeyConnectorWrapping,
    /// Failed to create v2 upgrade token
    UpgradeTokenCreation,
}

pub(super) struct ReencryptMasterPasswordChangeAndUnlockInput {
    /// Master password change data.
    pub(super) password: String,
    pub(super) hint: Option<String>,
    pub(super) kdf: Kdf,
    pub(super) salt: String,
    /// Common unlock data to re-encrypt
    pub(super) common_unlock_data: ReencryptCommonUnlockDataInput,
}

pub(super) struct ReencryptCommonUnlockDataInput {
    /// The trusted device keysets.
    pub(super) trusted_devices: Vec<PartialRotateableKeyset>,
    /// The webauthn credential keysets.
    pub(super) webauthn_credentials: Vec<PartialRotateableKeyset>,
    /// The V1 organization memberships.
    pub(super) trusted_organization_keys: Vec<V1OrganizationMembership>,
    /// The V1 emergency access memberships.
    pub(super) trusted_emergency_access_keys: Vec<V1EmergencyAccessMembership>,
}

pub(super) fn reencrypt_master_password_change_unlock_data(
    input: ReencryptMasterPasswordChangeAndUnlockInput,
    current_user_key_id: SymmetricKeySlotId,
    new_user_key_id: SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<UnlockDataRequestModel, ReencryptError> {
    let master_password_unlock_data = reencrypt_userkey_for_masterpassword_unlock(
        input.password,
        input.hint,
        input.kdf,
        input.salt,
        new_user_key_id,
        ctx,
    )?;

    let common_unlock_data = reencrypt_common_unlock_data(
        input.common_unlock_data,
        current_user_key_id,
        new_user_key_id,
        false,
        ctx,
    )?;

    Ok(UnlockDataRequestModel {
        master_password_unlock_data: Box::new(master_password_unlock_data),
        emergency_access_unlock_data: common_unlock_data.emergency_access_unlock_data,
        organization_account_recovery_unlock_data: common_unlock_data
            .organization_account_recovery_unlock_data,
        passkey_unlock_data: common_unlock_data.passkey_unlock_data,
        device_key_unlock_data: common_unlock_data.device_key_unlock_data,
        // Master password change + key rotation always needs to logout other sessions, so no
        // upgrade token is created.
        v2_upgrade_token: None,
    })
}

/// Re-encrypts the unlock methods that every key rotation flow shares.
pub(super) fn reencrypt_common_unlock_data(
    input: ReencryptCommonUnlockDataInput,
    current_user_key_id: SymmetricKeySlotId,
    new_user_key_id: SymmetricKeySlotId,
    creates_v2_upgrade_token: bool,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<CommonUnlockDataRequestModel, ReencryptError> {
    let tde_device_unlock_data = reencrypt_tde_devices(
        &input.trusted_devices,
        current_user_key_id,
        new_user_key_id,
        ctx,
    )?;
    let prf_passkey_unlock_data = reencrypt_passkey_credentials(
        &input.webauthn_credentials,
        current_user_key_id,
        new_user_key_id,
        ctx,
    )?;
    let emergency_accesses =
        reencrypt_emergency_access_keys(input.trusted_emergency_access_keys, new_user_key_id, ctx)?;
    let organizations_memberships = if creates_v2_upgrade_token {
        defer_organization_account_recovery_to_admins(input.trusted_organization_keys)
    } else {
        reencrypt_organization_memberships(input.trusted_organization_keys, new_user_key_id, ctx)?
    };

    let upgrade_token = make_upgrade_token_if_needed(
        current_user_key_id,
        new_user_key_id,
        creates_v2_upgrade_token,
        ctx,
    )?;

    Ok(CommonUnlockDataRequestModel {
        emergency_access_unlock_data: Some(emergency_accesses),
        organization_account_recovery_unlock_data: Some(organizations_memberships),
        passkey_unlock_data: Some(prf_passkey_unlock_data),
        device_key_unlock_data: Some(tde_device_unlock_data),
        v2_upgrade_token: upgrade_token,
    })
}

/// Re-encrypt TDE device keys for the new user key.
fn reencrypt_tde_devices(
    trusted_devices: &[PartialRotateableKeyset],
    current_user_key_id: SymmetricKeySlotId,
    new_user_key_id: SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<Vec<OtherDeviceKeysUpdateRequestModel>, ReencryptError> {
    trusted_devices
        .iter()
        .map(|device| {
            let _span = debug_span!("reencrypt_device_key", device_id = ?device.id).entered();
            device
                .rotate_userkey(current_user_key_id, new_user_key_id, ctx)
                .map_err(|_| ReencryptError::KeysetUnlockDataReencryption)
                .map(Into::into)
        })
        .collect()
}

/// Re-encrypt passkey (WebAuthn PRF) credentials for the new user key.
fn reencrypt_passkey_credentials(
    webauthn_credentials: &[PartialRotateableKeyset],
    current_user_key_id: SymmetricKeySlotId,
    new_user_key_id: SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<Vec<WebAuthnLoginRotateKeyRequestModel>, ReencryptError> {
    webauthn_credentials
        .iter()
        .map(|cred| {
            let _span =
                debug_span!("reencrypt_webauthn_credential", credential_id = ?cred.id).entered();
            cred.rotate_userkey(current_user_key_id, new_user_key_id, ctx)
                .map_err(|_| ReencryptError::KeysetUnlockDataReencryption)
                .map(Into::into)
        })
        .collect()
}

/// Re-encrypt emergency access keys for the new user key.
fn reencrypt_emergency_access_keys(
    trusted_emergency_access_keys: Vec<V1EmergencyAccessMembership>,
    new_user_key_id: SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<Vec<EmergencyAccessWithIdRequestModel>, ReencryptError> {
    trusted_emergency_access_keys
        .into_iter()
        .map(|ea| {
            let _span =
                debug_span!("reencrypt_emergency_access_key", grantee_id = ?ea.id).entered();
            // Share the key to the organization. Note: No sender authentication
            // and the passed in public-key must be verified/trusted.
            match UnsignedSharedKey::encapsulate(new_user_key_id, &ea.public_key, ctx) {
                Ok(reencrypted_key) => Ok(EmergencyAccessWithIdRequestModel {
                    // Default value that is ignored on the server
                    r#type: models::EmergencyAccessType::Takeover,
                    // Default value that is ignored on the server
                    wait_time_days: 1,
                    id: ea.id,
                    key_encrypted: reencrypted_key.to_string().into(),
                }),
                Err(_) => Err(ReencryptError::KeySharingError),
            }
        })
        .collect()
}

/// Re-encrypt organization membership keys for the new user key.
fn reencrypt_organization_memberships(
    trusted_organization_keys: Vec<V1OrganizationMembership>,
    new_user_key_id: SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<Vec<OrganizationUserAccountRecoveryRequestModel>, ReencryptError> {
    trusted_organization_keys
        .into_iter()
        .map(|org_membership| {
            let _span =
                debug_span!("reencrypt_organization_key", organization = ?org_membership.organization_id)
                    .entered();
            // The rotation context passes only memberships whose public key the user confirmed.
            let Ok(trusted_thumbprint) = org_membership.public_key.thumbprint() else {
                return Err(ReencryptError::KeySharingError);
            };
            match AccountRecovery::make(
                new_user_key_id,
                &org_membership.public_key,
                &TrustProof::ManuallyTrustedThumbprint(trusted_thumbprint),
                ctx,
            ) {
                Ok(account_recovery) => Ok(OrganizationUserAccountRecoveryRequestModel {
                    reset_password_key: Some(String::from(&account_recovery)),
                    organization_id: org_membership.organization_id,
                }),
                Err(_) => Err(ReencryptError::KeySharingError),
            }
        })
        .collect()
}

/// Leaves account recovery for organization admins to update, so the user is not involved.
///
/// Sending no key keeps the one the organization already holds. The organizations are still listed.
/// Leaving them out would look like the user is no longer enrolled.
fn defer_organization_account_recovery_to_admins(
    organization_memberships: Vec<V1OrganizationMembership>,
) -> Vec<OrganizationUserAccountRecoveryRequestModel> {
    organization_memberships
        .into_iter()
        .map(|org_membership| {
            debug!(
                organization = ?org_membership.organization_id,
                "Leaving account recovery for organization admins to update",
            );
            OrganizationUserAccountRecoveryRequestModel {
                reset_password_key: None,
                organization_id: org_membership.organization_id,
            }
        })
        .collect()
}

fn reencrypt_userkey_for_masterpassword_unlock(
    password: String,
    hint: Option<String>,
    kdf: Kdf,
    salt: String,
    new_user_key_id: SymmetricKeySlotId,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<MasterPasswordUnlockAndAuthenticationDataModel, ReencryptError> {
    let _span = debug_span!("derive_master_password_unlock_data").entered();
    let unlock_data =
        MasterPasswordUnlockData::derive(&password, &kdf, &salt, new_user_key_id, ctx)
            .map_err(|_| ReencryptError::MasterPasswordDerivation)?;
    let authentication_data = MasterPasswordAuthenticationData::derive(&password, &kdf, &salt)
        .map_err(|_| ReencryptError::MasterPasswordDerivation)?;
    to_authentication_and_unlock_data(unlock_data, authentication_data, hint)
        .map_err(|_| ReencryptError::MasterPasswordDerivation)
}

#[derive(Debug)]
struct ParsingError;

fn to_authentication_and_unlock_data(
    master_password_unlock_data: MasterPasswordUnlockData,
    master_password_authentication_data: MasterPasswordAuthenticationData,
    hint: Option<String>,
) -> Result<MasterPasswordUnlockAndAuthenticationDataModel, ParsingError> {
    let (kdf_type, kdf_iterations, kdf_memory, kdf_parallelism) =
        match master_password_unlock_data.kdf {
            bitwarden_crypto::Kdf::PBKDF2 { iterations } => {
                (models::KdfType::PBKDF2_SHA256, iterations, None, None)
            }
            bitwarden_crypto::Kdf::Argon2id {
                iterations,
                memory,
                parallelism,
            } => (
                models::KdfType::Argon2id,
                iterations,
                Some(memory),
                Some(parallelism),
            ),
        };
    Ok(MasterPasswordUnlockAndAuthenticationDataModel {
        kdf_type,
        kdf_iterations: kdf_iterations.get().try_into().map_err(|_| ParsingError)?,
        kdf_memory: kdf_memory
            .map(|m| m.get().try_into().map_err(|_| ParsingError))
            .transpose()?,
        kdf_parallelism: kdf_parallelism
            .map(|p| p.get().try_into().map_err(|_| ParsingError))
            .transpose()?,
        email: Some(master_password_unlock_data.salt.clone()),
        master_key_authentication_hash: Some(
            master_password_authentication_data
                .master_password_authentication_hash
                .to_string(),
        ),
        master_key_encrypted_user_key: Some(
            master_password_unlock_data
                .master_key_wrapped_user_key
                .to_string(),
        ),
        master_password_hint: hint,
        master_password_salt: Some(master_password_unlock_data.salt.clone()),
        contained_key_id: master_password_unlock_data
            .contained_key_id
            .as_ref()
            .map(|id| id.to_string()),
    })
}

fn make_upgrade_token_if_needed(
    current_user_key_id: SymmetricKeySlotId,
    new_user_key_id: SymmetricKeySlotId,
    creates_v2_upgrade_token: bool,
    ctx: &mut KeyStoreContext<KeySlotIds>,
) -> Result<Option<Box<V2UpgradeTokenRequestModel>>, ReencryptError> {
    if !creates_v2_upgrade_token {
        return Ok(None);
    }

    let token = V2UpgradeToken::create(current_user_key_id, new_user_key_id, ctx).map_err(|e| {
        error!("Failed to create V2 upgrade token: {e}");
        ReencryptError::UpgradeTokenCreation
    })?;
    info!("Upgrade token created for the key rotation");
    Ok(Some(Box::new(token.into())))
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitwarden_api_api::models::KdfType;
    use bitwarden_core::key_management::KeySlotIds;
    use bitwarden_crypto::{
        Kdf, KeyStore, PublicKeyEncryptionAlgorithm, SymmetricKeyAlgorithm, UnsignedSharedKey,
    };
    use uuid::Uuid;

    use super::*;
    use crate::key_rotation::partial_rotateable_keyset::PartialRotateableKeyset;

    fn create_test_kdf_pbkdf2() -> Kdf {
        Kdf::PBKDF2 {
            iterations: NonZeroU32::new(600000).expect("valid iterations"),
        }
    }

    fn create_test_kdf_argon2id() -> Kdf {
        Kdf::Argon2id {
            iterations: NonZeroU32::new(3).expect("valid iterations"),
            memory: NonZeroU32::new(64).expect("valid memory"),
            parallelism: NonZeroU32::new(4).expect("valid parallelism"),
        }
    }

    fn assert_symmetric_keys_equal(
        key_id_1: SymmetricKeySlotId,
        key_id_2: SymmetricKeySlotId,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) {
        #[allow(deprecated)]
        let key_1 = ctx
            .dangerous_get_symmetric_key(key_id_1)
            .expect("key 1 should exist");
        #[allow(deprecated)]
        let key_2 = ctx
            .dangerous_get_symmetric_key(key_id_2)
            .expect("key 2 should exist");
        assert_eq!(key_1, key_2, "symmetric keys should be equal");
    }

    fn empty_common_unlock_input() -> ReencryptCommonUnlockDataInput {
        ReencryptCommonUnlockDataInput {
            trusted_devices: vec![],
            webauthn_credentials: vec![],
            trusted_organization_keys: vec![],
            trusted_emergency_access_keys: vec![],
        }
    }

    fn request_model_to_token(request: V2UpgradeTokenRequestModel) -> V2UpgradeToken {
        V2UpgradeToken {
            wrapped_user_key_1: request
                .wrapped_user_key1
                .parse()
                .expect("wrapped_user_key1 should parse"),
            wrapped_user_key_2: request
                .wrapped_user_key2
                .parse()
                .expect("wrapped_user_key2 should parse"),
        }
    }

    #[test]
    fn test_to_authentication_and_unlock_data_pbkdf2() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let kdf = create_test_kdf_pbkdf2();
        let salt = "test@example.com";
        let password = "test_password";

        let user_key_id = ctx.generate_symmetric_key();
        let unlock_data = MasterPasswordUnlockData::derive(password, &kdf, salt, user_key_id, &ctx)
            .expect("derive should succeed");
        let auth_data = MasterPasswordAuthenticationData::derive(password, &kdf, salt)
            .expect("derive should succeed");

        let result = to_authentication_and_unlock_data(unlock_data, auth_data, None);
        assert!(result.is_ok());

        let model = result.expect("should be ok");
        assert_eq!(model.kdf_type, KdfType::PBKDF2_SHA256);
        assert_eq!(model.kdf_iterations, 600000);
        assert!(model.kdf_memory.is_none());
        assert!(model.kdf_parallelism.is_none());
        assert_eq!(model.email, Some(salt.to_string()));
        assert!(model.master_key_authentication_hash.is_some());
        assert!(model.master_key_encrypted_user_key.is_some());
        assert!(model.master_password_hint.is_none());

        // Verify the unlock data can decrypt the user key
        let master_password_unlock_data = MasterPasswordUnlockData {
            master_key_wrapped_user_key: model
                .master_key_encrypted_user_key
                .expect("should be present")
                .parse()
                .expect("should parse"),
            kdf: kdf.clone(),
            salt: salt.to_string(),
            contained_key_id: None,
        };
        let decrypted_user_key = master_password_unlock_data
            .unwrap_to_context(password, &mut ctx)
            .expect("unwrap should succeed");
        assert_symmetric_keys_equal(user_key_id, decrypted_user_key, &mut ctx);
    }

    #[test]
    fn test_to_authentication_and_unlock_data_argon2id() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let kdf = create_test_kdf_argon2id();
        let salt = "test@example.com";
        let password = "test_password";

        let user_key_id = ctx.generate_symmetric_key();
        let unlock_data = MasterPasswordUnlockData::derive(password, &kdf, salt, user_key_id, &ctx)
            .expect("derive should succeed");
        let auth_data = MasterPasswordAuthenticationData::derive(password, &kdf, salt)
            .expect("derive should succeed");

        let result = to_authentication_and_unlock_data(unlock_data, auth_data, None);
        assert!(result.is_ok());

        let model = result.expect("should be ok");
        assert_eq!(model.kdf_type, KdfType::Argon2id);
        assert_eq!(model.kdf_iterations, 3);
        assert_eq!(model.kdf_memory, Some(64));
        assert_eq!(model.kdf_parallelism, Some(4));
        assert_eq!(model.email, Some(salt.to_string()));
        assert!(model.master_key_authentication_hash.is_some());
        assert!(model.master_key_encrypted_user_key.is_some());

        // Verify the unlock data can decrypt the user key
        let master_password_unlock_data = MasterPasswordUnlockData {
            master_key_wrapped_user_key: model
                .master_key_encrypted_user_key
                .expect("should be present")
                .parse()
                .expect("should parse"),
            kdf: kdf.clone(),
            salt: salt.to_string(),
            contained_key_id: None,
        };
        let decrypted_user_key = master_password_unlock_data
            .unwrap_to_context(password, &mut ctx)
            .expect("unwrap should succeed");
        assert_symmetric_keys_equal(user_key_id, decrypted_user_key, &mut ctx);
    }

    #[test]
    fn test_reencrypt_unlock_device_key_data() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.generate_symmetric_key();
        let new_user_key_id = ctx.generate_symmetric_key();

        let (device_keyset, device_private_key) =
            PartialRotateableKeyset::make_test_keyset(current_user_key_id, &mut ctx);

        let result = reencrypt_common_unlock_data(
            ReencryptCommonUnlockDataInput {
                trusted_devices: vec![device_keyset],
                webauthn_credentials: vec![],
                trusted_organization_keys: vec![],
                trusted_emergency_access_keys: vec![],
            },
            current_user_key_id,
            new_user_key_id,
            false,
            &mut ctx,
        );

        let unlock_data = result.expect("should be ok");

        let device_unlock = unlock_data
            .device_key_unlock_data
            .as_ref()
            .expect("should be present")
            .first()
            .expect("should have at least one");
        let decrypted_user_key = device_unlock
            .encrypted_user_key
            .parse::<UnsignedSharedKey>()
            .expect("should parse")
            .decapsulate(device_private_key, &mut ctx)
            .expect("unwrap should succeed");
        assert_symmetric_keys_equal(new_user_key_id, decrypted_user_key, &mut ctx);
    }

    #[test]
    fn test_reencrypt_unlock_webauthn_prf_credential_data() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.generate_symmetric_key();
        let new_user_key_id = ctx.generate_symmetric_key();

        let (credential_keyset, credential_private_key) =
            PartialRotateableKeyset::make_test_keyset(current_user_key_id, &mut ctx);

        let result = reencrypt_common_unlock_data(
            ReencryptCommonUnlockDataInput {
                trusted_devices: vec![],
                webauthn_credentials: vec![credential_keyset],
                trusted_organization_keys: vec![],
                trusted_emergency_access_keys: vec![],
            },
            current_user_key_id,
            new_user_key_id,
            false,
            &mut ctx,
        );

        let unlock_data = result.expect("should be ok");

        // Ensure it decrypts to the correct key after rotation
        let credential_unlock = unlock_data
            .passkey_unlock_data
            .as_ref()
            .expect("should be present")
            .first()
            .expect("should have at least one");
        let decrypted_user_key = credential_unlock
            .encrypted_user_key
            .parse::<UnsignedSharedKey>()
            .expect("should parse")
            .decapsulate(credential_private_key, &mut ctx)
            .expect("unwrap should succeed");
        assert_symmetric_keys_equal(new_user_key_id, decrypted_user_key, &mut ctx);
    }

    #[test]
    fn test_reencrypt_unlock_emergency_access_data() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.generate_symmetric_key();
        let new_user_key_id = ctx.generate_symmetric_key();

        let organization_private_key =
            ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let emergency_access = V1EmergencyAccessMembership::for_test(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "Test User",
            ctx.get_public_key(organization_private_key)
                .expect("key exists"),
        );

        let result = reencrypt_common_unlock_data(
            ReencryptCommonUnlockDataInput {
                trusted_devices: vec![],
                webauthn_credentials: vec![],
                trusted_organization_keys: vec![],
                trusted_emergency_access_keys: vec![emergency_access],
            },
            current_user_key_id,
            new_user_key_id,
            false,
            &mut ctx,
        );

        let unlock_data = result.expect("should be ok");

        // Ensure it decrypts to the correct key after rotation
        let emergency_access_unlock = unlock_data
            .emergency_access_unlock_data
            .as_ref()
            .expect("should be present")
            .first()
            .expect("should have at least one");
        let decrypted_user_key = emergency_access_unlock
            .key_encrypted
            .as_ref()
            .map(|k| k.parse::<UnsignedSharedKey>())
            .expect("should be present")
            .expect("should parse")
            .decapsulate(organization_private_key, &mut ctx)
            .expect("unwrap should succeed");
        assert_symmetric_keys_equal(new_user_key_id, decrypted_user_key, &mut ctx);
    }

    #[test]
    fn test_reencrypt_unlock_organization_membership_data() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.generate_symmetric_key();
        let new_user_key_id = ctx.generate_symmetric_key();

        let org_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let org_membership = V1OrganizationMembership::for_test(
            Uuid::new_v4(),
            "Test Org",
            ctx.get_public_key(org_key).expect("key exists"),
        );

        let result = reencrypt_common_unlock_data(
            ReencryptCommonUnlockDataInput {
                trusted_devices: vec![],
                webauthn_credentials: vec![],
                trusted_organization_keys: vec![org_membership],
                trusted_emergency_access_keys: vec![],
            },
            current_user_key_id,
            new_user_key_id,
            false,
            &mut ctx,
        );

        let unlock_data = result.expect("should be ok");

        let org_membership_unlock = unlock_data
            .organization_account_recovery_unlock_data
            .as_ref()
            .expect("should be present")
            .first()
            .expect("should have at least one");
        let decrypted_user_key = org_membership_unlock
            .reset_password_key
            .as_ref()
            .map(|k| k.parse::<UnsignedSharedKey>())
            .expect("should be present")
            .expect("should parse")
            .decapsulate(org_key, &mut ctx)
            .expect("unwrap should succeed");
        assert_symmetric_keys_equal(new_user_key_id, decrypted_user_key, &mut ctx);
    }

    #[test]
    fn test_reencrypt_unlock_organization_membership_data_with_upgrade_token_sends_no_key() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let org_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let organization_id = Uuid::new_v4();
        let org_membership = V1OrganizationMembership::for_test(
            organization_id,
            "Test Org",
            ctx.get_public_key(org_key).expect("key exists"),
        );

        let result = reencrypt_common_unlock_data(
            ReencryptCommonUnlockDataInput {
                trusted_devices: vec![],
                webauthn_credentials: vec![],
                trusted_organization_keys: vec![org_membership],
                trusted_emergency_access_keys: vec![],
            },
            current_user_key_id,
            new_user_key_id,
            true,
            &mut ctx,
        );

        let unlock_data = result.expect("should be ok");

        let org_membership_unlock = unlock_data
            .organization_account_recovery_unlock_data
            .as_ref()
            .expect("should be present");
        assert_eq!(org_membership_unlock.len(), 1);
        assert_eq!(org_membership_unlock[0].organization_id, organization_id);
        assert!(
            org_membership_unlock[0].reset_password_key.is_none(),
            "account recovery is left for organization admins to update"
        );
    }

    #[test]
    fn test_reencrypt_common_unlock_data_v1_to_v2_creates_upgrade_token() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let result = reencrypt_common_unlock_data(
            empty_common_unlock_input(),
            current_user_key_id,
            new_user_key_id,
            true,
            &mut ctx,
        );

        let unlock_data = result.expect("should be ok");
        let token_request = *unlock_data
            .v2_upgrade_token
            .expect("v2_upgrade_token should be populated for V1 -> V2 rotation");
        let token = request_model_to_token(token_request);

        let unwrapped_v2_id = token
            .unwrap_v2(current_user_key_id, &mut ctx)
            .expect("unwrap_v2 should succeed");
        assert_symmetric_keys_equal(new_user_key_id, unwrapped_v2_id, &mut ctx);

        let unwrapped_v1_id = token
            .unwrap_v1(new_user_key_id, &mut ctx)
            .expect("unwrap_v1 should succeed");
        assert_symmetric_keys_equal(current_user_key_id, unwrapped_v1_id, &mut ctx);
    }

    #[test]
    fn test_reencrypt_common_unlock_data_without_upgrade_token_returns_none() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let result = reencrypt_common_unlock_data(
            empty_common_unlock_input(),
            current_user_key_id,
            new_user_key_id,
            false,
            &mut ctx,
        );

        let unlock_data = result.expect("should be ok");
        assert!(unlock_data.v2_upgrade_token.is_none());
    }

    fn make_valid_public_key_b64() -> String {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let key_id = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        ctx.get_public_key(key_id)
            .expect("public key exists")
            .to_string()
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_uses_name_when_present() {
        let id = Uuid::new_v4();
        let grantee_id = Uuid::new_v4();
        let model = EmergencyAccessKeyDataResponseModel {
            id: Some(id),
            grantee_id: Some(grantee_id),
            grantee_name: Some("Alice".to_string()),
            grantee_email: Some("alice@example.com".to_string()),
            public_key: Some(make_valid_public_key_b64()),
            ..Default::default()
        };

        let membership = V1EmergencyAccessMembership::try_from(model).expect("should be ok");
        assert_eq!(membership.id, id);
        assert_eq!(membership.grantee_id, grantee_id);
        assert_eq!(membership.name, "Alice");
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_falls_back_to_email_when_name_missing() {
        let model = EmergencyAccessKeyDataResponseModel {
            id: Some(Uuid::new_v4()),
            grantee_id: Some(Uuid::new_v4()),
            grantee_name: None,
            grantee_email: Some("alice@example.com".to_string()),
            public_key: Some(make_valid_public_key_b64()),
            ..Default::default()
        };

        let membership = V1EmergencyAccessMembership::try_from(model).expect("should be ok");
        assert_eq!(membership.name, "alice@example.com");
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_falls_back_to_unknown_when_name_and_email_missing()
     {
        let model = EmergencyAccessKeyDataResponseModel {
            id: Some(Uuid::new_v4()),
            grantee_id: Some(Uuid::new_v4()),
            grantee_name: None,
            grantee_email: None,
            public_key: Some(make_valid_public_key_b64()),
            ..Default::default()
        };

        let membership = V1EmergencyAccessMembership::try_from(model).expect("should be ok");
        assert_eq!(membership.name, "Unknown");
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_missing_id_returns_error() {
        let model = EmergencyAccessKeyDataResponseModel {
            id: None,
            grantee_id: Some(Uuid::new_v4()),
            grantee_name: Some("Alice".to_string()),
            grantee_email: None,
            public_key: Some(make_valid_public_key_b64()),
            ..Default::default()
        };

        let Err(err) = V1EmergencyAccessMembership::try_from(model) else {
            panic!("expected error")
        };
        assert!(matches!(err, KeyRotationDataParseError::MissingField(_)));
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_missing_grantee_id_returns_error() {
        let model = EmergencyAccessKeyDataResponseModel {
            id: Some(Uuid::new_v4()),
            grantee_id: None,
            grantee_name: Some("Alice".to_string()),
            grantee_email: None,
            public_key: Some(make_valid_public_key_b64()),
            ..Default::default()
        };

        let Err(err) = V1EmergencyAccessMembership::try_from(model) else {
            panic!("expected error")
        };
        assert!(matches!(err, KeyRotationDataParseError::MissingField(_)));
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_missing_public_key_returns_error() {
        let model = EmergencyAccessKeyDataResponseModel {
            id: Some(Uuid::new_v4()),
            grantee_id: Some(Uuid::new_v4()),
            grantee_name: Some("Alice".to_string()),
            grantee_email: None,
            public_key: None,
            ..Default::default()
        };

        let Err(err) = V1EmergencyAccessMembership::try_from(model) else {
            panic!("expected error")
        };
        assert!(matches!(err, KeyRotationDataParseError::MissingField(_)));
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_invalid_b64_public_key_returns_error() {
        let model = EmergencyAccessKeyDataResponseModel {
            id: Some(Uuid::new_v4()),
            grantee_id: Some(Uuid::new_v4()),
            grantee_name: Some("Alice".to_string()),
            grantee_email: None,
            public_key: Some("not valid base64 !!!".to_string()),
            ..Default::default()
        };

        let Err(err) = V1EmergencyAccessMembership::try_from(model) else {
            panic!("expected error")
        };
        assert!(matches!(err, KeyRotationDataParseError::B64(_)));
    }

    #[test]
    fn test_v1_emergency_access_membership_try_from_invalid_spki_public_key_returns_error() {
        let model = EmergencyAccessKeyDataResponseModel {
            id: Some(Uuid::new_v4()),
            grantee_id: Some(Uuid::new_v4()),
            grantee_name: Some("Alice".to_string()),
            grantee_email: None,
            public_key: Some(B64::from(b"not-a-real-public-key".as_slice()).to_string()),
            ..Default::default()
        };

        let Err(err) = V1EmergencyAccessMembership::try_from(model) else {
            panic!("expected error")
        };
        assert!(matches!(err, KeyRotationDataParseError::Crypto(_)));
    }

    #[test]
    fn test_reencrypt_master_password_change_unlock_data_never_returns_upgrade_token() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        let current_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let input = ReencryptMasterPasswordChangeAndUnlockInput {
            password: "test_password".to_string(),
            hint: None,
            kdf: create_test_kdf_pbkdf2(),
            salt: "test@example.com".to_string(),
            common_unlock_data: empty_common_unlock_input(),
        };

        let unlock_data = reencrypt_master_password_change_unlock_data(
            input,
            current_user_key_id,
            new_user_key_id,
            &mut ctx,
        )
        .expect("should be ok");

        assert!(
            unlock_data.v2_upgrade_token.is_none(),
            "master password change rotation must never include a v2 upgrade token"
        );
    }
}
