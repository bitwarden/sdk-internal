use std::{fmt, str::FromStr};

use bitwarden_crypto::{
    BitwardenLegacyKeyBytes, KeyConnectorKey, KeySlotIds, KeyStoreContext,
    generate_versioned_sealable,
    safe::{
        DataEnvelope, DataEnvelopeNamespace, SealableData, SealableVersionedData,
        SymmetricKeyEnvelope, SymmetricKeyEnvelopeNamespace,
    },
};
use bitwarden_sensitive_value::MasterPassword;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;
use tracing::warn;

/// The settings of a user's account on one device.
#[derive(Debug, Default, PartialEq)]
pub struct LocalAccountSettings {
    /// The master password of the last unlock with the master password on this device.
    pub master_password: Option<MasterPassword>,
    /// The Key Connector key of the last unlock with Key Connector on this device.
    pub key_connector_key: Option<KeyConnectorKey>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct LocalAccountSettingsV1 {
    master_password: Option<MasterPassword>,
    key_connector_key: Option<BitwardenLegacyKeyBytes>,
}
impl SealableData for LocalAccountSettingsV1 {}

generate_versioned_sealable!(
    VersionedLocalAccountSettings,
    DataEnvelopeNamespace::LocalAccountSettings,
    [
        LocalAccountSettingsV1 => "1",
    ]
);

/// The [`LocalAccountSettings`], sealed with a wrapping key.
///
/// Crosses the bindings and serializes as one string.
#[derive(Clone, Debug)]
pub struct SealedLocalAccountSettings {
    sealed_settings: DataEnvelope,
    wrapping_key_sealed_settings_cek: SymmetricKeyEnvelope,
}

/// The string is not the string form of [`SealedLocalAccountSettings`].
#[derive(Debug, Error)]
#[error("The sealed local account settings are malformed")]
pub struct MalformedSealedLocalAccountSettingsError;

impl fmt::Display for SealedLocalAccountSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}|{}",
            self.sealed_settings,
            String::from(self.wrapping_key_sealed_settings_cek.clone())
        )
    }
}

impl FromStr for SealedLocalAccountSettings {
    type Err = MalformedSealedLocalAccountSettingsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (sealed_settings, wrapping_key_sealed_settings_cek) = s
            .split_once('|')
            .ok_or(MalformedSealedLocalAccountSettingsError)?;
        Ok(Self {
            sealed_settings: sealed_settings
                .parse()
                .map_err(|_| MalformedSealedLocalAccountSettingsError)?,
            wrapping_key_sealed_settings_cek: wrapping_key_sealed_settings_cek
                .parse()
                .map_err(|_| MalformedSealedLocalAccountSettingsError)?,
        })
    }
}

impl Serialize for SealedLocalAccountSettings {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SealedLocalAccountSettings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

bitwarden_ffi::impl_wire_string!(SealedLocalAccountSettings);

#[cfg(feature = "uniffi")]
uniffi::custom_type!(SealedLocalAccountSettings, String, {
    try_lift: |val| bitwarden_uniffi_error::convert_result(val.parse()),
    lower: |obj| obj.to_string(),
});

#[cfg(feature = "wasm")]
#[wasm_bindgen::prelude::wasm_bindgen(typescript_custom_section)]
const TS_CUSTOM_TYPES: &'static str = r#"
export type SealedLocalAccountSettings = Tagged<string, "SealedLocalAccountSettings">;
"#;

/// The [`LocalAccountSettings`] could not be sealed.
#[derive(Debug, Error)]
pub enum SealLocalAccountSettingsError {
    /// The settings could not be sealed in a [`DataEnvelope`].
    #[error("The local account settings could not be sealed")]
    Settings,
    /// The wrapping key is not in the key store context, or its type does not support sealing a
    /// key.
    #[error("The content-encryption key of the local account settings could not be sealed")]
    ContentEncryptionKey,
}

/// The [`SealedLocalAccountSettings`] could not be unsealed.
#[derive(Debug, Error)]
pub enum UnsealLocalAccountSettingsError {
    /// The settings were sealed with a different wrapping key, or the wrapping key is not in the
    /// key store context.
    #[error("The content-encryption key of the local account settings could not be unsealed")]
    ContentEncryptionKey,
    /// The content-encryption key does not open the [`DataEnvelope`] of the settings.
    #[error("The local account settings could not be unsealed")]
    Settings,
    /// The Key Connector key in the settings is not 32 bytes long.
    #[error("The Key Connector key in the local account settings could not be decoded")]
    KeyConnectorKey,
}

impl SealedLocalAccountSettings {
    /// Seals `settings` with a new content-encryption key, and seals the content-encryption key
    /// with `wrapping_key`.
    pub fn seal<Ids: KeySlotIds>(
        settings: LocalAccountSettings,
        wrapping_key: Ids::Symmetric,
        ctx: &mut KeyStoreContext<Ids>,
    ) -> Result<Self, SealLocalAccountSettingsError> {
        let versioned_settings: VersionedLocalAccountSettings = LocalAccountSettingsV1 {
            master_password: settings.master_password,
            key_connector_key: settings
                .key_connector_key
                .map(|key_connector_key| key_connector_key.to_encoded()),
        }
        .into();
        let (sealed_settings, settings_cek) = DataEnvelope::seal(versioned_settings, ctx)
            .map_err(|_| SealLocalAccountSettingsError::Settings)?;
        let wrapping_key_sealed_settings_cek = SymmetricKeyEnvelope::seal(
            settings_cek,
            wrapping_key,
            SymmetricKeyEnvelopeNamespace::LocalAccountSettings,
            ctx,
        )
        .map_err(|_| SealLocalAccountSettingsError::ContentEncryptionKey)?;

        Ok(Self {
            sealed_settings,
            wrapping_key_sealed_settings_cek,
        })
    }

    /// Unseals `sealed_settings` with `wrapping_key`, applies `update`, and seals the result with a
    /// new content-encryption key. Starts from the default settings if `sealed_settings` is `None`
    /// or does not unseal.
    pub fn reseal<Ids: KeySlotIds>(
        sealed_settings: Option<&Self>,
        update: impl FnOnce(&mut LocalAccountSettings),
        wrapping_key: Ids::Symmetric,
        ctx: &mut KeyStoreContext<Ids>,
    ) -> Result<Self, SealLocalAccountSettingsError> {
        let mut settings = sealed_settings
            .and_then(|sealed_settings| {
                sealed_settings
                    .unseal(wrapping_key, ctx)
                    .inspect_err(|error| {
                        warn!(%error, "Replaced the local account settings with the default settings");
                    })
                    .ok()
            })
            .unwrap_or_default();
        update(&mut settings);
        Self::seal(settings, wrapping_key, ctx)
    }

    /// Unseals the content-encryption key with `wrapping_key`, and the settings with the
    /// content-encryption key.
    pub fn unseal<Ids: KeySlotIds>(
        &self,
        wrapping_key: Ids::Symmetric,
        ctx: &mut KeyStoreContext<Ids>,
    ) -> Result<LocalAccountSettings, UnsealLocalAccountSettingsError> {
        let settings_cek = self
            .wrapping_key_sealed_settings_cek
            .unseal(
                wrapping_key,
                SymmetricKeyEnvelopeNamespace::LocalAccountSettings,
                ctx,
            )
            .map_err(|_| UnsealLocalAccountSettingsError::ContentEncryptionKey)?;
        let VersionedLocalAccountSettings::LocalAccountSettingsV1(settings) = self
            .sealed_settings
            .unseal(settings_cek, ctx)
            .map_err(|_| UnsealLocalAccountSettingsError::Settings)?;

        let key_connector_key = settings
            .key_connector_key
            .map(|key_connector_key| KeyConnectorKey::try_from(&key_connector_key))
            .transpose()
            .map_err(|_| UnsealLocalAccountSettingsError::KeyConnectorKey)?;

        Ok(LocalAccountSettings {
            master_password: settings.master_password,
            key_connector_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{
        KeyStore, SymmetricCryptoKey, SymmetricKeyAlgorithm, key_slot_ids, safe::KeyEncryptionKey,
    };
    use bitwarden_encoding::B64;

    use super::*;

    const TEST_VECTOR_AES256_CBC_HMAC_KEY: &str =
        "NrYTkMXFanjv1Ad+8oO8GjmmDKU/hweCSbBCEp3cE+7eltSDx/y4avPSuaAIcvJeSHzbDetLgdNQVRqfKuwcIQ==";
    const TEST_VECTOR_AES256_CBC_HMAC_SEALED: &str = "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUMBw8DtzzNReY6wl0ZVlapE6AAE4gQI6AAE4gAahBUyqKQPNEUcKnWEQJ0JYUK3Rk9Fh9czFuKHu6VoCCAQR2PG1LIbxG0NwMxnKEV969Oau83W07V+bIh6QQ6rQumNBCRB4gSyl+G98ay60QXTx6BIgxICMnqh349yAWLOH|g1g+pgE6AAERegMYZQRQDMiRNNd8ESH5P7uJYvVPjjoAARVcUMBw8DtzzNReY6wl0ZVlapE6AAE4gQM6AAE4gAOhBVDimCyPI8g1qhicPWPjTMR4WGD32XNEneB8h9XE4DUBJ9jSFUT2W0Td1ME+H+LHOwf13Gz9rsU/KfG+tHj2uPuLHAMZe8OVH/M1lhihRwJ7GJ3H7zG8FSmaYn3oRTg3dV9mctVBLZMcpFl0o2IDotrMEzw=";
    const TEST_VECTOR_XAES256_GCM_KEY: &str = "pQEEAlAHdPVKzs8+79VreUySrMnEAzoAARF5BIQDBAUGIFggU3VOxaFqVfWhd+WO7alI1M0gSPailu0bKtzeT+A/kPgB";
    const TEST_VECTOR_XAES256_GCM_SEALED: &str = "g1hHpQEDA3gjYXBwbGljYXRpb24veC5iaXR3YXJkZW4uY2Jvci1wYWRkZWQEUHaRt8WrRzKm6Xv+4MtlGzo6AAE4gQI6AAE4gAahBUwS71/j23E5ph2FNe5YUGyceKYhHhQ3wYgaLfTEXDjJv8aB0D2kIY/X0ueAHWsCIhcgUrxoUnmY6OylsLKvffSrHT1DuwsBD+JS2ldLpJvWw2tOjuDDjMVcIW9ILR6B|g1g+pgE6AAEReQMYZQRQB3T1Ss7PPu/Va3lMkqzJxDoAARVcUHaRt8WrRzKm6Xv+4MtlGzo6AAE4gQM6AAE4gAOhBVgYF9sAQ6CjjCsOp+Paf6ffOx7g9QTA9fJ4WE0ec616NghL79NWd/QJnRmHvpNhhDkdJrvvMZKYhfyuO9CV1jgyf0Xsnnvd4UwCo0FxIHLQNuX8IQAuXMdA/ZMFP7a7HttmdVt07jwohw==";

    key_slot_ids! {
        #[symmetric]
        pub enum TestSymmKey {
            LocalUserData,
            #[local]
            Local(LocalId),
        }

        #[private]
        pub enum TestPrivateKey {
            #[local]
            Local(LocalId),
        }

        #[signing]
        pub enum TestSigningKey {
            #[local]
            Local(LocalId),
        }

        pub TestIds => TestSymmKey, TestPrivateKey, TestSigningKey;
    }

    fn settings_with_master_password() -> LocalAccountSettings {
        LocalAccountSettings {
            master_password: Some(MasterPassword::from("master password")),
            key_connector_key: None,
        }
    }

    #[test]
    fn test_seal_then_unseal_with_each_local_user_data_key_algorithm_returns_the_settings() {
        for algorithm in [
            SymmetricKeyAlgorithm::Aes256CbcHmac,
            SymmetricKeyAlgorithm::XAes256Gcm,
        ] {
            let key_store = KeyStore::<TestIds>::default();
            let mut ctx = key_store.context_mut();
            let wrapping_key = ctx.add_local_symmetric_key(SymmetricCryptoKey::make(algorithm));
            let key_connector_key = KeyConnectorKey::make();
            let settings = || LocalAccountSettings {
                master_password: Some(MasterPassword::from("master password")),
                key_connector_key: Some(key_connector_key.clone()),
            };

            let sealed =
                SealedLocalAccountSettings::seal(settings(), wrapping_key, &mut ctx).unwrap();

            assert_eq!(sealed.unseal(wrapping_key, &mut ctx).unwrap(), settings());
        }
    }

    #[test]
    fn test_seal_without_the_wrapping_key_in_the_context_fails() {
        let key_store = KeyStore::<TestIds>::default();
        let mut ctx = key_store.context_mut();

        let result = SealedLocalAccountSettings::seal(
            settings_with_master_password(),
            TestSymmKey::LocalUserData,
            &mut ctx,
        );

        assert!(matches!(
            result,
            Err(SealLocalAccountSettingsError::ContentEncryptionKey)
        ));
    }

    #[test]
    fn test_unseal_with_another_wrapping_key_fails() {
        let key_store = KeyStore::<TestIds>::default();
        let mut ctx = key_store.context_mut();
        let wrapping_key = KeyEncryptionKey::make(&mut ctx);
        let other_wrapping_key = KeyEncryptionKey::make(&mut ctx);
        let sealed = SealedLocalAccountSettings::seal(
            settings_with_master_password(),
            wrapping_key,
            &mut ctx,
        )
        .unwrap();

        let result = sealed.unseal(other_wrapping_key, &mut ctx);

        assert!(matches!(
            result,
            Err(UnsealLocalAccountSettingsError::ContentEncryptionKey)
        ));
    }

    #[test]
    fn test_parse_and_unseal_test_vectors_returns_the_settings() {
        for (wrapping_key, sealed) in [
            (
                TEST_VECTOR_AES256_CBC_HMAC_KEY,
                TEST_VECTOR_AES256_CBC_HMAC_SEALED,
            ),
            (TEST_VECTOR_XAES256_GCM_KEY, TEST_VECTOR_XAES256_GCM_SEALED),
        ] {
            let key_store = KeyStore::<TestIds>::default();
            let mut ctx = key_store.context_mut();
            let wrapping_key = ctx.add_local_symmetric_key(
                SymmetricCryptoKey::try_from(B64::try_from(wrapping_key).unwrap()).unwrap(),
            );
            let sealed_settings: SealedLocalAccountSettings = sealed.parse().unwrap();

            assert_eq!(sealed_settings.to_string(), sealed);
            assert_eq!(
                sealed_settings.unseal(wrapping_key, &mut ctx).unwrap(),
                settings_with_master_password()
            );
        }
    }

    #[test]
    fn test_parse_malformed_string_fails() {
        let result = "not sealed settings".parse::<SealedLocalAccountSettings>();

        assert!(matches!(
            result,
            Err(MalformedSealedLocalAccountSettingsError)
        ));
    }

    #[test]
    fn test_reseal_applies_the_update_to_the_sealed_settings() {
        let key_store = KeyStore::<TestIds>::default();
        let mut ctx = key_store.context_mut();
        let wrapping_key = KeyEncryptionKey::make(&mut ctx);
        let sealed = SealedLocalAccountSettings::seal(
            settings_with_master_password(),
            wrapping_key,
            &mut ctx,
        )
        .unwrap();

        let resealed =
            SealedLocalAccountSettings::reseal(Some(&sealed), |_| {}, wrapping_key, &mut ctx)
                .unwrap();

        assert_eq!(
            resealed.unseal(wrapping_key, &mut ctx).unwrap(),
            settings_with_master_password()
        );
    }

    #[test]
    fn test_reseal_without_sealed_settings_applies_the_update_to_the_default_settings() {
        let key_store = KeyStore::<TestIds>::default();
        let mut ctx = key_store.context_mut();
        let wrapping_key = KeyEncryptionKey::make(&mut ctx);

        let resealed = SealedLocalAccountSettings::reseal(
            None,
            |settings| *settings = settings_with_master_password(),
            wrapping_key,
            &mut ctx,
        )
        .unwrap();

        assert_eq!(
            resealed.unseal(wrapping_key, &mut ctx).unwrap(),
            settings_with_master_password()
        );
    }

    #[test]
    fn test_reseal_with_settings_sealed_with_another_key_starts_from_the_default_settings() {
        let key_store = KeyStore::<TestIds>::default();
        let mut ctx = key_store.context_mut();
        let wrapping_key = KeyEncryptionKey::make(&mut ctx);
        let other_wrapping_key = KeyEncryptionKey::make(&mut ctx);
        let sealed = SealedLocalAccountSettings::seal(
            settings_with_master_password(),
            other_wrapping_key,
            &mut ctx,
        )
        .unwrap();

        let resealed =
            SealedLocalAccountSettings::reseal(Some(&sealed), |_| {}, wrapping_key, &mut ctx)
                .unwrap();

        assert_eq!(
            resealed.unseal(wrapping_key, &mut ctx).unwrap(),
            LocalAccountSettings::default()
        );
    }
}
