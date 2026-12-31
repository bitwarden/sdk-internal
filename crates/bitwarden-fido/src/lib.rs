#![doc = include_str!("../README.md")]

use std::borrow::Cow;

use bitwarden_encoding::{B64Url, NotB64UrlEncodedError};
use bitwarden_vault::{
    CipherView, Fido2CredentialFullView, Fido2CredentialNewView, Fido2CredentialView,
};
use crypto::{CoseKeyToPkcs8Error, PrivateKeyFromSecretKeyError};
use passkey::{
    authenticator::PasskeyAccessor,
    crypto::CoseKey,
    types::{CredentialExtensions, Passkey, ctap2::Aaguid},
};

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();
#[cfg(feature = "uniffi")]
mod uniffi_support;

mod authenticator;
mod client;
mod client_fido;
mod crypto;
mod device_auth_key;
mod traits;
mod types;
pub use authenticator::{
    CredentialsForAutofillError, Fido2Authenticator, GetAssertionError, MakeCredentialError,
    SilentlyDiscoverCredentialsError,
};
pub use client::{Fido2Client, Fido2ClientError};
pub use client_fido::{ClientFido2, ClientFido2Ext, GetFido2AutofillCredentialsError};
pub use crypto::{Curve, PasskeyAlgorithm};
pub use device_auth_key::{
    DeviceAuthKeyAuthenticator, DeviceAuthKeyError, DeviceAuthKeyGetAssertionResult,
    DeviceAuthKeyMetadata, DeviceAuthKeyRecord, DeviceAuthKeyStore,
};
pub use passkey::authenticator::UiHint;
use thiserror::Error;
pub use traits::{
    CheckUserOptions, CheckUserResult, Fido2CallbackError, Fido2CredentialStore,
    Fido2UserInterface, Verification,
};
pub use types::{
    AuthenticatorAssertionResponse, AuthenticatorAttestationResponse, ClientData,
    Fido2CredentialAutofillView, Fido2CredentialAutofillViewError, GetAssertionExtensionsInput,
    GetAssertionExtensionsOutput, GetAssertionPrfInput, GetAssertionPrfOutput, GetAssertionRequest,
    GetAssertionResult, MakeCredentialExtensionsInput, MakeCredentialExtensionsOutput,
    MakeCredentialPrfInput, MakeCredentialPrfOutput, MakeCredentialRequest, MakeCredentialResult,
    Options, Origin, PrfInputValues, PrfOutputValues,
    PublicKeyCredentialAuthenticatorAssertionResponse,
    PublicKeyCredentialAuthenticatorAttestationResponse, PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity, UnverifiedAssetLink,
};

use self::crypto::{algorithm_for_cose_key, cose_key_to_pkcs8, pkcs8_to_cose_key};

// This is the AAGUID for the Bitwarden Passkey provider (d548826e-79b4-db40-a3d8-11116f7e8349)
// It is used for the Relaying Parties to identify the authenticator during registration
const AAGUID: Aaguid = Aaguid([
    0xd5, 0x48, 0x82, 0x6e, 0x79, 0xb4, 0xdb, 0x40, 0xa3, 0xd8, 0x11, 0x11, 0x6f, 0x7e, 0x83, 0x49,
]);

#[allow(dead_code, missing_docs)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct SelectedCredential {
    cipher: CipherView,
    credential: Fido2CredentialView,
}

/// The passkey item handed to passkey-rs: one FIDO2 credential and the cipher it belongs to.
///
/// passkey-rs reads credentials through [PasskeyAccessor], which returns references, so the
/// encoded fields of the stored credential are parsed once, up front. Keeping the cipher alongside
/// lets the UI hints refer to it, and lets an updated credential be written back into it.
#[derive(Clone)]
pub(crate) struct CipherViewContainer {
    cipher: CipherView,
    credential: Fido2CredentialView,
    credential_id: Vec<u8>,
    user_handle: Option<Vec<u8>>,
    key: CoseKey,
    counter: Option<u32>,
}

impl CipherViewContainer {
    /// Builds the passkey item for the cipher's current credential (index 0).
    fn new(cipher: CipherView) -> Result<Self, Fido2Error> {
        let credential = cipher
            .get_fido2_credentials()
            .into_iter()
            .next()
            .ok_or(Fido2Error::NoFido2CredentialsFound)?;
        Self::from_credential(cipher, credential)
    }

    fn from_credential(
        cipher: CipherView,
        credential: Fido2CredentialView,
    ) -> Result<Self, Fido2Error> {
        let counter: u32 = credential
            .counter
            .parse()
            .map_err(|_| Fido2Error::InvalidCounter)?;
        let key_value = B64Url::try_from(credential.key_value.as_str())?;
        let user_handle = credential
            .user_handle
            .as_deref()
            .map(B64Url::try_from)
            .transpose()?
            .map(B64Url::into_bytes);

        Ok(Self {
            credential_id: string_to_guid_bytes(&credential.credential_id)?,
            user_handle,
            key: pkcs8_to_cose_key(key_value.as_bytes())?,
            counter: (counter != 0).then_some(counter),
            cipher,
            credential,
        })
    }
}

impl PasskeyAccessor for CipherViewContainer {
    fn key(&self) -> Cow<'_, CoseKey> {
        Cow::Borrowed(&self.key)
    }

    fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    fn rp_id(&self) -> &str {
        &self.credential.rp_id
    }

    fn user_handle(&self) -> Option<&[u8]> {
        self.user_handle.as_deref()
    }

    fn username(&self) -> Option<&str> {
        self.credential.user_name.as_deref()
    }

    fn user_display_name(&self) -> Option<&str> {
        self.credential.user_display_name.as_deref()
    }

    fn counter(&self) -> Option<u32> {
        self.counter
    }

    fn set_counter(&mut self, counter: u32) {
        self.counter = Some(counter);
        self.credential.counter = counter.to_string();
    }

    fn extensions(&self) -> Cow<'_, CredentialExtensions> {
        Cow::Owned(CredentialExtensions { hmac_secret: None })
    }
}

// passkey-client's `Client::new` still requires this conversion, although nothing calls it.
impl TryFrom<CipherViewContainer> for Passkey {
    type Error = Fido2Error;

    fn try_from(value: CipherViewContainer) -> Result<Self, Self::Error> {
        Ok(Passkey {
            key: value.key,
            credential_id: value.credential_id.into(),
            rp_id: value.credential.rp_id,
            user_handle: value.user_handle.map(Into::into),
            username: value.credential.user_name,
            user_display_name: value.credential.user_display_name,
            counter: value.counter,
            extensions: CredentialExtensions { hmac_secret: None },
        })
    }
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
pub enum Fido2Error {
    #[error(transparent)]
    Decode(#[from] NotB64UrlEncodedError),

    #[error(transparent)]
    UnknownEnum(#[from] UnknownEnumError),

    #[error(transparent)]
    InvalidGuid(#[from] InvalidGuidError),

    #[error(transparent)]
    PrivateKeyFromSecretKey(#[from] PrivateKeyFromSecretKeyError),

    #[error("No Fido2 credentials found")]
    NoFido2CredentialsFound,

    #[error("Invalid counter")]
    InvalidCounter,
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
pub enum FillCredentialError {
    #[error(transparent)]
    InvalidInputLength(#[from] InvalidInputLengthError),
    #[error(transparent)]
    CoseKeyToPkcs8(#[from] CoseKeyToPkcs8Error),
    #[error("Unsupported passkey key type")]
    UnsupportedKey,
}

pub(crate) fn try_from_credential_new_view(
    user: &passkey::types::ctap2::make_credential::PublicKeyCredentialUserEntity,
    rp: &passkey::types::ctap2::make_credential::PublicKeyCredentialRpEntity,
    algorithm: PasskeyAlgorithm,
) -> Result<Fido2CredentialNewView, InvalidInputLengthError> {
    let cred_id: Vec<u8> = vec![0; 16];
    let user_handle = B64Url::from(user.id.to_vec()).to_string();

    Ok(Fido2CredentialNewView {
        // TODO: Why do we have a credential id here?
        credential_id: guid_bytes_to_string(&cred_id)?,
        key_type: "public-key".to_owned(),
        key_algorithm: algorithm.key_algorithm().to_owned(),
        key_curve: algorithm.key_curve().to_owned(),
        rp_id: rp.id.clone(),
        rp_name: rp.name.clone(),
        user_handle: Some(user_handle),

        counter: 0.to_string(),
        user_name: user.name.clone(),
        user_display_name: user.display_name.clone(),
        creation_date: chrono::offset::Utc::now(),
    })
}

pub(crate) fn try_from_credential_full(
    value: Passkey,
    user: passkey::types::ctap2::make_credential::PublicKeyCredentialUserEntity,
    rp: passkey::types::ctap2::make_credential::PublicKeyCredentialRpEntity,
    options: passkey::types::ctap2::make_credential::Options,
) -> Result<Fido2CredentialFullView, FillCredentialError> {
    let cred_id: Vec<u8> = value.credential_id.into();
    let alg = algorithm_for_cose_key(&value.key).ok_or(FillCredentialError::UnsupportedKey)?;
    let key_value = B64Url::from(cose_key_to_pkcs8(&value.key)?).to_string();
    let user_handle = B64Url::from(user.id.to_vec()).to_string();

    Ok(Fido2CredentialFullView {
        credential_id: guid_bytes_to_string(&cred_id)?,
        key_type: "public-key".to_owned(),
        key_algorithm: alg.key_algorithm().to_owned(),
        key_curve: alg.key_curve().to_owned(),
        key_value,
        rp_id: value.rp_id,
        rp_name: rp.name,
        user_handle: Some(user_handle),

        counter: value.counter.unwrap_or(0).to_string(),
        user_name: user.name,
        user_display_name: user.display_name,
        discoverable: options.rk.to_string(),
        creation_date: chrono::offset::Utc::now(),
    })
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
#[error("Input should be a 16 byte array")]
pub struct InvalidInputLengthError;

#[allow(missing_docs)]
pub fn guid_bytes_to_string(source: &[u8]) -> Result<String, InvalidInputLengthError> {
    if source.len() != 16 {
        return Err(InvalidInputLengthError);
    }
    Ok(uuid::Uuid::from_bytes(source.try_into().expect("Invalid length")).to_string())
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
#[error("Invalid GUID")]
pub struct InvalidGuidError;

#[allow(missing_docs)]
pub fn string_to_guid_bytes(source: &str) -> Result<Vec<u8>, InvalidGuidError> {
    if source.starts_with("b64.") {
        let bytes =
            B64Url::try_from(source.trim_start_matches("b64.")).map_err(|_| InvalidGuidError)?;
        Ok(bytes.as_bytes().to_vec())
    } else {
        let Ok(uuid) = uuid::Uuid::try_parse(source) else {
            return Err(InvalidGuidError);
        };
        Ok(uuid.as_bytes().to_vec())
    }
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
#[error("Unknown enum value")]
pub struct UnknownEnumError;

// Some utilities to convert back and forth between enums and strings
fn get_enum_from_string_name<T: serde::de::DeserializeOwned>(
    s: &str,
) -> Result<T, UnknownEnumError> {
    let serialized = format!(r#""{s}""#);
    let deserialized: T = serde_json::from_str(&serialized).map_err(|_| UnknownEnumError)?;
    Ok(deserialized)
}

fn get_string_name_from_enum(s: impl serde::Serialize) -> Result<String, serde_json::Error> {
    let serialized = serde_json::to_string(&s)?;
    let deserialized: String = serde_json::from_str(&serialized)?;
    Ok(deserialized)
}

#[cfg(test)]
mod tests {
    use passkey::types::webauthn::AuthenticatorAttachment;

    use super::{get_enum_from_string_name, get_string_name_from_enum};

    #[test]
    fn test_enum_string_conversion_works_as_expected() {
        assert_eq!(
            get_string_name_from_enum(AuthenticatorAttachment::CrossPlatform).unwrap(),
            "cross-platform"
        );

        assert_eq!(
            get_enum_from_string_name::<AuthenticatorAttachment>("cross-platform").unwrap(),
            AuthenticatorAttachment::CrossPlatform
        );
    }

    #[test]
    fn string_to_guid_with_uuid_works() {
        let uuid = "d548826e-79b4-db40-a3d8-11116f7e8349";
        let bytes = super::string_to_guid_bytes(uuid).unwrap();
        assert_eq!(
            bytes,
            vec![
                213, 72, 130, 110, 121, 180, 219, 64, 163, 216, 17, 17, 111, 126, 131, 73
            ]
        );
    }

    #[test]
    fn string_to_guid_with_b64_works() {
        let b64 = "b64.1UiCbnm020Cj2BERb36DSQ";
        let bytes = super::string_to_guid_bytes(b64).unwrap();
        assert_eq!(
            bytes,
            vec![
                213, 72, 130, 110, 121, 180, 219, 64, 163, 216, 17, 17, 111, 126, 131, 73
            ]
        );
    }
}
