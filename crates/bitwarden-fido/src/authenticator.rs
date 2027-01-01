use std::sync::Mutex;

use bitwarden_core::Client;
use bitwarden_vault::{
    CipherError, CipherView, EncryptError, Fido2CredentialFullView, VaultClientExt,
};
use coset::iana;
use itertools::Itertools;
use passkey::{
    authenticator::{
        Authenticator, DiscoverabilitySupport, PasskeyAccessor, StoreInfo, UiHint, UserCheck,
    },
    types::{
        Passkey,
        ctap2::{self, Ctap2Error, StatusCode, VendorError},
        webauthn,
    },
};
use thiserror::Error;
use tracing::error;

use super::{
    AAGUID, CheckUserOptions, CipherViewContainer, Fido2CredentialStore, Fido2UserInterface,
    SelectedCredential, UnknownEnumError, try_from_credential_new_view, types::*,
};
use crate::{
    Fido2CallbackError, Fido2Error, FillCredentialError, InvalidGuidError,
    crypto::{BitwardenFidoCrypto, PasskeyAlgorithm},
    string_to_guid_bytes, try_from_credential_full,
};

#[derive(Debug, Error)]
pub enum GetSelectedCredentialError {
    #[error("No selected credential available")]
    NoSelectedCredential,
    #[error("No fido2 credentials found")]
    NoCredentialFound,
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum MakeCredentialError {
    #[error(transparent)]
    PublicKeyCredentialParameters(#[from] PublicKeyCredentialParametersError),
    #[error(transparent)]
    UnknownEnum(#[from] UnknownEnumError),
    #[error("Missing attested_credential_data")]
    MissingAttestedCredentialData,
    /// None of the requested algorithms are supported, or enabled for new passkeys.
    #[error("No supported algorithms")]
    NoSupportedAlgorithms,
    /// The vault holds a credential from the request's exclude list, and the user cancelled after
    /// being told about it, whether on that notice or after choosing to create a passkey anyway.
    ///
    /// Like CTAP's `CTAP2_ERR_CREDENTIAL_EXCLUDED`, this tells the relying party that the user
    /// already has a passkey for it, so it relies on the caller having asked for consent first. See
    /// [`Fido2Authenticator::make_credential`].
    #[error("A credential from the exclude list already exists")]
    CredentialExcluded,
    /// The user cancelled.
    #[error("The user cancelled the operation")]
    OperationCancelled,
    /// The user wasn't verified when that was required.
    #[error("The user denied the operation")]
    OperationDenied,
    /// The consumer needs to show a user interface to continue.
    #[error("The operation requires user interaction")]
    UserInterfaceRequired,
    /// Any other failure, with its cause.
    #[error("make_credential error: {0}")]
    Other(String),
}

impl MakeCredentialError {
    /// The error for a failed passkey-rs operation: the recorded callback failure that stopped it,
    /// if any, or else the status code. `excluded_credential_found` says whether the user was told
    /// about a credential from the exclude list during the operation.
    fn from_failure(
        failure: Option<CallbackFailure>,
        excluded_credential_found: bool,
        status: StatusCode,
    ) -> Self {
        match (failure, status) {
            (_, StatusCode::Known(Ctap2Error::UnsupportedAlgorithm)) => Self::NoSupportedAlgorithms,
            // If a credential was excluded, and the client cancels the request
            // (e.g., after attempting to overwrite the excluded credential
            // anyway) then the final error reported should be
            // CredentialExcluded, not OperationCancelled.
            (Some(CallbackFailure::Cancelled), _) if excluded_credential_found => {
                Self::CredentialExcluded
            }
            (Some(CallbackFailure::Cancelled), _) => Self::OperationCancelled,
            (Some(CallbackFailure::UserInterfaceRequired), _) => Self::UserInterfaceRequired,
            (Some(CallbackFailure::Other(reason)), _) => Self::Other(reason),
            (None, StatusCode::Known(Ctap2Error::OperationDenied)) => Self::OperationDenied,
            (None, status) => Self::Other(format!("{status:?}")),
        }
    }
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum GetAssertionError {
    #[error(transparent)]
    UnknownEnum(#[from] UnknownEnumError),
    #[error(transparent)]
    GetSelectedCredential(#[from] GetSelectedCredentialError),
    #[error(transparent)]
    InvalidGuid(#[from] InvalidGuidError),
    #[error("missing user")]
    MissingUser,
    /// The user cancelled.
    #[error("The user cancelled the operation")]
    OperationCancelled,
    /// The user wasn't verified when that was required.
    #[error("The user denied the operation")]
    OperationDenied,
    /// The consumer needs to show a user interface to continue.
    #[error("The operation requires user interaction")]
    UserInterfaceRequired,
    /// Any other failure, with its cause.
    #[error("get_assertion error: {0}")]
    Other(String),
}

impl GetAssertionError {
    /// The error for a failed passkey-rs operation: the recorded callback failure that stopped it,
    /// if any, or else the status code.
    fn from_failure(failure: Option<CallbackFailure>, status: StatusCode) -> Self {
        match (failure, status) {
            (Some(CallbackFailure::Cancelled), _) => Self::OperationCancelled,
            (Some(CallbackFailure::UserInterfaceRequired), _) => Self::UserInterfaceRequired,
            (Some(CallbackFailure::Other(reason)), _) => Self::Other(reason),
            (None, StatusCode::Known(Ctap2Error::OperationDenied)) => Self::OperationDenied,
            (None, status) => Self::Other(format!("{status:?}")),
        }
    }
}

/// Why one of the consumer's callbacks, or the SDK's work around it, failed. passkey-rs only passes
/// on a CTAP status code, so the authenticator records this to report the actual cause.
#[derive(Debug)]
pub(crate) enum CallbackFailure {
    /// The user cancelled.
    Cancelled,
    /// The consumer needs to show a user interface to continue.
    UserInterfaceRequired,
    /// Anything else, with its message.
    Other(String),
}

impl CallbackFailure {
    fn from_callback_error(error: &Fido2CallbackError) -> Self {
        match error {
            Fido2CallbackError::OperationCancelled => Self::Cancelled,
            Fido2CallbackError::UserInterfaceRequired => Self::UserInterfaceRequired,
            Fido2CallbackError::Unknown(_) => Self::Other(error.to_string()),
        }
    }
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum SilentlyDiscoverCredentialsError {
    #[error(transparent)]
    Cipher(#[from] CipherError),
    #[error(transparent)]
    InvalidGuid(#[from] InvalidGuidError),
    #[error(transparent)]
    Fido2Callback(#[from] Fido2CallbackError),
    #[error(transparent)]
    FromCipherView(#[from] Fido2CredentialAutofillViewError),
}

#[allow(missing_docs)]
#[derive(Debug, Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum CredentialsForAutofillError {
    #[error(transparent)]
    Cipher(#[from] CipherError),
    #[error(transparent)]
    InvalidGuid(#[from] InvalidGuidError),
    #[error(transparent)]
    Fido2Callback(#[from] Fido2CallbackError),
    #[error(transparent)]
    FromCipherView(#[from] Fido2CredentialAutofillViewError),
}

#[allow(missing_docs)]
pub struct Fido2Authenticator<'a> {
    pub client: &'a Client,
    pub user_interface: &'a dyn Fido2UserInterface,
    pub credential_store: &'a dyn Fido2CredentialStore,

    pub(crate) selected_cipher: Mutex<Option<CipherView>>,
    pub(crate) requested_uv: Mutex<Option<UV>>,
    /// The algorithm of the credential being created, shown to the user when picking the item to
    /// save it to.
    pub(crate) new_credential_algorithm: Mutex<Option<PasskeyAlgorithm>>,
    /// The first callback failure of the current operation, which is what stopped it.
    pub(crate) callback_failure: Mutex<Option<CallbackFailure>>,
    /// Whether the user was told about a credential from the exclude list during the current
    /// operation.
    pub(crate) excluded_credential_found: Mutex<bool>,
}

impl<'a> Fido2Authenticator<'a> {
    #[allow(missing_docs)]
    pub fn new(
        client: &'a Client,
        user_interface: &'a dyn Fido2UserInterface,
        credential_store: &'a dyn Fido2CredentialStore,
    ) -> Fido2Authenticator<'a> {
        Fido2Authenticator {
            client,
            user_interface,
            credential_store,
            selected_cipher: Mutex::new(None),
            requested_uv: Mutex::new(None),
            new_credential_algorithm: Mutex::new(None),
            callback_failure: Mutex::new(None),
            excluded_credential_found: Mutex::new(false),
        }
    }

    /// Creates a passkey, following CTAP's `authenticatorMakeCredential`.
    ///
    /// The caller must have asked the user for consent to create a passkey for the relying party
    /// before calling this. WebAuthn only lets the relying party learn that the user already has a
    /// passkey for it ([`MakeCredentialError::CredentialExcluded`]) after the user consented.
    pub async fn make_credential(
        &mut self,
        request: MakeCredentialRequest,
    ) -> Result<MakeCredentialResult, MakeCredentialError> {
        *self
            .callback_failure
            .get_mut()
            .expect("Mutex is not poisoned") = None;
        *self
            .excluded_credential_found
            .get_mut()
            .expect("Mutex is not poisoned") = false;
        // Insert the received UV to be able to return it later in check_user
        self.requested_uv
            .get_mut()
            .expect("Mutex is not poisoned")
            .replace(request.options.uv);

        // Skip parameters with an unknown type or algorithm, as WebAuthn
        // requires. passkey-rs only supports registered algorithms, so this
        // also drops custom algorithms.
        //
        // If none are left, the authenticator rejects the request as having no
        // supported algorithm.
        let pub_key_cred_params: Vec<_> = request
            .pub_key_cred_params
            .into_iter()
            .filter_map(|param| param.try_into().ok())
            .collect();

        let mut authenticator = self.get_authenticator(true).await;
        self.set_new_credential_algorithm(&authenticator, &pub_key_cred_params);

        let response = authenticator
            .make_credential(ctap2::make_credential::Request {
                client_data_hash: request.client_data_hash.into(),
                rp: passkey::types::ctap2::make_credential::PublicKeyCredentialRpEntity {
                    id: request.rp.id,
                    name: request.rp.name,
                },
                user: passkey::types::webauthn::PublicKeyCredentialUserEntity {
                    id: request.user.id.into(),
                    display_name: request.user.display_name,
                    name: request.user.name,
                },
                pub_key_cred_params,
                exclude_list: request
                    .exclude_list
                    .map(|x| x.into_iter().map(TryInto::try_into).collect())
                    .transpose()?,
                // TODO(PM-30510): Even though we forward the extensions to the
                // authenticator, they will not be processed until they are
                // enabled in the authenticator configuration.
                extensions: request
                    .extensions
                    .map(passkey::types::ctap2::make_credential::ExtensionInputs::from),
                options: passkey::types::ctap2::make_credential::Options {
                    rk: request.options.rk,
                    up: true,
                    uv: self.convert_requested_uv(request.options.uv),
                },
                pin_auth: None,
                pin_protocol: None,
            })
            .await;

        let failure = self.take_callback_failure();
        let excluded_credential_found = std::mem::take(
            self.excluded_credential_found
                .get_mut()
                .expect("Mutex is not poisoned"),
        );
        let response = response.map_err(|status| {
            MakeCredentialError::from_failure(failure, excluded_credential_found, status)
        })?;

        let attestation_object = response.as_webauthn_bytes().to_vec();
        let authenticator_data = response.auth_data.to_vec();
        let attested_credential_data = response
            .auth_data
            .attested_credential_data
            .ok_or(MakeCredentialError::MissingAttestedCredentialData)?;
        let credential_id = attested_credential_data.credential_id().to_vec();
        let extensions = response.unsigned_extension_outputs.into();

        Ok(MakeCredentialResult {
            authenticator_data,
            attestation_object,
            credential_id,
            extensions,
        })
    }

    #[allow(missing_docs)]
    pub async fn get_assertion(
        &mut self,
        request: GetAssertionRequest,
    ) -> Result<GetAssertionResult, GetAssertionError> {
        *self
            .callback_failure
            .get_mut()
            .expect("Mutex is not poisoned") = None;
        // Insert the received UV to be able to return it later in check_user
        self.requested_uv
            .get_mut()
            .expect("Mutex is not poisoned")
            .replace(request.options.uv);

        let mut authenticator = self.get_authenticator(false).await;

        let response = authenticator
            .get_assertion(ctap2::get_assertion::Request {
                rp_id: request.rp_id,
                client_data_hash: request.client_data_hash.into(),
                allow_list: request
                    .allow_list
                    .map(|l| {
                        l.into_iter()
                            .map(TryInto::try_into)
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .transpose()?,
                // TODO(PM-30510): Even though we forward the extensions to the
                // authenticator, they will not be processed until they are
                // enabled in the authenticator configuration.
                extensions: request
                    .extensions
                    .map(passkey::types::ctap2::get_assertion::ExtensionInputs::from),
                options: passkey::types::ctap2::get_assertion::Options {
                    up: true,
                    uv: self.convert_requested_uv(request.options.uv),
                },
                pin_auth: None,
                pin_protocol: None,
            })
            .await;

        let failure = self.take_callback_failure();
        let response =
            response.map_err(|status| GetAssertionError::from_failure(failure, status))?;

        let credential_id: Vec<u8> = response
            .credential
            .as_ref()
            .map(|c| c.id.to_vec())
            .ok_or(GetSelectedCredentialError::NoCredentialFound)?;
        let selected_credential = self.get_selected_credential(&credential_id)?;
        let authenticator_data = response.auth_data.to_vec();
        let extensions = response.unsigned_extension_outputs.into();

        Ok(GetAssertionResult {
            credential_id,
            authenticator_data,
            signature: response.signature.into(),
            user_handle: response
                .user
                .ok_or(GetAssertionError::MissingUser)?
                .id
                .into(),
            selected_credential,
            extensions,
        })
    }

    #[allow(missing_docs)]
    pub async fn silently_discover_credentials(
        &mut self,
        rp_id: String,
        user_handle: Option<Vec<u8>>,
    ) -> Result<Vec<Fido2CredentialAutofillView>, SilentlyDiscoverCredentialsError> {
        let result = self
            .credential_store
            .find_credentials(None, rp_id, user_handle)
            .await?;

        result
            .into_iter()
            .map(
                |cipher| -> Result<Vec<Fido2CredentialAutofillView>, SilentlyDiscoverCredentialsError> {
                    Ok(Fido2CredentialAutofillView::from_cipher_view(&cipher)?)
                },
            )
            .flatten_ok()
            .collect()
    }

    /// Returns all Fido2 credentials that can be used for autofill, in a view
    /// tailored for integration with OS autofill systems.
    pub async fn credentials_for_autofill(
        &mut self,
    ) -> Result<Vec<Fido2CredentialAutofillView>, CredentialsForAutofillError> {
        let all_credentials = self.credential_store.all_credentials().await?;

        all_credentials
            .into_iter()
            .map(
                |cipher| -> Result<Vec<Fido2CredentialAutofillView>, CredentialsForAutofillError> {
                    Ok(Fido2CredentialAutofillView::from_cipher_list_view(&cipher)?)
                },
            )
            .flatten_ok()
            .collect()
    }

    pub(super) async fn get_authenticator(
        &self,
        create_credential: bool,
    ) -> Authenticator<CredentialStoreImpl<'_>, UserValidationMethodImpl<'_>, BitwardenFidoCrypto>
    {
        let mut authenticator = Authenticator::new(
            AAGUID,
            CredentialStoreImpl {
                authenticator: self,
                create_credential,
            },
            UserValidationMethodImpl {
                authenticator: self,
            },
            BitwardenFidoCrypto,
        );

        // Creating ES384/ES512/ML-DSA passkeys is behind feature flags. Signing
        // with existing passkeys for those algorithms is not.
        if create_credential {
            let flags = self.client.flags().get().await;
            let mut algorithm_override = vec![iana::Algorithm::ES256];
            if flags.p384_passkeys {
                algorithm_override.push(iana::Algorithm::ES384);
            }
            if flags.p521_passkeys {
                algorithm_override.push(iana::Algorithm::ES512);
            }
            if flags.ml_dsa_passkeys {
                algorithm_override.extend([
                    iana::Algorithm::ML_DSA_44,
                    iana::Algorithm::ML_DSA_65,
                    iana::Algorithm::ML_DSA_87,
                ]);
            }
            authenticator
                .set_algorithms(&algorithm_override)
                .expect("the crypto backend supports ES256");
        }

        authenticator
    }

    /// Records why a callback failed. Only the first failure of an operation is kept: that's what
    /// stopped it.
    pub(super) fn record_callback_failure(&self, failure: CallbackFailure) {
        let mut slot = self.callback_failure.lock().expect("Mutex is not poisoned");
        if slot.is_none() {
            *slot = Some(failure);
        }
    }

    fn take_callback_failure(&mut self) -> Option<CallbackFailure> {
        self.callback_failure
            .get_mut()
            .expect("Mutex is not poisoned")
            .take()
    }

    /// Records the algorithm of the key the authenticator will create for `params`, so the new
    /// credential shown to the user carries it.
    pub(super) fn set_new_credential_algorithm(
        &self,
        authenticator: &Authenticator<
            CredentialStoreImpl<'_>,
            UserValidationMethodImpl<'_>,
            BitwardenFidoCrypto,
        >,
        params: &[webauthn::PublicKeyCredentialParameters],
    ) {
        let algorithm = authenticator
            .choose_algorithm(params)
            .ok()
            .and_then(PasskeyAlgorithm::from_cose_algorithm);
        *self
            .new_credential_algorithm
            .lock()
            .expect("Mutex is not poisoned") = algorithm;
    }

    fn convert_requested_uv(&self, uv: UV) -> bool {
        let verification_enabled = self.user_interface.is_verification_enabled();
        match (uv, verification_enabled) {
            (UV::Preferred, true) => true,
            (UV::Preferred, false) => false,
            (UV::Required, _) => true,
            (UV::Discouraged, _) => false,
        }
    }

    /// Returns the selected cipher together with its credential that has the given ID.
    pub(super) fn get_selected_credential(
        &self,
        credential_id: &[u8],
    ) -> Result<SelectedCredential, GetSelectedCredentialError> {
        let cipher = self
            .selected_cipher
            .lock()
            .expect("Mutex is not poisoned")
            .clone()
            .ok_or(GetSelectedCredentialError::NoSelectedCredential)?;

        let credential = cipher
            .get_fido2_credentials()
            .into_iter()
            .find(|c| string_to_guid_bytes(&c.credential_id).is_ok_and(|id| id == credential_id))
            .ok_or(GetSelectedCredentialError::NoCredentialFound)?;

        Ok(SelectedCredential { cipher, credential })
    }
}

pub(super) struct CredentialStoreImpl<'a> {
    authenticator: &'a Fido2Authenticator<'a>,
    create_credential: bool,
}
pub(super) struct UserValidationMethodImpl<'a> {
    authenticator: &'a Fido2Authenticator<'a>,
}

#[async_trait::async_trait]
impl passkey::authenticator::CredentialStore for CredentialStoreImpl<'_> {
    type PasskeyItem = CipherViewContainer;
    async fn find_credentials(
        &self,
        ids: Option<&[passkey::types::webauthn::PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        user_handle: Option<&[u8]>,
    ) -> Result<Vec<Self::PasskeyItem>, StatusCode> {
        #[derive(Debug, Error)]
        enum InnerError {
            #[error(transparent)]
            Fido2(#[from] Fido2Error),
            #[error(transparent)]
            Fido2Callback(#[from] Fido2CallbackError),
        }

        // This is just a wrapper around the actual implementation to allow for ? error handling
        async fn inner(
            this: &CredentialStoreImpl<'_>,
            ids: Option<&[passkey::types::webauthn::PublicKeyCredentialDescriptor]>,
            rp_id: &str,
            user_handle: Option<&[u8]>,
        ) -> Result<Vec<CipherViewContainer>, InnerError> {
            let ids: Option<Vec<Vec<u8>>> =
                ids.map(|ids| ids.iter().map(|id| id.id.clone().into()).collect());

            let ciphers = this
                .authenticator
                .credential_store
                .find_credentials(ids, rp_id.to_string(), user_handle.map(|h| h.to_vec()))
                .await?;

            // Remove any that don't have Fido2 credentials
            let creds: Vec<_> = ciphers
                .into_iter()
                .filter(|c| {
                    c.login
                        .as_ref()
                        .and_then(|l| l.fido2_credentials.as_ref())
                        .is_some()
                })
                .collect();

            // When using the credential for authentication we have to ask the user to pick one.
            if this.create_credential {
                // Skip credentials that can't be parsed rather than failing the whole lookup.
                Ok(creds
                    .into_iter()
                    .filter_map(|cipher| {
                        CipherViewContainer::new(cipher)
                            .inspect_err(|error| {
                                error!(%error, "Skipping a FIDO2 credential that can't be read.")
                            })
                            .ok()
                    })
                    .collect())
            } else {
                let picked = this
                    .authenticator
                    .user_interface
                    .pick_credential_for_authentication(creds)
                    .await?;

                // Store the selected credential for later use
                this.authenticator
                    .selected_cipher
                    .lock()
                    .expect("Mutex is not poisoned")
                    .replace(picked.clone());

                Ok(vec![CipherViewContainer::new(picked)?])
            }
        }

        inner(self, ids, rp_id, user_handle).await.map_err(|error| {
            error!(%error, "Error finding credentials.");
            self.authenticator.record_callback_failure(match &error {
                InnerError::Fido2Callback(error) => CallbackFailure::from_callback_error(error),
                error => CallbackFailure::Other(error.to_string()),
            });
            VendorError::try_from(0xF0)
                .expect("Valid vendor error code")
                .into()
        })
    }

    async fn save_credential(
        &mut self,
        cred: Passkey,
        user: passkey::types::ctap2::make_credential::PublicKeyCredentialUserEntity,
        rp: passkey::types::ctap2::make_credential::PublicKeyCredentialRpEntity,
        options: passkey::types::ctap2::make_credential::Options,
    ) -> Result<(), StatusCode> {
        #[derive(Debug, Error)]
        enum InnerError {
            #[error(transparent)]
            FillCredential(#[from] FillCredentialError),
            #[error(transparent)]
            Cipher(#[from] CipherError),
            #[error(transparent)]
            Encrypt(#[from] EncryptError),
            #[error(transparent)]
            Fido2Callback(#[from] Fido2CallbackError),

            #[error("No selected credential available")]
            NoSelectedCredential,
        }

        // This is just a wrapper around the actual implementation to allow for ? error handling
        async fn inner(
            this: &mut CredentialStoreImpl<'_>,
            cred: Passkey,
            user: passkey::types::ctap2::make_credential::PublicKeyCredentialUserEntity,
            rp: passkey::types::ctap2::make_credential::PublicKeyCredentialRpEntity,
            options: passkey::types::ctap2::make_credential::Options,
        ) -> Result<(), InnerError> {
            let cred = try_from_credential_full(cred, user, rp, options)?;

            // Get the previously selected cipher and add the new credential to it
            let mut selected: CipherView = this
                .authenticator
                .selected_cipher
                .lock()
                .expect("Mutex is not poisoned")
                .clone()
                .ok_or(InnerError::NoSelectedCredential)?;

            selected.set_new_fido2_credentials(vec![cred])?;

            // Store the updated credential for later use
            this.authenticator
                .selected_cipher
                .lock()
                .expect("Mutex is not poisoned")
                .replace(selected.clone());

            // Encrypt the updated cipher before sending it to the clients to be stored
            let encryption_context = this
                .authenticator
                .client
                .vault()
                .ciphers()
                .encrypt(selected)
                .await?;

            this.authenticator
                .credential_store
                .save_credential(encryption_context)
                .await?;

            Ok(())
        }

        inner(self, cred, user, rp, options).await.map_err(|error| {
            error!(%error, "Error saving credential.");
            self.authenticator.record_callback_failure(match &error {
                InnerError::Fido2Callback(error) => CallbackFailure::from_callback_error(error),
                error => CallbackFailure::Other(error.to_string()),
            });
            VendorError::try_from(0xF1)
                .expect("Valid vendor error code")
                .into()
        })
    }

    async fn update_credential(&mut self, item: &Self::PasskeyItem) -> Result<(), StatusCode> {
        #[derive(Debug, Error)]
        enum InnerError {
            #[error(transparent)]
            Cipher(#[from] CipherError),
            #[error(transparent)]
            Encrypt(#[from] EncryptError),
            #[error(transparent)]
            Fido2Callback(#[from] Fido2CallbackError),
            #[error(transparent)]
            GetSelectedCredential(#[from] GetSelectedCredentialError),
        }

        // This is just a wrapper around the actual implementation to allow for ? error handling
        async fn inner(
            this: &mut CredentialStoreImpl<'_>,
            item: &CipherViewContainer,
        ) -> Result<(), InnerError> {
            // Get the previously selected cipher. This fails if the credential being updated
            // isn't on it.
            let mut selected = this
                .authenticator
                .get_selected_credential(item.credential_id())?
                .cipher;

            // Replace only the updated credential, keeping any others on the cipher.
            let credentials = selected
                .get_fido2_credentials()
                .into_iter()
                .map(|credential| {
                    let is_updated = string_to_guid_bytes(&credential.credential_id)
                        .is_ok_and(|id| id == item.credential_id());
                    Fido2CredentialFullView::from(if is_updated {
                        item.credential.clone()
                    } else {
                        credential
                    })
                })
                .collect();
            selected.set_new_fido2_credentials(credentials)?;

            // Store the updated credential for later use
            this.authenticator
                .selected_cipher
                .lock()
                .expect("Mutex is not poisoned")
                .replace(selected.clone());

            // Encrypt the updated cipher before sending it to the clients to be stored
            let encryption_context = this
                .authenticator
                .client
                .vault()
                .ciphers()
                .encrypt(selected)
                .await?;

            this.authenticator
                .credential_store
                .save_credential(encryption_context)
                .await?;

            Ok(())
        }

        inner(self, item).await.map_err(|error| {
            error!(%error, "Error updating credential.");
            self.authenticator.record_callback_failure(match &error {
                InnerError::Fido2Callback(error) => CallbackFailure::from_callback_error(error),
                error => CallbackFailure::Other(error.to_string()),
            });
            VendorError::try_from(0xF2)
                .expect("Valid vendor error code")
                .into()
        })
    }

    async fn get_info(&self) -> StoreInfo {
        StoreInfo {
            discoverability: DiscoverabilitySupport::Full,
        }
    }
}

#[async_trait::async_trait]
impl passkey::authenticator::UserValidationMethod for UserValidationMethodImpl<'_> {
    type PasskeyItem = CipherViewContainer;

    async fn check_user<'a>(
        &self,
        hint: UiHint<'a, Self::PasskeyItem>,
        presence: bool,
        _verification: bool,
    ) -> Result<UserCheck, Ctap2Error> {
        let verification = self
            .authenticator
            .requested_uv
            .lock()
            .expect("Mutex is not poisoned")
            .ok_or(Ctap2Error::UserVerificationInvalid)?;

        let options = CheckUserOptions {
            require_presence: presence,
            require_verification: verification.into(),
        };

        if matches!(hint, UiHint::InformExcludedCredentialFound(_)) {
            *self
                .authenticator
                .excluded_credential_found
                .lock()
                .expect("Mutex is not poisoned") = true;
        }
        let result = match hint {
            UiHint::RequestNewCredential(user, rp) => {
                let algorithm = self
                    .authenticator
                    .new_credential_algorithm
                    .lock()
                    .expect("Mutex is not poisoned")
                    .ok_or(Ctap2Error::UnsupportedAlgorithm)?;
                let new_credential = try_from_credential_new_view(user, rp, algorithm)
                    .map_err(|_| Ctap2Error::InvalidCredential)?;

                let (cipher_view, user_check) = self
                    .authenticator
                    .user_interface
                    .check_user_and_pick_credential_for_creation(options, new_credential)
                    .await
                    .map_err(|error| {
                        error!(%error, "Error checking user for a new credential.");
                        self.authenticator
                            .record_callback_failure(CallbackFailure::from_callback_error(&error));
                        Ctap2Error::OperationDenied
                    })?;

                self.authenticator
                    .selected_cipher
                    .lock()
                    .expect("Mutex is not poisoned")
                    .replace(cipher_view);

                Ok(user_check)
            }
            _ => {
                self.authenticator
                    .user_interface
                    .check_user(options, map_ui_hint(hint))
                    .await
            }
        };

        let result = result.map_err(|error| {
            error!(%error, "Error checking user.");
            self.authenticator
                .record_callback_failure(CallbackFailure::from_callback_error(&error));
            Ctap2Error::UserVerificationInvalid
        })?;

        Ok(UserCheck {
            presence: result.user_present,
            verification: result.user_verified,
        })
    }

    fn is_presence_enabled(&self) -> bool {
        true
    }

    fn is_verification_enabled(&self) -> Option<bool> {
        Some(self.authenticator.user_interface.is_verification_enabled())
    }
}

fn map_ui_hint(hint: UiHint<'_, CipherViewContainer>) -> UiHint<'_, CipherView> {
    use UiHint::*;
    match hint {
        InformExcludedCredentialFound(c) => InformExcludedCredentialFound(&c.cipher),
        InformNoCredentialsFound => InformNoCredentialsFound,
        RequestNewCredential(u, r) => RequestNewCredential(u, r),
        RequestExistingCredential(c) => RequestExistingCredential(&c.cipher),
    }
}

#[cfg(test)]
mod flow_tests;

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use bitwarden_core::{Client, key_management::SymmetricKeySlotId};
    use bitwarden_crypto::SymmetricCryptoKey;
    use bitwarden_encoding::B64Url;
    use bitwarden_vault::{
        CipherListView, CipherRepromptType, CipherType, CipherView, EncryptionContext,
        Fido2CredentialNewView, Fido2CredentialView, LoginView,
    };
    use passkey::authenticator::UiHint;

    use super::Fido2Authenticator;
    use crate::{
        CheckUserOptions, CheckUserResult, Fido2CallbackError, Fido2CredentialStore,
        Fido2UserInterface, GetAssertionExtensionsInput, GetAssertionPrfInput, PrfInputValues,
        guid_bytes_to_string,
        types::{GetAssertionRequest, Options, UV},
    };

    struct MockUserInterface;

    #[async_trait]
    impl Fido2UserInterface for MockUserInterface {
        async fn check_user<'a>(
            &self,
            _options: CheckUserOptions,
            _hint: UiHint<'a, CipherView>,
        ) -> Result<CheckUserResult, Fido2CallbackError> {
            Ok(CheckUserResult {
                user_present: true,
                user_verified: true,
            })
        }

        async fn pick_credential_for_authentication(
            &self,
            available_credentials: Vec<CipherView>,
        ) -> Result<CipherView, Fido2CallbackError> {
            available_credentials
                .into_iter()
                .next()
                .ok_or(Fido2CallbackError::Unknown("no credentials".to_string()))
        }

        async fn check_user_and_pick_credential_for_creation(
            &self,
            _options: CheckUserOptions,
            _new_credential: Fido2CredentialNewView,
        ) -> Result<(CipherView, CheckUserResult), Fido2CallbackError> {
            unimplemented!("not needed for this test")
        }

        fn is_verification_enabled(&self) -> bool {
            true
        }
    }

    struct MockCredentialStore {
        cipher: CipherView,
    }

    #[async_trait]
    impl Fido2CredentialStore for MockCredentialStore {
        async fn find_credentials(
            &self,
            _ids: Option<Vec<Vec<u8>>>,
            _rp_id: String,
            _user_handle: Option<Vec<u8>>,
        ) -> Result<Vec<CipherView>, Fido2CallbackError> {
            Ok(vec![self.cipher.clone()])
        }

        async fn all_credentials(&self) -> Result<Vec<CipherListView>, Fido2CallbackError> {
            Ok(vec![])
        }

        async fn save_credential(
            &self,
            _cred: EncryptionContext,
        ) -> Result<(), Fido2CallbackError> {
            Ok(())
        }
    }

    static TEST_FIDO_CREDENTIAL_ID: &str = "a36f3d35-5dae-4d07-8b24-f89e11082090";
    static TEST_FIDO_RP_ID: &str = "example.com";
    static TEST_FIDO_USER_HANDLE: &str = "YWJjZA";
    // Hardcoded P-256 private key in PKCS8 DER format for testing
    static TEST_FIDO_P256_KEY: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0x06, 0x76, 0x5e, 0x85, 0xe0, 0x7f, 0xef, 0x43, 0xaa,
        0x17, 0xe0, 0x7a, 0xd7, 0x85, 0x63, 0x01, 0x80, 0x70, 0x8c, 0x6c, 0x61, 0x43, 0x7d, 0xc3,
        0xb1, 0xe6, 0xf9, 0x09, 0x24, 0xeb, 0x1f, 0xf5, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x35,
        0x9a, 0x52, 0xf3, 0x82, 0x44, 0x66, 0x5f, 0x3f, 0xe2, 0xc4, 0x0b, 0x1c, 0x16, 0x34, 0xc5,
        0x60, 0x07, 0x3a, 0x25, 0xfe, 0x7e, 0x7f, 0x7f, 0xda, 0xd4, 0x1c, 0x36, 0x90, 0x00, 0xee,
        0xb1, 0x8e, 0x92, 0xb3, 0xac, 0x91, 0x7f, 0xb1, 0x8c, 0xa4, 0x85, 0xe7, 0x03, 0x07, 0xd1,
        0xf5, 0x5b, 0xd3, 0x7b, 0xc3, 0x56, 0x11, 0xdf, 0xbc, 0x7a, 0x97, 0x70, 0x32, 0x4b, 0x3c,
        0x84, 0x05, 0x71,
    ];

    fn create_test_cipher() -> CipherView {
        let key_value = B64Url::from(TEST_FIDO_P256_KEY).to_string();

        let fido2_credential = Fido2CredentialView {
            credential_id: TEST_FIDO_CREDENTIAL_ID.to_string(),
            key_type: "public-key".to_string(),
            key_algorithm: "ECDSA".to_string(),
            key_curve: "P-256".to_string(),
            key_value,
            rp_id: TEST_FIDO_RP_ID.to_string(),
            user_handle: Some(TEST_FIDO_USER_HANDLE.to_string()),
            user_name: None,
            counter: "0".to_string(),
            rp_name: None,
            user_display_name: None,
            discoverable: "true".to_string(),
            creation_date: "2024-06-07T14:12:36.150Z".parse().unwrap(),
        };

        CipherView {
            partial: false,
            id: Some("c2c7e624-dcfd-4f23-af41-b177014ffcb5".parse().unwrap()),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            key: None,
            name: "Test Login".to_string(),
            notes: None,
            r#type: CipherType::Login,
            login: Some(LoginView {
                username: None,
                password: None,
                password_revision_date: None,
                uris: None,
                totp: None,
                autofill_on_page_load: None,
                http_authentication_enabled: None,
                fido2_credentials: Some(vec![fido2_credential]),
            }),
            identity: None,
            card: None,
            secure_note: None,
            ssh_key: None,
            bank_account: None,
            passport: None,
            drivers_license: None,
            favorite: false,
            reprompt: CipherRepromptType::None,
            organization_use_totp: false,
            edit: true,
            permissions: None,
            view_password: true,
            local_data: None,
            attachments: None,
            attachment_decryption_failures: None,
            fields: None,
            password_history: None,
            creation_date: "2024-01-30T17:55:36.150Z".parse().unwrap(),
            deleted_date: None,
            revision_date: "2024-01-30T17:55:36.150Z".parse().unwrap(),
            archived_date: None,
        }
    }

    /// TODO(PM-30510): Even though we forward the extensions to the
    /// authenticator, we have disabled the configuration.
    /// When we implement PRF, this test should be updated to test that PRF _is_
    /// evaluated when PRF extension input is received.
    #[tokio::test]
    async fn test_prf_is_not_evaluated() {
        let client = Client::new(None);
        let user_key: SymmetricCryptoKey =
            "w2LO+nwV4oxwswVYCxlOfRUseXfvU03VzvKQHrqeklPgiMZrspUe6sOBToCnDn9Ay0tuCBn8ykVVRb7PWhub2Q=="
                .to_string()
                .try_into()
                .unwrap();

        #[allow(deprecated)]
        client
            .internal
            .get_key_store()
            .context_mut()
            .set_symmetric_key(SymmetricKeySlotId::User, user_key)
            .unwrap();

        let cipher = create_test_cipher();

        let user_interface = MockUserInterface;
        let credential_store = MockCredentialStore { cipher };
        let mut authenticator =
            Fido2Authenticator::new(&client, &user_interface, &credential_store);

        let request = GetAssertionRequest {
            rp_id: "example.com".to_string(),
            client_data_hash: vec![0u8; 32],
            allow_list: None,
            options: Options {
                rk: false,
                uv: UV::Preferred,
            },
            extensions: Some(GetAssertionExtensionsInput {
                prf: Some(GetAssertionPrfInput {
                    eval: Some(PrfInputValues {
                        first: vec![1u8; 32],
                        second: None,
                    }),
                    eval_by_credential: None,
                }),
            }),
        };

        let result = authenticator.get_assertion(request).await.unwrap();
        assert_eq!(
            TEST_FIDO_CREDENTIAL_ID,
            guid_bytes_to_string(&result.credential_id).unwrap()
        );
        assert!(
            result.extensions.prf.is_none(),
            "PRF should not be evaluated"
        );
    }
}
