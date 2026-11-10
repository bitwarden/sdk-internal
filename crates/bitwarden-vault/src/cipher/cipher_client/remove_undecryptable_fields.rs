use bitwarden_api_api::models::CipherRequestModel;
use bitwarden_core::{
    ApiError, MissingFieldError, NotAuthenticatedError, UserId, key_management::KeySlotIds,
};
use bitwarden_crypto::{CryptoError, IdentifyKey, KeyStore};
use bitwarden_error::bitwarden_error;
use bitwarden_state::repository::{Repository, RepositoryError};
use thiserror::Error;

use super::CiphersClient;
use crate::{
    Cipher, CipherDecryptionReport, VaultParseError,
    cipher::{
        cipher::PartialCipher,
        decryption_report::{self, NotRepairableReason, RemoveFieldsError},
    },
};

/// Error from [`CiphersClient::remove_undecryptable_fields`].
#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum RemoveUndecryptableFieldsError {
    /// The cipher can't have fields removed; see the reason. Delete it instead.
    #[error("Undecryptable fields can't be removed: {0}")]
    NotRepairable(NotRepairableReason),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    VaultParse(#[from] VaultParseError),
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    #[error(transparent)]
    NotAuthenticated(#[from] NotAuthenticatedError),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

impl From<RemoveFieldsError> for RemoveUndecryptableFieldsError {
    fn from(e: RemoveFieldsError) -> Self {
        match e {
            RemoveFieldsError::NotRepairable(reason) => Self::NotRepairable(reason),
            RemoveFieldsError::Crypto(e) => Self::Crypto(e),
        }
    }
}

fn inspect_ciphers(
    key_store: &KeyStore<KeySlotIds>,
    ciphers: &[Cipher],
) -> Vec<CipherDecryptionReport> {
    let mut ctx = key_store.context();
    ciphers
        .iter()
        .map(|cipher| decryption_report::inspect_cipher(cipher, &mut ctx, cipher.key_identifier()))
        .collect()
}

async fn remove_fields(
    key_store: &KeyStore<KeySlotIds>,
    api_client: &bitwarden_api_api::apis::ApiClient,
    repository: Option<&dyn Repository<Cipher>>,
    encrypted_for: UserId,
    cipher: Cipher,
    replacement_name: &str,
) -> Result<Cipher, RemoveUndecryptableFieldsError> {
    let (removal, encrypted_by_key_id) = {
        let mut ctx = key_store.context();
        let key = cipher.key_identifier();
        let removal = decryption_report::remove_undecryptable_fields(
            &cipher,
            &mut ctx,
            key,
            replacement_name,
        )?;
        let encrypted_by_key_id = ctx.get_symmetric_key_id(key).map(|id| id.to_string());
        (removal, encrypted_by_key_id)
    };
    let cipher_id = removal.cipher.id.ok_or(MissingFieldError("id"))?;
    let api = api_client.ciphers_api();

    let mut updated = removal.cipher.clone();
    if !cipher.is_blob_encrypted() && cipher.partial_data.is_none() {
        let mut request: CipherRequestModel = removal.cipher.clone().try_into()?;
        request.encrypted_for = Some(encrypted_for.into());
        request.encrypted_by_key_id = encrypted_by_key_id;
        // `last_known_revision_date` comes from the cipher, so the server rejects the update if
        // the item changed after it was inspected.
        updated = api
            .put(cipher_id.into(), Some(request))
            .await?
            .merge_with_cipher(Some(removal.cipher))?;
    }

    for attachment_id in &removal.attachment_ids {
        let response = api
            .delete_attachment(cipher_id.into(), attachment_id)
            .await?;
        let cipher_response = response
            .cipher
            .map(|c| *c)
            .ok_or(MissingFieldError("cipher"))?;
        updated = cipher_response.merge_with_cipher(Some(updated))?;
    }

    if let Some(repository) = repository {
        repository.set(cipher_id, updated.clone()).await?;
    }
    Ok(updated)
}

#[allow(deprecated)]
#[bitwarden_ffi::wasm_export]
impl CiphersClient {
    /// Reports, for each cipher, which parts fail to decrypt.
    ///
    /// Unlike the decrypt methods, the result doesn't depend on whether strict cipher decryption
    /// is enabled, and it names the failing fields instead of dropping them or failing the whole
    /// cipher. Reports never contain decrypted or encrypted data.
    pub fn inspect_decryption(&self, ciphers: Vec<Cipher>) -> Vec<CipherDecryptionReport> {
        inspect_ciphers(self.client.internal.get_key_store(), &ciphers)
    }

    /// Removes the parts of a cipher that fail to decrypt and saves it, leaving every other
    /// value exactly as it was.
    ///
    /// - A value that can't be decrypted is cleared. A list entry (URI, passkey, password history
    ///   entry) whose required value can't be decrypted is removed.
    /// - A name that can't be decrypted is replaced with `replacement_name`, which the caller
    ///   localizes.
    /// - Attachments that can't be decrypted are deleted.
    ///
    /// Fails with [`RemoveUndecryptableFieldsError::NotRepairable`] when the cipher has nothing
    /// to remove or can't be decrypted at all; such ciphers can only be deleted. The server
    /// rejects the update if the cipher changed after `cipher` was fetched.
    pub async fn remove_undecryptable_fields(
        &self,
        cipher: Cipher,
        replacement_name: String,
    ) -> Result<Cipher, RemoveUndecryptableFieldsError> {
        let key_store = self.client.internal.get_key_store();
        let config = self.client.internal.get_api_configurations();
        let user_id = self
            .client
            .internal
            .get_user_id()
            .ok_or(NotAuthenticatedError)?;

        remove_fields(
            key_store,
            &config.api_client,
            self.repository.as_deref(),
            user_id,
            cipher,
            &replacement_name,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bitwarden_api_api::{
        apis::ApiClient,
        models::{CipherMiniResponseModel, CipherResponseModel, DeleteAttachmentResponseModel},
    };
    use bitwarden_test::MemoryRepository;

    use super::*;
    use crate::{
        Attachment, CipherId,
        cipher::decryption_report::tests::{
            encrypt, foreign_enc_string, login_view, user_key_store,
        },
    };

    const USER_ID: &str = "060000fb-0922-4dd3-b170-6e15cb5df8c8";

    /// Echoes the PUT body back the way the server would, with a new revision date.
    fn echo(cipher_id: CipherId, body: CipherRequestModel) -> CipherResponseModel {
        CipherResponseModel {
            id: Some(cipher_id.into()),
            name: body.name,
            r#type: body.r#type,
            key: body.key,
            notes: body.notes,
            login: body.login,
            fields: body.fields,
            password_history: body.password_history,
            favorite: body.favorite,
            reprompt: body.reprompt,
            edit: Some(true),
            view_password: Some(true),
            organization_use_totp: Some(true),
            creation_date: Some("2024-01-30T17:55:36.150Z".to_string()),
            revision_date: Some("2025-01-01T00:00:00Z".to_string()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn saves_the_cipher_without_its_undecryptable_fields() {
        let store = user_key_store();
        let mut cipher = encrypt(&store, login_view());
        cipher.login.as_mut().unwrap().password = Some(foreign_enc_string());
        let cipher_id = cipher.id.unwrap();

        let sent: Arc<Mutex<Option<CipherRequestModel>>> = Arc::default();
        let captured = sent.clone();
        let api_client = ApiClient::new_mocked(move |mock| {
            mock.ciphers_api
                .expect_put()
                .returning(move |id, body| {
                    assert_eq!(id, uuid::Uuid::from(cipher_id));
                    let body = body.unwrap();
                    *captured.lock().unwrap() = Some(body.clone());
                    Ok(echo(cipher_id, body))
                })
                .once();
        });
        let repository = MemoryRepository::<Cipher>::default();

        let saved = remove_fields(
            &store,
            &api_client,
            Some(&repository),
            USER_ID.parse().unwrap(),
            cipher.clone(),
            "Recovered item",
        )
        .await
        .unwrap();

        let body = sent.lock().unwrap().take().unwrap();
        let login = body.login.unwrap();
        assert!(login.password.is_none());
        assert_eq!(
            login.username,
            cipher
                .login
                .as_ref()
                .unwrap()
                .username
                .as_ref()
                .map(ToString::to_string)
        );
        assert!(
            body.data.is_none(),
            "a stale data copy would restore the removed fields"
        );
        assert!(body.last_known_revision_date.is_some());
        assert_eq!(body.encrypted_for, Some(USER_ID.parse().unwrap()));

        assert!(saved.login.as_ref().unwrap().password.is_none());
        let stored = repository.get(cipher_id).await.unwrap().unwrap();
        assert!(stored.login.unwrap().password.is_none());
    }

    #[tokio::test]
    async fn deletes_undecryptable_attachments_after_saving() {
        let store = user_key_store();
        let mut cipher = encrypt(&store, login_view());
        cipher.login.as_mut().unwrap().password = Some(foreign_enc_string());
        cipher.attachments = Some(vec![Attachment {
            id: Some("attachment-1".to_string()),
            url: None,
            size: None,
            size_name: None,
            file_name: Some(foreign_enc_string()),
            key: None,
        }]);
        let cipher_id = cipher.id.unwrap();

        let saved_first = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let put_done = saved_first.clone();
        let api_client = ApiClient::new_mocked(move |mock| {
            mock.ciphers_api
                .expect_put()
                .once()
                .returning(move |_, body| {
                    put_done.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(echo(cipher_id, body.unwrap()))
                });
            mock.ciphers_api
                .expect_delete_attachment()
                .once()
                .returning(move |_, attachment_id| {
                    assert!(
                        saved_first.load(std::sync::atomic::Ordering::SeqCst),
                        "attachments must only be deleted once the cipher update succeeded"
                    );
                    assert_eq!(attachment_id, "attachment-1");
                    Ok(DeleteAttachmentResponseModel {
                        object: None,
                        cipher: Some(Box::new(CipherMiniResponseModel {
                            id: Some(cipher_id.into()),
                            r#type: Some(bitwarden_api_api::models::CipherType::Login),
                            creation_date: Some("2024-01-30T17:55:36.150Z".to_string()),
                            revision_date: Some("2025-01-01T00:00:01Z".to_string()),
                            attachments: None,
                            ..Default::default()
                        })),
                    })
                });
        });

        let saved = remove_fields(
            &store,
            &api_client,
            None,
            USER_ID.parse().unwrap(),
            cipher,
            "Recovered item",
        )
        .await
        .unwrap();

        assert!(saved.attachments.is_none());
    }

    #[tokio::test]
    async fn makes_no_request_for_a_cipher_that_can_only_be_deleted() {
        let store = user_key_store();
        let mut cipher = encrypt(&store, login_view());
        cipher.key = Some(foreign_enc_string());
        // No expectations: any API call fails the test.
        let api_client = ApiClient::new_mocked(|_| {});

        let result = remove_fields(
            &store,
            &api_client,
            None,
            USER_ID.parse().unwrap(),
            cipher,
            "Recovered item",
        )
        .await;

        assert!(matches!(
            result,
            Err(RemoveUndecryptableFieldsError::NotRepairable(
                NotRepairableReason::Undecryptable
            ))
        ));
    }

    #[test]
    fn inspects_every_cipher() {
        let store = user_key_store();
        let healthy = encrypt(&store, login_view());
        let mut partial = healthy.clone();
        partial.notes = Some(foreign_enc_string());

        let reports = inspect_ciphers(&store, &[healthy, partial]);

        assert_eq!(reports.len(), 2);
        assert_eq!(
            reports[0].status,
            crate::CipherDecryptionStatus::Decryptable
        );
        assert_eq!(
            reports[1].status,
            crate::CipherDecryptionStatus::PartiallyDecryptable
        );
    }
}
