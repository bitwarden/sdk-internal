use bitwarden_core::key_management::KeySlotIds;
use bitwarden_crypto::{CryptoError, KeyStore};
use bitwarden_error::bitwarden_error;
#[cfg(feature = "wasm")]
use bitwarden_ffi::BwStream;
use bitwarden_state::repository::{Repository, RepositoryError, RepositoryOption};
use futures::Stream;
use thiserror::Error;

use super::{
    CiphersClient,
    list_stream::{DecryptStreamError, DecryptedChunk, decrypted_list_stream},
};
#[cfg(feature = "wasm")]
use crate::CipherListView;
use crate::{
    Cipher, CipherId, CipherView, ItemNotFoundError,
    cipher::cipher::{DecryptCipherListResult, DecryptCipherResult, StrictDecrypt},
};

#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum GetCipherError {
    #[error(transparent)]
    ItemNotFound(#[from] ItemNotFoundError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

async fn get_cipher(
    store: &KeyStore<KeySlotIds>,
    repository: &dyn Repository<Cipher>,
    id: CipherId,
    use_strict_decryption: bool,
) -> Result<CipherView, GetCipherError> {
    let cipher = repository.get(id).await?.ok_or(ItemNotFoundError)?;

    Ok(if use_strict_decryption {
        store.decrypt(&StrictDecrypt(cipher))?
    } else {
        store.decrypt(&cipher)?
    })
}

async fn list_ciphers(
    store: &KeyStore<KeySlotIds>,
    repository: &dyn Repository<Cipher>,
    use_strict_decryption: bool,
) -> Result<DecryptCipherListResult, GetCipherError> {
    let ciphers = repository.list().await?;
    Ok(if use_strict_decryption {
        let wrapped: Vec<StrictDecrypt<Cipher>> = ciphers.into_iter().map(StrictDecrypt).collect();
        let (successes, failures) = store.decrypt_list_with_failures(&wrapped);
        DecryptCipherListResult {
            successes,
            failures: failures.into_iter().map(|f| f.0.clone()).collect(),
        }
    } else {
        let (successes, failures) = store.decrypt_list_with_failures(&ciphers);
        DecryptCipherListResult {
            successes,
            failures: failures.into_iter().cloned().collect(),
        }
    })
}

async fn get_all_ciphers(
    store: &KeyStore<KeySlotIds>,
    repository: &dyn Repository<Cipher>,
    use_strict_decryption: bool,
) -> Result<DecryptCipherResult, GetCipherError> {
    let ciphers = repository.list().await?;
    Ok(if use_strict_decryption {
        let wrapped: Vec<StrictDecrypt<Cipher>> = ciphers.into_iter().map(StrictDecrypt).collect();
        let (successes, failures) = store.decrypt_list_with_failures(&wrapped);
        DecryptCipherResult {
            successes,
            failures: failures.into_iter().map(|f| f.0.clone()).collect(),
        }
    } else {
        let (successes, failures) = store.decrypt_list_with_failures(&ciphers);
        DecryptCipherResult {
            successes,
            failures: failures.into_iter().cloned().collect(),
        }
    })
}

/// How many ciphers [`CiphersClient::list_stream`] reads and decrypts at a time.
const LIST_CHUNK_SIZE: usize = 250;

#[allow(deprecated)]
#[bitwarden_ffi::wasm_export]
impl CiphersClient {
    /// Get all ciphers from state and decrypt them to [crate::CipherListView], returning both
    /// successes and failures. This method will not fail when some ciphers fail to decrypt,
    /// allowing for graceful handling of corrupted or problematic cipher data.
    pub async fn list(&self) -> Result<DecryptCipherListResult, GetCipherError> {
        let key_store = self.client.internal.get_key_store();
        let repository = self.get_repository()?;

        list_ciphers(
            key_store,
            repository.as_ref(),
            self.is_strict_decrypt().await,
        )
        .await
    }

    /// Lists and decrypts all ciphers from state as an `AsyncIterable`, one chunk at a time.
    ///
    /// Each item is `{ ok: true, value }` with the decrypted [crate::CipherListView], or
    /// `{ ok: false, error }` with the encrypted cipher if it could not be decrypted. If the
    /// ciphers cannot be read from state, the iteration ends with a [`DecryptStreamError`].
    ///
    /// Uses less WASM memory than [`Self::list`] for large vaults, because only one chunk is
    /// decrypted at a time.
    #[cfg(feature = "wasm")]
    pub fn list_iterable(&self) -> BwStream<Result<CipherListView, Box<Cipher>>> {
        BwStream::from_results(self.list_stream())
    }

    /// Get all ciphers from state and decrypt them to full [CipherView], returning both
    /// successes and failures. This method will not fail when some ciphers fail to decrypt,
    /// allowing for graceful handling of corrupted or problematic cipher data.
    pub async fn get_all(&self) -> Result<DecryptCipherResult, GetCipherError> {
        let key_store = self.client.internal.get_key_store();
        let repository = self.get_repository()?;

        get_all_ciphers(
            key_store,
            repository.as_ref(),
            self.is_strict_decrypt().await,
        )
        .await
    }

    /// Get [Cipher] by ID from state and decrypt it to a [CipherView].
    pub async fn get(&self, cipher_id: CipherId) -> Result<CipherView, GetCipherError> {
        let key_store = self.client.internal.get_key_store();
        let repository = self.get_repository()?;

        get_cipher(
            key_store,
            repository.as_ref(),
            cipher_id,
            self.is_strict_decrypt().await,
        )
        .await
    }
}

impl CiphersClient {
    /// Lists and decrypts all ciphers from state to [crate::CipherListView], in chunks of up to
    /// 250.
    ///
    /// A cipher that could not be decrypted comes back as an `Err` with the encrypted cipher, and
    /// the stream continues. If the ciphers cannot be read from state, the stream ends with an
    /// `Err`.
    pub fn list_stream(
        &self,
    ) -> impl Stream<Item = Result<DecryptedChunk, DecryptStreamError>> + Send + 'static {
        #[allow(deprecated)]
        let client = self.client.clone();
        decrypted_list_stream(
            self.repository.require().cloned(),
            self.key_store.clone(),
            client,
            LIST_CHUNK_SIZE,
        )
    }
}
