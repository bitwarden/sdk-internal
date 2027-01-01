use bitwarden_collections::collection::Collection;
use bitwarden_core::Client;
use bitwarden_vault::{Cipher, EncryptionContext, Folder};

use crate::{
    Account, ExportError, ExportFormat,
    export::{export_cxf, export_organization_vault, export_vault, import_cxf},
    repository_export::export_personal_vault,
};

#[allow(missing_docs)]
#[bitwarden_ffi::wasm_object]
pub struct ExporterClient {
    client: Client,
}

#[bitwarden_ffi::wasm_export]
impl ExporterClient {
    fn new(client: Client) -> Self {
        Self { client }
    }

    #[allow(missing_docs)]
    pub async fn export_vault(
        &self,
        folders: Vec<Folder>,
        ciphers: Vec<Cipher>,
        format: ExportFormat,
    ) -> Result<String, ExportError> {
        export_vault(&self.client, folders, ciphers, format).await
    }

    /// Exports the user's personal vault, reading the encrypted ciphers, folders, policies, and
    /// organizations from the SDK state repositories rather than taking them as arguments.
    ///
    /// Unlike [`Self::export_vault`], this applies the personal export filtering rules before
    /// decrypting: deleted items, organization-owned items, and item types restricted by a
    /// Restricted Item Types policy that applies to the user are excluded. All folders are kept.
    /// CSV exports additionally contain only logins and secure notes.
    ///
    /// # Required state
    ///
    /// The `Cipher`, `Folder`, `Policy`, and `ProfileOrganization` repositories must be
    /// populated. On clients that do not run the SDK sync, that means registering client-managed
    /// repositories for them, **including `Folder`**: otherwise the SDK-managed folder store is
    /// empty. If the folder repository is empty while at least one exported item has a folder,
    /// the export fails with [`ExportError::MissingFolders`] instead of silently omitting
    /// folders. Filtered-out items do not count, and a non-empty folder repository never triggers
    /// this error: an exported item whose folder is not in the repository keeps its folder id in
    /// JSON and gets an empty folder column in CSV.
    ///
    /// Exposed to WASM only; it is intentionally not part of the UniFFI `ExporterClient`.
    pub async fn export_personal_vault(&self, format: ExportFormat) -> Result<String, ExportError> {
        export_personal_vault(&self.client, format).await
    }

    #[allow(missing_docs)]
    pub fn export_organization_vault(
        &self,
        collections: Vec<Collection>,
        ciphers: Vec<Cipher>,
        format: ExportFormat,
    ) -> Result<String, ExportError> {
        export_organization_vault(collections, ciphers, format)
    }

    /// Credential Exchange Format (CXF)
    ///
    /// *Warning:* Expect this API to be unstable, and it will change in the future.
    ///
    /// For use with Apple using [ASCredentialExportManager](https://developer.apple.com/documentation/authenticationservices/ascredentialexportmanager).
    /// Ideally, the input should be immediately serialized from [ASImportableAccount](https://developer.apple.com/documentation/authenticationservices/asimportableaccount).
    pub fn export_cxf(
        &self,
        account: Account,
        ciphers: Vec<Cipher>,
    ) -> Result<String, ExportError> {
        export_cxf(&self.client, account, ciphers)
    }

    /// Credential Exchange Format (CXF)
    ///
    /// *Warning:* Expect this API to be unstable, and it will change in the future.
    ///
    /// For use with Apple using [ASCredentialExportManager](https://developer.apple.com/documentation/authenticationservices/ascredentialexportmanager).
    /// Ideally, the input should be immediately serialized from [ASImportableAccount](https://developer.apple.com/documentation/authenticationservices/asimportableaccount).
    ///
    /// Each returned [`EncryptionContext`] carries the encrypted cipher along with the user it was
    /// encrypted for and the id of the key it was wrapped under.
    pub fn import_cxf(&self, payload: String) -> Result<Vec<EncryptionContext>, ExportError> {
        import_cxf(&self.client, payload)
    }
}

#[allow(missing_docs)]
pub trait ExporterClientExt {
    fn exporters(&self) -> ExporterClient;
}

impl ExporterClientExt for Client {
    fn exporters(&self) -> ExporterClient {
        ExporterClient::new(self.clone())
    }
}
