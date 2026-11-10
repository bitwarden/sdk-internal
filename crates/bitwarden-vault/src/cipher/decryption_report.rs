//! Field-level decryption diagnostics for ciphers.
//!
//! The normal decrypt paths either drop undecryptable fields silently (lenient) or fail the whole
//! cipher without saying which field was at fault (strict). This module reports exactly which
//! parts of a cipher fail, independent of the strict-decryption flag, so a client can show them to
//! the user and remove only those parts. No new cryptography is involved: every check goes through
//! the same `Decryptable` impls the normal paths use.

use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::{
    CryptoError, Decryptable, EncString, KeyStoreContext, PrimitiveEncryptable,
};
use serde::{Deserialize, Serialize};

use super::{attachment::AttachmentView, cipher::StrictDecrypt, login::Fido2CredentialFullView};
use crate::{Cipher, CipherId, CipherView};

/// Overall decryption state of a cipher.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_record]
pub enum CipherDecryptionStatus {
    /// Every encrypted value decrypts.
    Decryptable,
    /// Some encrypted values fail to decrypt; the rest are readable.
    PartiallyDecryptable,
    /// The cipher can't be decrypted at all: its key can't be decrypted, its sealed data can't be
    /// opened, or none of its encrypted values decrypt.
    Undecryptable,
}

/// One part of a cipher that failed to decrypt. Never contains decrypted or encrypted data.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct UndecryptableField {
    /// Stable path of the field, using the cipher's camelCase JSON names, for example `name`,
    /// `login.password`, `login.uris`, `fields.value`, `passwordHistory` or `attachments`.
    pub field: String,
    /// Position within the list, for fields that belong to a list entry (URIs, passkeys, custom
    /// fields, password history entries, attachments).
    pub index: Option<u32>,
    /// The attachment's ID, for attachment failures.
    pub attachment_id: Option<String>,
    /// Whether the field can be removed while keeping the rest of the cipher valid.
    pub removable: bool,
    /// Why the field failed to decrypt.
    pub error: String,
}

/// Field-level decryption result for one cipher.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct CipherDecryptionReport {
    /// The cipher's ID.
    pub cipher_id: Option<CipherId>,
    /// Overall decryption state.
    pub status: CipherDecryptionStatus,
    /// Why the cipher as a whole can't be decrypted, when the failure isn't field-specific (for
    /// example the cipher key or sealed data can't be decrypted).
    pub error: Option<String>,
    /// Each part of the cipher that failed to decrypt.
    pub undecryptable_fields: Vec<UndecryptableField>,
    /// Whether [`CipherDecryptionReport::undecryptable_fields`] can all be removed, leaving a
    /// cipher whose remaining fields decrypt. Only ever true for partially decryptable ciphers.
    pub fields_removable: bool,
}

/// A cipher with its undecryptable fields removed.
pub(crate) struct RemovalResult {
    /// The cipher, ready to save.
    pub(crate) cipher: Cipher,
    /// IDs of undecryptable attachments, which are deleted through the attachments API rather
    /// than by editing the cipher.
    pub(crate) attachment_ids: Vec<String>,
}

/// Walks every encrypted value on a field-level (legacy) cipher, recording the ones that fail.
/// When `strip` is set, it also removes each failing value from the cipher in place.
struct FieldWalker<'a, 'b> {
    ctx: &'a mut KeyStoreContext<'b, KeySlotIds>,
    key: SymmetricKeySlotId,
    strip: bool,
    attempted: usize,
    failures: Vec<UndecryptableField>,
}

impl FieldWalker<'_, '_> {
    fn record(
        &mut self,
        field: &str,
        index: Option<usize>,
        attachment_id: Option<String>,
        removable: bool,
        error: CryptoError,
    ) {
        self.failures.push(UndecryptableField {
            field: field.to_string(),
            index: index.map(|i| i as u32),
            attachment_id,
            removable,
            error: error.to_string(),
        });
    }

    fn string_error(&mut self, value: &EncString) -> Option<CryptoError> {
        self.attempted += 1;
        let result: Result<String, CryptoError> = value.decrypt(self.ctx, self.key);
        result.err()
    }

    /// Checks an optional value. Removing it means clearing it.
    fn optional(&mut self, value: &mut Option<EncString>, field: &str, index: Option<usize>) {
        let Some(enc) = value.as_ref() else {
            return;
        };
        if let Some(error) = self.string_error(enc) {
            self.record(field, index, None, true, error);
            if self.strip {
                *value = None;
            }
        }
    }

    /// Checks a value the cipher can't be valid without, so it can't be removed.
    fn required(&mut self, value: &EncString, field: &str) {
        if let Some(error) = self.string_error(value) {
            self.record(field, None, None, false, error);
        }
    }

    /// Checks each entry of a list. An entry that fails is removed as a whole.
    fn entries<T>(
        &mut self,
        list: &mut Option<Vec<T>>,
        field: &str,
        check: impl Fn(&T, &mut KeyStoreContext<KeySlotIds>, SymmetricKeySlotId) -> Option<CryptoError>,
    ) {
        let Some(entries) = list.as_mut() else {
            return;
        };
        let mut keep = Vec::with_capacity(entries.len());
        for (index, entry) in entries.iter().enumerate() {
            self.attempted += 1;
            match check(entry, &mut *self.ctx, self.key) {
                Some(error) => {
                    self.record(field, Some(index), None, true, error);
                    keep.push(!self.strip);
                }
                None => keep.push(true),
            }
        }
        let mut keep = keep.into_iter();
        entries.retain(|_| keep.next().unwrap_or(true));
    }

    fn walk(&mut self, cipher: &mut Cipher) {
        // `name` is required. It is removable because removal replaces it with a placeholder.
        if let Some(name) = cipher.name.as_ref()
            && let Some(error) = self.string_error(name)
        {
            self.record("name", None, None, true, error);
        }
        self.optional(&mut cipher.notes, "notes", None);

        if let Some(login) = cipher.login.as_mut() {
            self.optional(&mut login.username, "login.username", None);
            self.optional(&mut login.password, "login.password", None);
            self.optional(&mut login.totp, "login.totp", None);
            // A URI that fails is dropped as a whole; a failing checksum alone is just cleared.
            if let Some(uris) = login.uris.as_mut() {
                let mut keep = Vec::with_capacity(uris.len());
                for (index, uri) in uris.iter_mut().enumerate() {
                    let uri_error = uri.uri.as_ref().and_then(|u| self.string_error(u));
                    match uri_error {
                        Some(error) => {
                            self.record("login.uris", Some(index), None, true, error);
                            keep.push(!self.strip);
                        }
                        None => {
                            self.optional(
                                &mut uri.uri_checksum,
                                "login.uris.uriChecksum",
                                Some(index),
                            );
                            keep.push(true);
                        }
                    }
                }
                let mut keep = keep.into_iter();
                uris.retain(|_| keep.next().unwrap_or(true));
            }
            self.entries(
                &mut login.fido2_credentials,
                "login.fido2Credentials",
                |c, ctx, key| {
                    let result: Result<Fido2CredentialFullView, CryptoError> = c.decrypt(ctx, key);
                    result.err()
                },
            );
        }

        if let Some(card) = cipher.card.as_mut() {
            self.optional(&mut card.cardholder_name, "card.cardholderName", None);
            self.optional(&mut card.exp_month, "card.expMonth", None);
            self.optional(&mut card.exp_year, "card.expYear", None);
            self.optional(&mut card.code, "card.code", None);
            self.optional(&mut card.brand, "card.brand", None);
            self.optional(&mut card.number, "card.number", None);
        }

        if let Some(identity) = cipher.identity.as_mut() {
            for (value, field) in [
                (&mut identity.title, "identity.title"),
                (&mut identity.first_name, "identity.firstName"),
                (&mut identity.middle_name, "identity.middleName"),
                (&mut identity.last_name, "identity.lastName"),
                (&mut identity.address1, "identity.address1"),
                (&mut identity.address2, "identity.address2"),
                (&mut identity.address3, "identity.address3"),
                (&mut identity.city, "identity.city"),
                (&mut identity.state, "identity.state"),
                (&mut identity.postal_code, "identity.postalCode"),
                (&mut identity.country, "identity.country"),
                (&mut identity.company, "identity.company"),
                (&mut identity.email, "identity.email"),
                (&mut identity.phone, "identity.phone"),
                (&mut identity.ssn, "identity.ssn"),
                (&mut identity.username, "identity.username"),
                (&mut identity.passport_number, "identity.passportNumber"),
                (&mut identity.license_number, "identity.licenseNumber"),
            ] {
                self.optional(value, field, None);
            }
        }

        if let Some(ssh_key) = cipher.ssh_key.as_mut() {
            self.required(&ssh_key.private_key, "sshKey.privateKey");
            self.optional(&mut ssh_key.public_key, "sshKey.publicKey", None);
            self.optional(&mut ssh_key.fingerprint, "sshKey.fingerprint", None);
        }

        if let Some(bank_account) = cipher.bank_account.as_mut() {
            for (value, field) in [
                (&mut bank_account.bank_name, "bankAccount.bankName"),
                (
                    &mut bank_account.name_on_account,
                    "bankAccount.nameOnAccount",
                ),
                (&mut bank_account.account_type, "bankAccount.accountType"),
                (
                    &mut bank_account.account_number,
                    "bankAccount.accountNumber",
                ),
                (
                    &mut bank_account.routing_number,
                    "bankAccount.routingNumber",
                ),
                (&mut bank_account.branch_number, "bankAccount.branchNumber"),
                (&mut bank_account.pin, "bankAccount.pin"),
                (&mut bank_account.swift_code, "bankAccount.swiftCode"),
                (&mut bank_account.iban, "bankAccount.iban"),
                (
                    &mut bank_account.bank_contact_phone,
                    "bankAccount.bankContactPhone",
                ),
            ] {
                self.optional(value, field, None);
            }
        }

        if let Some(license) = cipher.drivers_license.as_mut() {
            for (value, field) in [
                (&mut license.first_name, "driversLicense.firstName"),
                (&mut license.middle_name, "driversLicense.middleName"),
                (&mut license.last_name, "driversLicense.lastName"),
                (&mut license.date_of_birth, "driversLicense.dateOfBirth"),
                (&mut license.license_number, "driversLicense.licenseNumber"),
                (
                    &mut license.issuing_country,
                    "driversLicense.issuingCountry",
                ),
                (&mut license.issuing_state, "driversLicense.issuingState"),
                (&mut license.issue_date, "driversLicense.issueDate"),
                (
                    &mut license.expiration_date,
                    "driversLicense.expirationDate",
                ),
                (
                    &mut license.issuing_authority,
                    "driversLicense.issuingAuthority",
                ),
                (&mut license.license_class, "driversLicense.licenseClass"),
            ] {
                self.optional(value, field, None);
            }
        }

        if let Some(passport) = cipher.passport.as_mut() {
            for (value, field) in [
                (&mut passport.surname, "passport.surname"),
                (&mut passport.given_name, "passport.givenName"),
                (&mut passport.date_of_birth, "passport.dateOfBirth"),
                (&mut passport.sex, "passport.sex"),
                (&mut passport.birth_place, "passport.birthPlace"),
                (&mut passport.nationality, "passport.nationality"),
                (&mut passport.issuing_country, "passport.issuingCountry"),
                (&mut passport.passport_number, "passport.passportNumber"),
                (&mut passport.passport_type, "passport.passportType"),
                (
                    &mut passport.national_identification_number,
                    "passport.nationalIdentificationNumber",
                ),
                (&mut passport.issuing_authority, "passport.issuingAuthority"),
                (&mut passport.issue_date, "passport.issueDate"),
                (&mut passport.expiration_date, "passport.expirationDate"),
            ] {
                self.optional(value, field, None);
            }
        }

        // A custom field keeps its type and whichever of its name and value still decrypt.
        if let Some(fields) = cipher.fields.as_mut() {
            for (index, field) in fields.iter_mut().enumerate() {
                self.optional(&mut field.name, "fields.name", Some(index));
                self.optional(&mut field.value, "fields.value", Some(index));
            }
        }

        self.entries(
            &mut cipher.password_history,
            "passwordHistory",
            |entry, ctx, key| {
                let result: Result<String, CryptoError> = entry.password.decrypt(ctx, key);
                result.err()
            },
        );

        // Attachments live outside the cipher's own data, so they are reported here but removed
        // through the attachments API.
        if let Some(attachments) = cipher.attachments.as_ref() {
            for (index, attachment) in attachments.iter().enumerate() {
                self.attempted += 1;
                let result: Result<AttachmentView, CryptoError> =
                    attachment.decrypt(self.ctx, self.key);
                if let Err(error) = result {
                    let id = attachment.id.clone();
                    let removable = id.is_some();
                    self.record("attachments", Some(index), id, removable, error);
                }
            }
        }
    }
}

fn report(
    cipher_id: Option<CipherId>,
    status: CipherDecryptionStatus,
    error: Option<String>,
    undecryptable_fields: Vec<UndecryptableField>,
) -> CipherDecryptionReport {
    let fields_removable = status == CipherDecryptionStatus::PartiallyDecryptable
        && undecryptable_fields.iter().all(|f| f.removable);
    CipherDecryptionReport {
        cipher_id,
        status,
        error,
        undecryptable_fields,
        fields_removable,
    }
}

/// Reports a cipher whose data is sealed or server-restricted. Those formats decrypt
/// all-or-nothing, so only attachments can fail on their own.
fn report_opaque(
    cipher: &Cipher,
    ctx: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
) -> CipherDecryptionReport {
    let result: Result<CipherView, CryptoError> = StrictDecrypt(cipher.clone()).decrypt(ctx, key);
    match result {
        Err(error) => report(
            cipher.id,
            CipherDecryptionStatus::Undecryptable,
            Some(error.to_string()),
            vec![],
        ),
        Ok(view) => {
            let failures: Vec<UndecryptableField> = view
                .attachment_decryption_failures
                .unwrap_or_default()
                .into_iter()
                .map(|attachment| {
                    let index = cipher.attachments.as_ref().and_then(|list| {
                        list.iter()
                            .position(|a| a.id.is_some() && a.id == attachment.id)
                    });
                    UndecryptableField {
                        field: "attachments".to_string(),
                        index: index.map(|i| i as u32),
                        removable: attachment.id.is_some(),
                        attachment_id: attachment.id,
                        error: OPAQUE_ATTACHMENT_ERROR.to_string(),
                    }
                })
                .collect();
            let status = if failures.is_empty() {
                CipherDecryptionStatus::Decryptable
            } else {
                CipherDecryptionStatus::PartiallyDecryptable
            };
            report(cipher.id, status, None, failures)
        }
    }
}

/// Sealed and restricted ciphers report attachment failures without the underlying error.
const OPAQUE_ATTACHMENT_ERROR: &str = "The attachment could not be decrypted";

fn is_opaque(cipher: &Cipher) -> bool {
    cipher.partial_data.is_some() || cipher.is_blob_encrypted()
}

/// Reports which parts of `cipher` fail to decrypt under `key` (the user or organization key).
///
/// The result is the same whether or not strict cipher decryption is enabled.
pub(crate) fn inspect_cipher(
    cipher: &Cipher,
    ctx: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
) -> CipherDecryptionReport {
    if is_opaque(cipher) {
        return report_opaque(cipher, ctx, key);
    }

    let cipher_key = match Cipher::decrypt_cipher_key(ctx, key, &cipher.key) {
        Ok(cipher_key) => cipher_key,
        Err(error) => {
            return report(
                cipher.id,
                CipherDecryptionStatus::Undecryptable,
                Some(error.to_string()),
                vec![],
            );
        }
    };

    let mut walker = FieldWalker {
        ctx: &mut *ctx,
        key: cipher_key,
        strip: false,
        attempted: 0,
        failures: vec![],
    };
    // The walker only mutates when stripping, but takes `&mut` so both modes share one path.
    walker.walk(&mut cipher.clone());

    let status = if walker.failures.is_empty() {
        CipherDecryptionStatus::Decryptable
    } else if walker.failures.len() == walker.attempted {
        CipherDecryptionStatus::Undecryptable
    } else {
        CipherDecryptionStatus::PartiallyDecryptable
    };
    report(cipher.id, status, None, walker.failures)
}

/// Why undecryptable fields can't be removed from a cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotRepairableReason {
    /// The cipher has no ID, so it can't be saved.
    MissingId,
    /// The cipher decrypts fully; there is nothing to remove.
    NothingToRemove,
    /// The cipher can't be decrypted at all, so it can only be deleted.
    Undecryptable,
    /// A failing field can't be removed without leaving the cipher invalid.
    FieldNotRemovable,
}

impl std::fmt::Display for NotRepairableReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MissingId => "the cipher has no ID",
            Self::NothingToRemove => "the cipher has no undecryptable fields",
            Self::Undecryptable => "the cipher can't be decrypted",
            Self::FieldNotRemovable => "a field that can't be decrypted can't be removed",
        })
    }
}

/// Returns a copy of `cipher` with every undecryptable field removed, and lists the IDs of
/// undecryptable attachments for the caller to delete.
///
/// Values that decrypt are left exactly as they were: nothing is re-encrypted except the name,
/// which is replaced with `replacement_name` when it can't be decrypted.
pub(crate) fn remove_undecryptable_fields(
    cipher: &Cipher,
    ctx: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
    replacement_name: &str,
) -> Result<RemovalResult, RemoveFieldsError> {
    if cipher.id.is_none() {
        return Err(RemoveFieldsError::NotRepairable(
            NotRepairableReason::MissingId,
        ));
    }
    let report = inspect_cipher(cipher, ctx, key);
    match report.status {
        CipherDecryptionStatus::Decryptable => {
            return Err(RemoveFieldsError::NotRepairable(
                NotRepairableReason::NothingToRemove,
            ));
        }
        CipherDecryptionStatus::Undecryptable => {
            return Err(RemoveFieldsError::NotRepairable(
                NotRepairableReason::Undecryptable,
            ));
        }
        CipherDecryptionStatus::PartiallyDecryptable => {}
    }
    if !report.fields_removable {
        return Err(RemoveFieldsError::NotRepairable(
            NotRepairableReason::FieldNotRemovable,
        ));
    }

    let attachment_ids = report
        .undecryptable_fields
        .iter()
        .filter_map(|f| f.attachment_id.clone())
        .collect();

    // Sealed and restricted ciphers only report attachment failures, which are removed through
    // the attachments API, so the cipher itself is returned unchanged.
    if is_opaque(cipher) {
        return Ok(RemovalResult {
            cipher: cipher.clone(),
            attachment_ids,
        });
    }

    let cipher_key = Cipher::decrypt_cipher_key(ctx, key, &cipher.key)?;
    let mut repaired = cipher.clone();
    let mut walker = FieldWalker {
        ctx: &mut *ctx,
        key: cipher_key,
        strip: true,
        attempted: 0,
        failures: vec![],
    };
    walker.walk(&mut repaired);
    let name_failed = walker.failures.iter().any(|f| f.field == "name");

    if name_failed {
        repaired.name = Some(replacement_name.to_string().encrypt(ctx, cipher_key)?);
    }
    // The server stores `data` verbatim when it is sent. For a field-level cipher it is a copy of
    // the encrypted fields, and would restore the values just removed.
    repaired.data = None;

    Ok(RemovalResult {
        cipher: repaired,
        attachment_ids,
    })
}

/// Error from [`remove_undecryptable_fields`].
#[derive(Debug, thiserror::Error)]
pub enum RemoveFieldsError {
    /// The cipher can't have fields removed.
    #[error("Undecryptable fields can't be removed: {0}")]
    NotRepairable(NotRepairableReason),
    /// Encrypting the replacement name failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

#[cfg(test)]
pub(crate) mod tests {
    use bitwarden_core::key_management::create_test_crypto_with_user_key;
    use bitwarden_crypto::{KeyStore, SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;
    use crate::{
        Attachment, CipherRepromptType, CipherType, EncryptMode, FieldType, FieldView,
        LoginUriView, LoginView, PasswordHistoryView, SshKeyView,
    };

    pub(crate) fn user_key_store() -> KeyStore<KeySlotIds> {
        create_test_crypto_with_user_key(SymmetricCryptoKey::make(
            SymmetricKeyAlgorithm::Aes256CbcHmac,
        ))
    }

    /// A value encrypted under an unrelated key, which no test key store can decrypt.
    pub(crate) fn foreign_enc_string() -> EncString {
        let other = user_key_store();
        let mut ctx = other.context();
        "foreign"
            .to_string()
            .encrypt(&mut ctx, SymmetricKeySlotId::User)
            .unwrap()
    }

    pub(crate) fn login_view() -> CipherView {
        CipherView {
            partial: false,
            r#type: CipherType::Login,
            login: Some(LoginView {
                username: Some("username".to_string()),
                password: Some("password".to_string()),
                password_revision_date: None,
                uris: Some(vec![
                    LoginUriView {
                        uri: Some("https://one.example".to_string()),
                        r#match: None,
                        uri_checksum: None,
                    },
                    LoginUriView {
                        uri: Some("https://two.example".to_string()),
                        r#match: None,
                        uri_checksum: None,
                    },
                ]),
                totp: None,
                autofill_on_page_load: None,
                http_authentication_enabled: None,
                fido2_credentials: None,
            }),
            id: Some("fd411a1a-fec8-4070-985d-0e6560860e69".parse().unwrap()),
            organization_id: None,
            folder_id: None,
            collection_ids: vec![],
            key: None,
            name: "Item".to_string(),
            notes: Some("notes".to_string()),
            identity: None,
            card: None,
            secure_note: None,
            ssh_key: None,
            bank_account: None,
            drivers_license: None,
            passport: None,
            favorite: true,
            reprompt: CipherRepromptType::None,
            organization_use_totp: true,
            edit: true,
            permissions: None,
            view_password: true,
            local_data: None,
            attachments: None,
            attachment_decryption_failures: None,
            fields: Some(vec![FieldView {
                name: Some("field name".to_string()),
                value: Some("field value".to_string()),
                r#type: FieldType::Text,
                linked_id: None,
            }]),
            password_history: Some(vec![
                PasswordHistoryView {
                    password: "old one".to_string(),
                    last_used_date: "2024-01-30T17:55:36.150Z".parse().unwrap(),
                },
                PasswordHistoryView {
                    password: "old two".to_string(),
                    last_used_date: "2024-01-30T17:55:36.150Z".parse().unwrap(),
                },
            ]),
            creation_date: "2024-01-30T17:55:36.150Z".parse().unwrap(),
            deleted_date: None,
            revision_date: "2024-01-30T17:55:36.150Z".parse().unwrap(),
            archived_date: None,
        }
    }

    pub(crate) fn encrypt(store: &KeyStore<KeySlotIds>, view: CipherView) -> Cipher {
        let mut cipher: Cipher = store.encrypt(EncryptMode::Legacy(view)).unwrap();
        // Field-level ciphers from the server carry a copy of their encrypted fields in `data`.
        cipher.data = Some("{\"name\":\"stale copy\"}".to_string());
        cipher
    }

    fn inspect(store: &KeyStore<KeySlotIds>, cipher: &Cipher) -> CipherDecryptionReport {
        inspect_cipher(cipher, &mut store.context(), SymmetricKeySlotId::User)
    }

    fn fields(report: &CipherDecryptionReport) -> Vec<(&str, Option<u32>)> {
        report
            .undecryptable_fields
            .iter()
            .map(|f| (f.field.as_str(), f.index))
            .collect()
    }

    #[test]
    fn reports_a_healthy_cipher_as_decryptable() {
        let store = user_key_store();
        let cipher = encrypt(&store, login_view());

        let report = inspect(&store, &cipher);

        assert_eq!(report.status, CipherDecryptionStatus::Decryptable);
        assert!(report.undecryptable_fields.is_empty());
        assert!(!report.fields_removable);
        assert_eq!(report.cipher_id, cipher.id);
    }

    #[test]
    fn names_a_failing_field_that_lenient_decryption_hides_and_strict_decryption_rejects() {
        let store = user_key_store();
        let mut cipher = encrypt(&store, login_view());
        cipher.login.as_mut().unwrap().password = Some(foreign_enc_string());

        let lenient: CipherView = store.decrypt(&cipher).unwrap();
        assert!(lenient.login.unwrap().password.is_none());
        assert!(
            store
                .decrypt::<_, _, CipherView>(&StrictDecrypt(cipher.clone()))
                .is_err()
        );

        let report = inspect(&store, &cipher);

        assert_eq!(report.status, CipherDecryptionStatus::PartiallyDecryptable);
        assert_eq!(fields(&report), vec![("login.password", None)]);
        assert!(report.undecryptable_fields[0].removable);
        assert!(!report.undecryptable_fields[0].error.is_empty());
        assert!(report.fields_removable);
    }

    #[test]
    fn reports_list_entries_by_position() {
        let store = user_key_store();
        let mut cipher = encrypt(&store, login_view());
        cipher.login.as_mut().unwrap().uris.as_mut().unwrap()[1].uri = Some(foreign_enc_string());
        cipher.fields.as_mut().unwrap()[0].value = Some(foreign_enc_string());
        cipher.password_history.as_mut().unwrap()[0].password = foreign_enc_string();

        let report = inspect(&store, &cipher);

        assert_eq!(
            fields(&report),
            vec![
                ("login.uris", Some(1)),
                ("fields.value", Some(0)),
                ("passwordHistory", Some(0)),
            ]
        );
    }

    #[test]
    fn reports_an_undecryptable_cipher_key_as_undecryptable() {
        let store = user_key_store();
        let mut cipher = encrypt(&store, login_view());
        cipher.key = Some(foreign_enc_string());

        let report = inspect(&store, &cipher);

        assert_eq!(report.status, CipherDecryptionStatus::Undecryptable);
        assert!(report.error.is_some());
        assert!(report.undecryptable_fields.is_empty());
        assert!(!report.fields_removable);
    }

    #[test]
    fn reports_a_cipher_whose_every_value_fails_as_undecryptable() {
        let store = user_key_store();
        let mut view = login_view();
        view.notes = None;
        view.fields = None;
        view.password_history = None;
        view.login.as_mut().unwrap().uris = None;
        let mut cipher = encrypt(&store, view);
        cipher.name = Some(foreign_enc_string());
        let login = cipher.login.as_mut().unwrap();
        login.username = Some(foreign_enc_string());
        login.password = Some(foreign_enc_string());

        let report = inspect(&store, &cipher);

        assert_eq!(report.status, CipherDecryptionStatus::Undecryptable);
        assert_eq!(report.undecryptable_fields.len(), 3);
        assert!(!report.fields_removable);
    }

    #[test]
    fn marks_a_failing_ssh_private_key_as_not_removable() {
        let store = user_key_store();
        let mut view = login_view();
        view.r#type = CipherType::SshKey;
        view.login = None;
        view.ssh_key = Some(SshKeyView {
            private_key: "private".to_string(),
            public_key: "public".to_string(),
            fingerprint: "fingerprint".to_string(),
        });
        let mut cipher = encrypt(&store, view);
        cipher.ssh_key.as_mut().unwrap().private_key = foreign_enc_string();

        let report = inspect(&store, &cipher);

        assert_eq!(report.status, CipherDecryptionStatus::PartiallyDecryptable);
        assert_eq!(fields(&report), vec![("sshKey.privateKey", None)]);
        assert!(!report.fields_removable);
        assert!(matches!(
            remove_undecryptable_fields(
                &cipher,
                &mut store.context(),
                SymmetricKeySlotId::User,
                "x"
            ),
            Err(RemoveFieldsError::NotRepairable(
                NotRepairableReason::FieldNotRemovable
            ))
        ));
    }

    #[test]
    fn reports_undecryptable_attachments_with_their_ids() {
        let store = user_key_store();
        let mut cipher = encrypt(&store, login_view());
        cipher.attachments = Some(vec![Attachment {
            id: Some("attachment-1".to_string()),
            url: None,
            size: None,
            size_name: None,
            file_name: Some(foreign_enc_string()),
            key: None,
        }]);

        let report = inspect(&store, &cipher);

        assert_eq!(fields(&report), vec![("attachments", Some(0))]);
        assert_eq!(
            report.undecryptable_fields[0].attachment_id.as_deref(),
            Some("attachment-1")
        );
        assert!(report.fields_removable);

        let removal = remove_undecryptable_fields(
            &cipher,
            &mut store.context(),
            SymmetricKeySlotId::User,
            "x",
        )
        .unwrap();
        assert_eq!(removal.attachment_ids, vec!["attachment-1".to_string()]);
    }

    #[test]
    fn removes_only_the_failing_values_and_keeps_the_rest_unchanged() {
        let store = user_key_store();
        let original = encrypt(&store, login_view());
        let mut cipher = original.clone();
        cipher.name = Some(foreign_enc_string());
        cipher.login.as_mut().unwrap().password = Some(foreign_enc_string());
        cipher.login.as_mut().unwrap().uris.as_mut().unwrap()[0].uri = Some(foreign_enc_string());
        cipher.fields.as_mut().unwrap()[0].value = Some(foreign_enc_string());
        cipher.password_history.as_mut().unwrap()[1].password = foreign_enc_string();

        let removal = remove_undecryptable_fields(
            &cipher,
            &mut store.context(),
            SymmetricKeySlotId::User,
            "Recovered item",
        )
        .unwrap();
        let repaired = removal.cipher;

        // Values that decrypted are carried over exactly, with no re-encryption.
        let login = repaired.login.as_ref().unwrap();
        let original_login = original.login.as_ref().unwrap();
        assert_eq!(
            login.username.as_ref().map(ToString::to_string),
            original_login.username.as_ref().map(ToString::to_string)
        );
        assert_eq!(
            repaired.key.as_ref().map(ToString::to_string),
            original.key.as_ref().map(ToString::to_string)
        );
        assert_eq!(
            repaired.notes.as_ref().map(ToString::to_string),
            original.notes.as_ref().map(ToString::to_string)
        );
        assert_eq!(
            repaired.fields.as_ref().unwrap()[0]
                .name
                .as_ref()
                .map(ToString::to_string),
            original.fields.as_ref().unwrap()[0]
                .name
                .as_ref()
                .map(ToString::to_string)
        );
        assert_eq!(repaired.favorite, original.favorite);
        assert_eq!(repaired.revision_date, original.revision_date);

        // Failing values are gone, and the stale `data` copy can't restore them.
        assert!(login.password.is_none());
        assert!(repaired.fields.as_ref().unwrap()[0].value.is_none());
        assert_eq!(login.uris.as_ref().unwrap().len(), 1);
        assert_eq!(repaired.password_history.as_ref().unwrap().len(), 1);
        assert!(repaired.data.is_none());
        assert!(removal.attachment_ids.is_empty());

        let view: CipherView = store.decrypt(&StrictDecrypt(repaired.clone())).unwrap();
        assert_eq!(view.name, "Recovered item");
        assert_eq!(
            view.login.as_ref().unwrap().username.as_deref(),
            Some("username")
        );
        assert_eq!(
            view.login.as_ref().unwrap().uris.as_ref().unwrap()[0]
                .uri
                .as_deref(),
            Some("https://two.example")
        );
        assert_eq!(
            view.password_history.as_ref().unwrap()[0].password,
            "old one"
        );
        assert_eq!(
            inspect(&store, &repaired).status,
            CipherDecryptionStatus::Decryptable
        );
    }

    #[test]
    fn refuses_to_remove_fields_from_healthy_or_undecryptable_ciphers() {
        let store = user_key_store();
        let healthy = encrypt(&store, login_view());
        let mut broken = healthy.clone();
        broken.key = Some(foreign_enc_string());

        assert!(matches!(
            remove_undecryptable_fields(
                &healthy,
                &mut store.context(),
                SymmetricKeySlotId::User,
                "x"
            ),
            Err(RemoveFieldsError::NotRepairable(
                NotRepairableReason::NothingToRemove
            ))
        ));
        assert!(matches!(
            remove_undecryptable_fields(
                &broken,
                &mut store.context(),
                SymmetricKeySlotId::User,
                "x"
            ),
            Err(RemoveFieldsError::NotRepairable(
                NotRepairableReason::Undecryptable
            ))
        ));
    }
}
