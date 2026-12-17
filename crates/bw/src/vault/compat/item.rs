//! Frozen DTOs for the TypeScript CLI's `CipherResponse`.
//!
//! Field order and the choice between an absent key and `null` follow the TypeScript output
//! exactly, as recorded in the snapshots. Optional values use two conventions:
//! - `Option<T>` with `skip_serializing_if`: the key is absent when `None`, like a TypeScript
//!   `undefined`.
//! - `Option<Option<T>>`: the key is absent when `None` and `null` when `Some(None)`. Used where
//!   the TypeScript CLI writes an explicit `null`, such as redacted secrets.

use bitwarden_vault::{
    AttachmentView, CardView, CipherType, CipherView, Fido2CredentialView, FieldType, FieldView,
    IdentityView, LoginUriView, LoginView, PasswordHistoryView, SecureNoteView, SshKeyView,
};
use chrono::{DateTime, SecondsFormat, Utc};
use color_eyre::eyre::{Report, eyre};
use serde::Serialize;

/// `bw get item` output.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ItemResponse {
    #[serde(rename = "type")]
    item_type: u8,
    favorite: bool,
    reprompt: u8,
    id: Option<String>,
    collection_ids: Vec<String>,
    object: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder_id: Option<String>,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
    fields: Vec<FieldResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<LoginResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_note: Option<SecureNoteResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<CardResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<IdentityResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<SshKeyResponse>,
    /// Absent when the user may not view passwords.
    #[serde(skip_serializing_if = "Option::is_none")]
    password_history: Option<Vec<PasswordHistoryResponse>>,
    creation_date: String,
    revision_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived_date: Option<String>,
    attachments: Vec<AttachmentResponse>,
}

impl TryFrom<&CipherView> for ItemResponse {
    type Error = Report;

    fn try_from(view: &CipherView) -> Result<Self, Self::Error> {
        let can_view_password = view.view_password;

        let mut response = Self {
            item_type: view.r#type as u8,
            favorite: view.favorite,
            reprompt: view.reprompt as u8,
            id: view.id.map(|id| id.to_string()),
            collection_ids: view
                .collection_ids
                .iter()
                .map(|id| id.to_string())
                .collect(),
            object: "item",
            organization_id: view.organization_id.map(|id| id.to_string()),
            folder_id: view.folder_id.map(|id| id.to_string()),
            name: view.name.clone(),
            notes: view.notes.clone(),
            fields: view
                .fields
                .iter()
                .flatten()
                .map(|f| FieldResponse::new(f, can_view_password))
                .collect(),
            login: None,
            secure_note: None,
            card: None,
            identity: None,
            ssh_key: None,
            password_history: can_view_password.then(|| {
                view.password_history
                    .iter()
                    .flatten()
                    .map(PasswordHistoryResponse::from)
                    .collect()
            }),
            creation_date: js_date(&view.creation_date),
            revision_date: js_date(&view.revision_date),
            deleted_date: view.deleted_date.as_ref().map(js_date),
            archived_date: view.archived_date.as_ref().map(js_date),
            attachments: view
                .attachments
                .iter()
                .flatten()
                .map(AttachmentResponse::from)
                .collect(),
        };

        let missing = || eyre!("item of type {:?} has no data for its type", view.r#type);
        match view.r#type {
            CipherType::Login => {
                let login = view.login.as_ref().ok_or_else(missing)?;
                response.login = Some(LoginResponse::new(login, can_view_password));
            }
            CipherType::SecureNote => {
                let note = view.secure_note.as_ref().ok_or_else(missing)?;
                response.secure_note = Some(SecureNoteResponse::from(note));
            }
            CipherType::Card => {
                let card = view.card.as_ref().ok_or_else(missing)?;
                response.card = Some(CardResponse::from(card));
            }
            CipherType::Identity => {
                let identity = view.identity.as_ref().ok_or_else(missing)?;
                response.identity = Some(IdentityResponse::from(identity));
            }
            CipherType::SshKey => {
                let ssh_key = view.ssh_key.as_ref().ok_or_else(missing)?;
                response.ssh_key = Some(SshKeyResponse::from(ssh_key));
            }
            CipherType::BankAccount | CipherType::DriversLicense | CipherType::Passport => {
                return Err(eyre!(
                    "items of type {:?} are not supported by this CLI version yet",
                    view.r#type
                ));
            }
        }

        Ok(response)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FieldResponse {
    #[serde(rename = "type")]
    field_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// `null` for a hidden field the user may not view.
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    linked_id: Option<u32>,
}

impl FieldResponse {
    fn new(field: &FieldView, can_view_password: bool) -> Self {
        let redact = !can_view_password && field.r#type == FieldType::Hidden;
        Self {
            field_type: field.r#type as u8,
            name: field.name.clone(),
            value: if redact {
                Some(None)
            } else {
                field.value.clone().map(Some)
            },
            linked_id: field.linked_id.map(u32::from),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginResponse {
    uris: Vec<LoginUriResponse>,
    fido2_credentials: Vec<Fido2CredentialResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    /// `null` when the user may not view passwords.
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<Option<String>>,
    /// `null` when the user may not view passwords.
    #[serde(skip_serializing_if = "Option::is_none")]
    totp: Option<Option<String>>,
    /// Always present; `null` when the password was never changed.
    password_revision_date: Option<String>,
}

impl LoginResponse {
    fn new(login: &LoginView, can_view_password: bool) -> Self {
        let secret = |value: &Option<String>| {
            if can_view_password {
                value.clone().map(Some)
            } else {
                Some(None)
            }
        };
        Self {
            uris: login
                .uris
                .iter()
                .flatten()
                .map(LoginUriResponse::from)
                .collect(),
            fido2_credentials: login
                .fido2_credentials
                .iter()
                .flatten()
                .map(Fido2CredentialResponse::from)
                .collect(),
            username: login.username.clone(),
            password: secret(&login.password),
            totp: secret(&login.totp),
            password_revision_date: login.password_revision_date.as_ref().map(js_date),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginUriResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    match_type: Option<u8>,
}

impl From<&LoginUriView> for LoginUriResponse {
    fn from(uri: &LoginUriView) -> Self {
        Self {
            uri: uri.uri.clone(),
            match_type: uri.r#match.map(|m| m as u8),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Fido2CredentialResponse {
    credential_id: String,
    key_type: String,
    key_algorithm: String,
    key_curve: String,
    key_value: String,
    rp_id: String,
    counter: String,
    discoverable: String,
    creation_date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rp_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_display_name: Option<String>,
}

impl From<&Fido2CredentialView> for Fido2CredentialResponse {
    fn from(credential: &Fido2CredentialView) -> Self {
        Self {
            credential_id: credential.credential_id.clone(),
            key_type: credential.key_type.clone(),
            key_algorithm: credential.key_algorithm.clone(),
            key_curve: credential.key_curve.clone(),
            key_value: credential.key_value.clone(),
            rp_id: credential.rp_id.clone(),
            counter: credential.counter.clone(),
            discoverable: credential.discoverable.clone(),
            creation_date: js_date(&credential.creation_date),
            user_handle: credential.user_handle.clone(),
            user_name: credential.user_name.clone(),
            rp_name: credential.rp_name.clone(),
            user_display_name: credential.user_display_name.clone(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecureNoteResponse {
    #[serde(rename = "type")]
    note_type: u8,
}

impl From<&SecureNoteView> for SecureNoteResponse {
    fn from(note: &SecureNoteView) -> Self {
        Self {
            note_type: note.r#type as u8,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CardResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    cardholder_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp_month: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exp_year: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}

impl From<&CardView> for CardResponse {
    fn from(card: &CardView) -> Self {
        Self {
            cardholder_name: card.cardholder_name.clone(),
            brand: card.brand.clone(),
            number: card.number.clone(),
            exp_month: card.exp_month.clone(),
            exp_year: card.exp_year.clone(),
            code: card.code.clone(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IdentityResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    address3: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    postal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    company: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passport_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    license_number: Option<String>,
}

impl From<&IdentityView> for IdentityResponse {
    fn from(identity: &IdentityView) -> Self {
        Self {
            title: identity.title.clone(),
            first_name: identity.first_name.clone(),
            middle_name: identity.middle_name.clone(),
            last_name: identity.last_name.clone(),
            address1: identity.address1.clone(),
            address2: identity.address2.clone(),
            address3: identity.address3.clone(),
            city: identity.city.clone(),
            state: identity.state.clone(),
            postal_code: identity.postal_code.clone(),
            country: identity.country.clone(),
            company: identity.company.clone(),
            email: identity.email.clone(),
            phone: identity.phone.clone(),
            ssn: identity.ssn.clone(),
            username: identity.username.clone(),
            passport_number: identity.passport_number.clone(),
            license_number: identity.license_number.clone(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SshKeyResponse {
    private_key: String,
    public_key: String,
    key_fingerprint: String,
}

impl From<&SshKeyView> for SshKeyResponse {
    fn from(key: &SshKeyView) -> Self {
        Self {
            private_key: key.private_key.clone(),
            public_key: key.public_key.clone(),
            key_fingerprint: key.fingerprint.clone(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PasswordHistoryResponse {
    last_used_date: String,
    password: String,
}

impl From<&PasswordHistoryView> for PasswordHistoryResponse {
    fn from(entry: &PasswordHistoryView) -> Self {
        Self {
            last_used_date: js_date(&entry.last_used_date),
            password: entry.password.clone(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
}

impl From<&AttachmentView> for AttachmentResponse {
    fn from(attachment: &AttachmentView) -> Self {
        Self {
            id: attachment.id.clone(),
            file_name: attachment.file_name.clone(),
            size: attachment.size.clone(),
            size_name: attachment.size_name.clone(),
            url: attachment.url.clone(),
        }
    }
}

/// Formats a date like JavaScript's `Date.prototype.toJSON`.
fn js_date(date: &DateTime<Utc>) -> String {
    date.to_rfc3339_opts(SecondsFormat::Millis, true)
}
