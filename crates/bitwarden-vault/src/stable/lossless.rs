//! The lossless rule for full-item writes through the stable API.
//!
//! [`Item`] models a subset of [`CipherView`]. Writing a full [`Item`] replaces the content of the
//! stored item, so any content [`Item`] cannot represent would be erased. A write is therefore only
//! allowed when the stored item survives a round trip: projecting it down to an [`Item`] and
//! applying that [`Item`] back over the stored item must give the stored item unchanged.
//!
//! Fields of [`CipherView`] fall into three groups in [`apply_item`]:
//! - content modeled by [`Item`]: taken from the [`Item`];
//! - content not modeled by [`Item`]: reset to its empty value, which is what the round trip
//!   detects;
//! - metadata owned by the server or the SDK (ids, keys, permissions, dates, password history):
//!   kept from the stored item.
//!
//! Both [`apply_item`] and [`unsupported_fields`] destructure [`CipherView`] and [`LoginView`]
//! exhaustively, so a field added to either type fails to compile here until it is put in one of
//! the three groups.

use crate::{
    CipherRepromptType, CipherType, CipherView, LoginUriView, LoginView, SecureNoteType,
    SecureNoteView,
    stable::{Item, ItemKind, Login},
};

/// Returns the [`CipherView`] that writing `item` over `stored` produces.
pub(super) fn apply_item(item: &Item, stored: &CipherView) -> CipherView {
    let CipherView {
        id,
        organization_id,
        folder_id: _,
        collection_ids,
        key,
        name: _,
        notes: _,
        r#type: stored_type,
        login: stored_login,
        identity: _,
        card: _,
        secure_note: _,
        ssh_key: _,
        bank_account: _,
        drivers_license: _,
        passport: _,
        favorite: _,
        reprompt: _,
        organization_use_totp,
        edit,
        permissions,
        view_password,
        local_data,
        attachments,
        attachment_decryption_failures,
        fields,
        password_history,
        creation_date,
        deleted_date,
        revision_date,
        archived_date,
        partial,
    } = stored;

    let (r#type, login, secure_note) = match &item.kind {
        // A login item stored without login data reads as an empty login; keep it without data.
        ItemKind::Login(login) if stored_login.is_none() && *login == Login::default() => {
            (CipherType::Login, None, None)
        }
        ItemKind::Login(login) => (
            CipherType::Login,
            Some(apply_login(login, stored_login.as_ref())),
            None,
        ),
        ItemKind::SecureNote => (
            CipherType::SecureNote,
            None,
            Some(SecureNoteView {
                r#type: SecureNoteType::Generic,
            }),
        ),
        // The kind-specific data of an unsupported kind is not modeled, so it is reset.
        ItemKind::Unsupported => (*stored_type, None, None),
    };

    CipherView {
        id: *id,
        organization_id: *organization_id,
        folder_id: item.folder_id,
        collection_ids: collection_ids.clone(),
        key: key.clone(),
        name: item.name.clone(),
        notes: item.notes.clone(),
        r#type,
        login,
        identity: None,
        card: None,
        secure_note,
        ssh_key: None,
        bank_account: None,
        drivers_license: None,
        passport: None,
        favorite: item.favorite,
        reprompt: CipherRepromptType::None,
        organization_use_totp: *organization_use_totp,
        edit: *edit,
        permissions: *permissions,
        view_password: *view_password,
        local_data: local_data.clone(),
        attachments: empty_like(attachments),
        attachment_decryption_failures: attachment_decryption_failures.clone(),
        fields: empty_like(fields),
        password_history: password_history.clone(),
        creation_date: *creation_date,
        deleted_date: *deleted_date,
        revision_date: item.revision_date.unwrap_or(*revision_date),
        archived_date: *archived_date,
        partial: *partial,
    }
}

fn apply_login(login: &Login, stored: Option<&LoginView>) -> LoginView {
    let stored_uris = stored.and_then(|l| l.uris.as_ref());
    let uris = if login.uris.is_empty() {
        // `None` and `Some([])` both mean "no URIs"; keep whichever the stored item uses.
        stored_uris.filter(|u| u.is_empty()).cloned()
    } else {
        Some(
            login
                .uris
                .iter()
                .map(|u| LoginUriView {
                    uri: u.uri.clone(),
                    r#match: u.match_type.map(Into::into),
                    // Derived from `uri`; regenerated when the cipher is encrypted.
                    uri_checksum: None,
                })
                .collect(),
        )
    };

    LoginView {
        username: login.username.clone(),
        password: login.password.clone(),
        // Maintained by the edit operation when the password changes.
        password_revision_date: stored.and_then(|l| l.password_revision_date),
        uris,
        totp: login.totp.clone(),
        autofill_on_page_load: None,
        http_authentication_enabled: None,
        fido2_credentials: stored.and_then(|l| empty_like(&l.fido2_credentials)),
    }
}

/// Returns the empty value of an unmodeled list field. `None` and `Some([])` both mean "empty",
/// so whichever the stored item uses is kept.
fn empty_like<T>(stored: &Option<Vec<T>>) -> Option<Vec<T>> {
    match stored {
        Some(values) if values.is_empty() => Some(Vec::new()),
        _ => None,
    }
}

/// Returns the names of the content fields of `stored` that a full write through [`Item`] would
/// erase. Empty when the write is lossless.
pub(super) fn unsupported_fields(stored: &CipherView) -> Vec<&'static str> {
    let round_tripped = apply_item(&Item::from(stored), stored);

    let CipherView {
        id,
        organization_id,
        folder_id,
        collection_ids,
        key,
        name,
        notes,
        r#type,
        login,
        identity,
        card,
        secure_note,
        ssh_key,
        bank_account,
        drivers_license,
        passport,
        favorite,
        reprompt,
        organization_use_totp,
        edit,
        permissions,
        view_password,
        local_data,
        attachments,
        attachment_decryption_failures,
        fields,
        password_history,
        creation_date,
        deleted_date,
        revision_date,
        archived_date,
        partial,
    } = stored;

    let mut lost = Vec::new();
    let mut check = |name: &'static str, unchanged: bool| {
        if !unchanged {
            lost.push(name);
        }
    };

    check("id", *id == round_tripped.id);
    check(
        "organization_id",
        *organization_id == round_tripped.organization_id,
    );
    check("folder_id", *folder_id == round_tripped.folder_id);
    check(
        "collection_ids",
        *collection_ids == round_tripped.collection_ids,
    );
    check("key", *key == round_tripped.key);
    check("name", *name == round_tripped.name);
    check("notes", *notes == round_tripped.notes);
    check("type", *r#type == round_tripped.r#type);
    check("identity", *identity == round_tripped.identity);
    check("card", *card == round_tripped.card);
    check("secure_note", *secure_note == round_tripped.secure_note);
    check("ssh_key", *ssh_key == round_tripped.ssh_key);
    check("bank_account", *bank_account == round_tripped.bank_account);
    check(
        "drivers_license",
        *drivers_license == round_tripped.drivers_license,
    );
    check("passport", *passport == round_tripped.passport);
    check("favorite", *favorite == round_tripped.favorite);
    check("reprompt", *reprompt == round_tripped.reprompt);
    check(
        "organization_use_totp",
        *organization_use_totp == round_tripped.organization_use_totp,
    );
    check("edit", *edit == round_tripped.edit);
    check("permissions", *permissions == round_tripped.permissions);
    check(
        "view_password",
        *view_password == round_tripped.view_password,
    );
    check("local_data", *local_data == round_tripped.local_data);
    check("attachments", *attachments == round_tripped.attachments);
    check(
        "attachment_decryption_failures",
        *attachment_decryption_failures == round_tripped.attachment_decryption_failures,
    );
    check("fields", *fields == round_tripped.fields);
    check(
        "password_history",
        *password_history == round_tripped.password_history,
    );
    check(
        "creation_date",
        *creation_date == round_tripped.creation_date,
    );
    check("deleted_date", *deleted_date == round_tripped.deleted_date);
    check(
        "revision_date",
        *revision_date == round_tripped.revision_date,
    );
    check(
        "archived_date",
        *archived_date == round_tripped.archived_date,
    );
    check("partial", *partial == round_tripped.partial);

    match (login, &round_tripped.login) {
        (Some(stored_login), Some(round_tripped_login)) => {
            lost.extend(unsupported_login_fields(stored_login, round_tripped_login));
        }
        (None, None) => {}
        _ => lost.push("login"),
    }

    lost
}

fn unsupported_login_fields(stored: &LoginView, round_tripped: &LoginView) -> Vec<&'static str> {
    let LoginView {
        username,
        password,
        password_revision_date,
        uris,
        totp,
        autofill_on_page_load,
        http_authentication_enabled,
        fido2_credentials,
    } = stored;

    let mut lost = Vec::new();
    let mut check = |name: &'static str, unchanged: bool| {
        if !unchanged {
            lost.push(name);
        }
    };

    check("login.username", *username == round_tripped.username);
    check("login.password", *password == round_tripped.password);
    check(
        "login.password_revision_date",
        *password_revision_date == round_tripped.password_revision_date,
    );
    check(
        "login.uris",
        uris_without_checksums(uris.as_deref())
            == uris_without_checksums(round_tripped.uris.as_deref()),
    );
    check("login.totp", *totp == round_tripped.totp);
    check(
        "login.autofill_on_page_load",
        *autofill_on_page_load == round_tripped.autofill_on_page_load,
    );
    check(
        "login.http_authentication_enabled",
        *http_authentication_enabled == round_tripped.http_authentication_enabled,
    );
    check(
        "login.fido2_credentials",
        *fido2_credentials == round_tripped.fido2_credentials,
    );

    lost
}

/// The URI checksum is derived from the URI, so it is left out of the comparison.
fn uris_without_checksums(uris: Option<&[LoginUriView]>) -> Option<Vec<LoginUriView>> {
    uris.map(|uris| {
        uris.iter()
            .map(|u| LoginUriView {
                uri: u.uri.clone(),
                r#match: u.r#match,
                uri_checksum: None,
            })
            .collect()
    })
}
