use chrono::{DateTime, Utc};

use super::{
    Item, ItemKind, Login, LoginUri, UriMatchType,
    lossless::{apply_item, unsupported_fields},
};
use crate::{
    CardView, CipherRepromptType, CipherType, CipherView, Fido2CredentialView, FieldType,
    FieldView, LoginUriView, LoginView, PasswordHistoryView, SecureNoteType, SecureNoteView,
};

fn date(s: &str) -> DateTime<Utc> {
    s.parse().expect("valid test date")
}

fn login_cipher() -> CipherView {
    CipherView {
        partial: false,
        id: Some("5faa9684-c793-4a2d-8a12-b33900187097".parse().unwrap()),
        organization_id: None,
        folder_id: Some("c67f8c84-0ad4-4b2b-8a52-b33900187098".parse().unwrap()),
        collection_ids: vec![],
        key: None,
        name: "Example".to_string(),
        notes: Some("some notes".to_string()),
        r#type: CipherType::Login,
        login: Some(LoginView {
            username: Some("user@example.com".to_string()),
            password: Some("hunter2".to_string()),
            password_revision_date: Some(date("2025-02-01T00:00:00Z")),
            uris: Some(vec![LoginUriView {
                uri: Some("https://example.com".to_string()),
                r#match: Some(crate::UriMatchType::Host),
                uri_checksum: Some("checksum-from-server".to_string()),
            }]),
            totp: Some("JBSWY3DPEHPK3PXP".to_string()),
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: None,
        }),
        identity: None,
        card: None,
        secure_note: None,
        ssh_key: None,
        bank_account: None,
        passport: None,
        drivers_license: None,
        favorite: true,
        reprompt: CipherRepromptType::None,
        organization_use_totp: true,
        edit: true,
        permissions: None,
        view_password: true,
        local_data: None,
        attachments: None,
        attachment_decryption_failures: None,
        fields: None,
        password_history: Some(vec![PasswordHistoryView {
            password: "old-password".to_string(),
            last_used_date: date("2025-01-15T00:00:00Z"),
        }]),
        creation_date: date("2025-01-01T00:00:00Z"),
        deleted_date: None,
        revision_date: date("2025-02-01T00:00:00Z"),
        archived_date: None,
    }
}

fn fido2_credential() -> Fido2CredentialView {
    Fido2CredentialView {
        credential_id: "credential".to_string(),
        key_type: "public-key".to_string(),
        key_algorithm: "ECDSA".to_string(),
        key_curve: "P-256".to_string(),
        key_value: "key".to_string(),
        rp_id: "example.com".to_string(),
        user_handle: None,
        user_name: None,
        counter: "0".to_string(),
        rp_name: None,
        user_display_name: None,
        discoverable: "true".to_string(),
        creation_date: date("2025-01-01T00:00:00Z"),
    }
}

#[test]
fn reads_login_item() {
    let item = Item::from(&login_cipher());

    assert_eq!(item.name, "Example");
    assert_eq!(item.notes.as_deref(), Some("some notes"));
    assert!(item.favorite);
    assert_eq!(item.revision_date, Some(date("2025-02-01T00:00:00Z")));

    let ItemKind::Login(login) = item.kind else {
        panic!("expected a login, got {:?}", item.kind);
    };
    assert_eq!(login.username.as_deref(), Some("user@example.com"));
    assert_eq!(login.password.as_deref(), Some("hunter2"));
    assert_eq!(login.totp.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(
        login.uris,
        vec![LoginUri {
            uri: Some("https://example.com".to_string()),
            match_type: Some(UriMatchType::Host),
        }]
    );
}

#[test]
fn reads_unmodeled_kind_as_unsupported() {
    let mut cipher = login_cipher();
    cipher.r#type = CipherType::Card;
    cipher.login = None;
    cipher.card = Some(CardView {
        cardholder_name: Some("Jane Doe".to_string()),
        exp_month: None,
        exp_year: None,
        code: None,
        brand: None,
        number: Some("4111111111111111".to_string()),
    });

    let item = Item::from(&cipher);

    assert_eq!(item.kind, ItemKind::Unsupported);
    assert_eq!(item.name, "Example");
}

#[test]
fn login_debug_redacts_secrets() {
    let ItemKind::Login(login) = Item::from(&login_cipher()).kind else {
        panic!("expected a login");
    };

    let debug = format!("{login:?}");

    assert!(!debug.contains("hunter2"), "{debug}");
    assert!(!debug.contains("JBSWY3DPEHPK3PXP"), "{debug}");
}

#[test]
fn login_with_only_modeled_data_is_lossless() {
    assert_eq!(unsupported_fields(&login_cipher()), Vec::<&str>::new());
}

#[test]
fn secure_note_is_lossless() {
    let mut cipher = login_cipher();
    cipher.r#type = CipherType::SecureNote;
    cipher.login = None;
    cipher.secure_note = Some(SecureNoteView {
        r#type: SecureNoteType::Generic,
    });

    assert_eq!(unsupported_fields(&cipher), Vec::<&str>::new());
}

#[test]
fn passkey_is_reported_as_unsupported() {
    let mut cipher = login_cipher();
    cipher.login.as_mut().unwrap().fido2_credentials = Some(vec![fido2_credential()]);

    assert_eq!(unsupported_fields(&cipher), vec!["login.fido2_credentials"]);
}

#[test]
fn all_unmodeled_content_is_reported() {
    let mut cipher = login_cipher();
    cipher.reprompt = CipherRepromptType::Password;
    cipher.fields = Some(vec![FieldView {
        name: Some("pin".to_string()),
        value: Some("1234".to_string()),
        r#type: FieldType::Hidden,
        linked_id: None,
    }]);
    cipher.login.as_mut().unwrap().autofill_on_page_load = Some(true);

    assert_eq!(
        unsupported_fields(&cipher),
        vec!["reprompt", "fields", "login.autofill_on_page_load"]
    );
}

#[test]
fn unmodeled_kind_is_reported_as_unsupported() {
    let mut cipher = login_cipher();
    cipher.r#type = CipherType::Card;
    cipher.login = None;
    cipher.card = Some(CardView {
        cardholder_name: Some("Jane Doe".to_string()),
        exp_month: None,
        exp_year: None,
        code: None,
        brand: None,
        number: None,
    });

    assert_eq!(unsupported_fields(&cipher), vec!["card"]);
}

#[test]
fn applying_an_edited_item_changes_content_and_keeps_metadata() {
    let stored = login_cipher();
    let mut item = Item::from(&stored);
    item.name = "Renamed".to_string();
    item.favorite = false;
    let ItemKind::Login(login) = &mut item.kind else {
        panic!("expected a login");
    };
    login.password = Some("new-password".to_string());
    login.uris.push(LoginUri::new("https://other.example.com"));

    let applied = apply_item(&item, &stored);

    assert_eq!(applied.name, "Renamed");
    assert!(!applied.favorite);
    let applied_login = applied.login.as_ref().unwrap();
    assert_eq!(applied_login.password.as_deref(), Some("new-password"));
    assert_eq!(applied_login.uris.as_ref().unwrap().len(), 2);
    // Server- and SDK-owned data is kept from the stored item.
    assert_eq!(applied.id, stored.id);
    assert_eq!(applied.creation_date, stored.creation_date);
    assert_eq!(applied.password_history, stored.password_history);
    assert_eq!(
        applied_login.password_revision_date,
        stored.login.as_ref().unwrap().password_revision_date
    );
}

#[test]
fn creating_an_item_uses_defaults_for_unset_fields() {
    let mut login = Login::new();
    login.username = Some("new-user".to_string());
    let item = Item::new("New login", ItemKind::Login(login));

    assert_eq!(item.id, None);
    assert_eq!(item.folder_id, None);
    assert_eq!(item.notes, None);
    assert!(!item.favorite);
    assert_eq!(item.revision_date, None);
}

mod client {
    use std::sync::Arc;

    use bitwarden_core::{Client, client::test_accounts::test_bitwarden_com_account};
    use bitwarden_state::repository::Repository;
    use bitwarden_test::MemoryRepository;

    use super::{fido2_credential, login_cipher, unsupported_fields};
    use crate::{
        Cipher, VaultClientExt,
        stable::{EditItemError, GetItemError, ItemKind, VaultClient},
    };

    /// Returns a stable client for an unlocked test account whose local vault holds `cipher`.
    async fn client_with_stored(cipher: crate::CipherView) -> VaultClient {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let repository = Arc::new(MemoryRepository::<Cipher>::default());
        client
            .platform()
            .state()
            .register_client_managed(repository.clone());

        let id = cipher.id.expect("test cipher has an id");
        let encrypted = client
            .vault()
            .ciphers()
            .encrypt(cipher)
            .await
            .expect("test cipher encrypts");
        repository
            .set(id, encrypted.cipher)
            .await
            .expect("test cipher is stored");

        VaultClient::from_internal(client.vault())
    }

    #[tokio::test]
    async fn get_item_reads_from_local_vault() {
        let stored = login_cipher();
        let id = stored.id.unwrap();
        let client = client_with_stored(stored).await;

        let item = client.get_item(id).await.unwrap();

        assert_eq!(item.id, Some(id));
        assert_eq!(item.name, "Example");
        assert!(matches!(item.kind, ItemKind::Login(_)));
    }

    #[tokio::test]
    async fn get_item_reports_unknown_id_as_not_found() {
        let client = client_with_stored(login_cipher()).await;
        let unknown = "00000000-0000-0000-0000-000000000001".parse().unwrap();

        let result = client.get_item(unknown).await;

        assert!(
            matches!(result, Err(GetItemError::NotFound(id)) if id == unknown),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn edit_item_refuses_to_erase_a_passkey() {
        let mut stored = login_cipher();
        stored.login.as_mut().unwrap().fido2_credentials = Some(vec![fido2_credential()]);
        let id = stored.id.unwrap();
        let client = client_with_stored(stored).await;

        let mut item = client.get_item(id).await.unwrap();
        item.name = "Renamed".to_string();
        let error = client.edit_item(&item).await.unwrap_err();

        assert_eq!(
            error.to_string(),
            format!(
                "item {id} has data not supported by this API version: login.fido2_credentials"
            )
        );
    }

    /// Decrypting normalizes some absent lists to empty ones; the lossless rule must not report
    /// those as data.
    #[tokio::test]
    async fn decrypted_login_with_only_modeled_data_is_lossless() {
        let stored = login_cipher();
        let id = stored.id.unwrap();
        let client = client_with_stored(stored).await;

        let decrypted = client.internal.ciphers().get(id).await.unwrap();

        assert_eq!(unsupported_fields(&decrypted), Vec::<&str>::new());
    }

    #[tokio::test]
    async fn edit_item_requires_an_id() {
        let client = client_with_stored(login_cipher()).await;
        let item = crate::stable::Item::new("New", ItemKind::SecureNote);

        let result = client.edit_item(&item).await;

        assert!(
            matches!(result, Err(EditItemError::MissingId)),
            "{result:?}"
        );
    }
}
