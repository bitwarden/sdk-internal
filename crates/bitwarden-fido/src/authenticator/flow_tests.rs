//! End-to-end tests of the authenticator against an in-memory credential store.

use std::sync::Mutex;

use async_trait::async_trait;
use bitwarden_core::{Client, UserId, key_management::SymmetricKeySlotId};
use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};
use bitwarden_encoding::B64Url;
use bitwarden_vault::{
    CipherListView, CipherRepromptType, CipherType, CipherView, EncryptionContext,
    Fido2CredentialNewView, Fido2CredentialView, LoginUriView, LoginView, VaultClientExt,
};
use passkey::authenticator::UiHint;

use super::Fido2Authenticator;
use crate::{
    CheckUserOptions, CheckUserResult, Fido2CallbackError, Fido2CredentialAutofillView,
    Fido2CredentialStore, Fido2UserInterface, GetAssertionRequest, GetAssertionResult,
    MakeCredentialRequest, MakeCredentialResult, Options, PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity, guid_bytes_to_string, string_to_guid_bytes,
    types::{PublicKeyCredentialDescriptor, PublicKeyCredentialParameters, UV},
};

const RP_ID: &str = "example.com";

// P-256 private key in PKCS#8 DER, for passkeys that already exist in the vault.
const P256_KEY: &[u8] = &[
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20, 0x06, 0x76, 0x5e, 0x85, 0xe0, 0x7f, 0xef, 0x43, 0xaa, 0x17, 0xe0, 0x7a,
    0xd7, 0x85, 0x63, 0x01, 0x80, 0x70, 0x8c, 0x6c, 0x61, 0x43, 0x7d, 0xc3, 0xb1, 0xe6, 0xf9, 0x09,
    0x24, 0xeb, 0x1f, 0xf5, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0x35, 0x9a, 0x52, 0xf3, 0x82, 0x44,
    0x66, 0x5f, 0x3f, 0xe2, 0xc4, 0x0b, 0x1c, 0x16, 0x34, 0xc5, 0x60, 0x07, 0x3a, 0x25, 0xfe, 0x7e,
    0x7f, 0x7f, 0xda, 0xd4, 0x1c, 0x36, 0x90, 0x00, 0xee, 0xb1, 0x8e, 0x92, 0xb3, 0xac, 0x91, 0x7f,
    0xb1, 0x8c, 0xa4, 0x85, 0xe7, 0x03, 0x07, 0xd1, 0xf5, 0x5b, 0xd3, 0x7b, 0xc3, 0x56, 0x11, 0xdf,
    0xbc, 0x7a, 0x97, 0x70, 0x32, 0x4b, 0x3c, 0x84, 0x05, 0x71,
];

async fn test_client() -> Client {
    let client = Client::new(None);
    client
        .internal
        .init_user_id(UserId::new_v4())
        .await
        .expect("user id is not set yet");
    #[allow(deprecated)]
    client
        .internal
        .get_key_store()
        .context_mut()
        .set_symmetric_key(
            SymmetricKeySlotId::User,
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
        )
        .expect("user key can be set");
    client
}

/// An in-memory vault that records authenticator items as ciphers.
struct MemoryStore<'a> {
    client: &'a Client,
    ciphers: Mutex<Vec<CipherView>>,
    /// Keeps a record of what the SDK find_credentials() method is called with
    find_calls: Mutex<Vec<Option<Vec<Vec<u8>>>>>,
    next_id: Mutex<u32>,
    /// Makes `save_credential` fail with this message.
    save_error: Option<String>,
}

impl<'a> MemoryStore<'a> {
    fn new(client: &'a Client, ciphers: Vec<CipherView>) -> Self {
        Self {
            client,
            ciphers: Mutex::new(ciphers),
            find_calls: Mutex::new(vec![]),
            next_id: Mutex::new(100),
            save_error: None,
        }
    }

    fn ciphers(&self) -> Vec<CipherView> {
        self.ciphers.lock().unwrap().clone()
    }

    fn by_name(&self, name: &str) -> CipherView {
        self.ciphers()
            .into_iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("no item named {name}"))
    }
}

fn has_credential(cipher: &CipherView, rp_id: &str, ids: Option<&[Vec<u8>]>) -> bool {
    cipher.get_fido2_credentials().iter().any(|cred| {
        cred.rp_id == rp_id
            && ids.is_none_or(|ids| {
                string_to_guid_bytes(&cred.credential_id).is_ok_and(|id| ids.contains(&id))
            })
    })
}

#[async_trait]
impl Fido2CredentialStore for MemoryStore<'_> {
    async fn find_credentials(
        &self,
        ids: Option<Vec<Vec<u8>>>,
        rp_id: String,
        _user_handle: Option<Vec<u8>>,
    ) -> Result<Vec<CipherView>, Fido2CallbackError> {
        self.find_calls.lock().unwrap().push(ids.clone());
        let ids = ids.filter(|ids| !ids.is_empty());
        Ok(self
            .ciphers()
            .into_iter()
            .filter(|c| has_credential(c, &rp_id, ids.as_deref()))
            .collect())
    }

    async fn all_credentials(&self) -> Result<Vec<CipherListView>, Fido2CallbackError> {
        let ciphers = self.client.vault().ciphers();
        let mut encrypted = vec![];
        for view in self.ciphers() {
            encrypted.push(ciphers.encrypt(view).await.unwrap().cipher);
        }
        Ok(ciphers.decrypt_list(encrypted.into()).await.unwrap())
    }

    async fn save_credential(&self, cred: EncryptionContext) -> Result<(), Fido2CallbackError> {
        if let Some(message) = &self.save_error {
            return Err(Fido2CallbackError::Unknown(message.clone()));
        }
        let mut view = self
            .client
            .vault()
            .ciphers()
            .decrypt(cred.cipher)
            .await
            .unwrap();
        let mut ciphers = self.ciphers.lock().unwrap();
        match view.id {
            Some(id) => {
                let existing = ciphers.iter_mut().find(|c| c.id == Some(id));
                *existing.expect("updated item exists") = view;
            }
            None => {
                let mut next_id = self.next_id.lock().unwrap();
                *next_id += 1;
                view.id = Some(
                    format!("00000000-0000-0000-0000-{:012}", *next_id)
                        .parse()
                        .unwrap(),
                );
                ciphers.push(view);
            }
        }
        Ok(())
    }
}

/// What the authenticator asked the user interface to do.
#[derive(Clone, Debug, PartialEq)]
enum UiEvent {
    ExcludedCredentialFound(String),
    NoCredentialsFound,
    NewCredential { user_name: Option<String> },
    ExistingCredential(String),
    PickedFrom(Vec<String>),
}

/// How the user interface turns down a check.
#[derive(Clone, Copy, Debug)]
enum Decline {
    /// The user cancelled.
    Cancel,
    /// The check failed for another reason.
    Fail,
    /// Reports that the user wasn't present.
    Absent,
    /// The user interface can't be shown.
    NeedInterface,
}

struct RecordingUi {
    /// The item that receives a new passkey, or `None` to create a new item.
    save_to: Option<CipherView>,
    /// Name of the item to pick at sign-in, or `None` to pick the first one offered.
    pick: Option<String>,
    /// Whether the user creates a passkey anyway when told that one already exists. Clients must
    /// not offer this yet; see the exclude-list tests.
    override_excluded: bool,
    /// How the user turns down the request, or `None` to accept it. Also how the user interface
    /// stops on an excluded credential, which it cancels by default.
    decline: Option<Decline>,
    /// Whether the user cancels the credential picker.
    cancel_pick: bool,
    events: Mutex<Vec<UiEvent>>,
    /// `keyCurve` of every new credential shown to the user.
    new_key_curves: Mutex<Vec<String>>,
    /// `keyAlgorithm` of every new credential shown to the user.
    new_key_algorithms: Mutex<Vec<String>>,
}

impl RecordingUi {
    fn new() -> Self {
        Self {
            save_to: None,
            pick: None,
            override_excluded: false,
            decline: None,
            cancel_pick: false,
            events: Mutex::new(vec![]),
            new_key_curves: Mutex::new(vec![]),
            new_key_algorithms: Mutex::new(vec![]),
        }
    }

    fn events(&self) -> Vec<UiEvent> {
        self.events.lock().unwrap().clone()
    }

    fn new_key_curves(&self) -> Vec<String> {
        self.new_key_curves.lock().unwrap().clone()
    }

    fn new_key_algorithms(&self) -> Vec<String> {
        self.new_key_algorithms.lock().unwrap().clone()
    }

    fn declined(decline: Decline) -> Result<CheckUserResult, Fido2CallbackError> {
        match decline {
            Decline::Cancel => Err(Fido2CallbackError::OperationCancelled),
            Decline::Fail => Err(Fido2CallbackError::Unknown("check failed".to_string())),
            Decline::NeedInterface => Err(Fido2CallbackError::UserInterfaceRequired),
            Decline::Absent => Ok(CheckUserResult {
                user_present: false,
                user_verified: false,
            }),
        }
    }
}

#[async_trait]
impl Fido2UserInterface for RecordingUi {
    async fn check_user<'a>(
        &self,
        _options: CheckUserOptions,
        hint: UiHint<'a, CipherView>,
    ) -> Result<CheckUserResult, Fido2CallbackError> {
        let event = match hint {
            UiHint::InformExcludedCredentialFound(c) => {
                UiEvent::ExcludedCredentialFound(c.name.clone())
            }
            UiHint::InformNoCredentialsFound => UiEvent::NoCredentialsFound,
            UiHint::RequestExistingCredential(c) => UiEvent::ExistingCredential(c.name.clone()),
            UiHint::RequestNewCredential(user, _) => UiEvent::NewCredential {
                user_name: user.name.clone(),
            },
        };
        let excluded = matches!(event, UiEvent::ExcludedCredentialFound(_));
        self.events.lock().unwrap().push(event);
        if excluded {
            if !self.override_excluded {
                return Self::declined(self.decline.unwrap_or(Decline::Cancel));
            }
        } else if let Some(decline) = self.decline {
            return Self::declined(decline);
        }
        Ok(CheckUserResult {
            user_present: true,
            user_verified: true,
        })
    }

    async fn pick_credential_for_authentication(
        &self,
        available_credentials: Vec<CipherView>,
    ) -> Result<CipherView, Fido2CallbackError> {
        self.events.lock().unwrap().push(UiEvent::PickedFrom(
            available_credentials
                .iter()
                .map(|c| c.name.clone())
                .collect(),
        ));
        if self.cancel_pick {
            return Err(Fido2CallbackError::OperationCancelled);
        }
        available_credentials
            .into_iter()
            .find(|c| self.pick.as_ref().is_none_or(|name| &c.name == name))
            .ok_or(Fido2CallbackError::Unknown("nothing to pick".to_string()))
    }

    async fn check_user_and_pick_credential_for_creation(
        &self,
        _options: CheckUserOptions,
        new_credential: Fido2CredentialNewView,
    ) -> Result<(CipherView, CheckUserResult), Fido2CallbackError> {
        self.events.lock().unwrap().push(UiEvent::NewCredential {
            user_name: new_credential.user_name.clone(),
        });
        self.new_key_curves
            .lock()
            .unwrap()
            .push(new_credential.key_curve.clone());
        self.new_key_algorithms
            .lock()
            .unwrap()
            .push(new_credential.key_algorithm.clone());
        if let Some(decline) = self.decline {
            let check = Self::declined(decline)?;
            return Ok((login("New item", None, vec![]), check));
        }
        let cipher = self
            .save_to
            .clone()
            .unwrap_or_else(|| login("New item", None, vec![]));
        Ok((
            cipher,
            CheckUserResult {
                user_present: true,
                user_verified: true,
            },
        ))
    }

    fn is_verification_enabled(&self) -> bool {
        true
    }
}

fn login(name: &str, username: Option<&str>, passkeys: Vec<Fido2CredentialView>) -> CipherView {
    CipherView {
        partial: false,
        id: None,
        organization_id: None,
        folder_id: None,
        collection_ids: vec![],
        key: None,
        name: name.to_string(),
        notes: None,
        r#type: CipherType::Login,
        login: Some(LoginView {
            username: username.map(str::to_string),
            password: Some("hunter2".to_string()),
            password_revision_date: None,
            uris: Some(vec![LoginUriView {
                uri: Some(format!("https://{RP_ID}/")),
                r#match: None,
                uri_checksum: None,
            }]),
            totp: None,
            autofill_on_page_load: None,
            http_authentication_enabled: None,
            fido2_credentials: (!passkeys.is_empty()).then_some(passkeys),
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

/// A saved item with one passkey, as if created earlier.
fn saved_login(id: u32, name: &str, user_name: &str, counter: u32) -> CipherView {
    saved_login_with_key(id, name, user_name, counter, "P-256", P256_KEY)
}

/// A saved item with one passkey with the given key, as if created earlier.
fn saved_login_with_key(
    id: u32,
    name: &str,
    user_name: &str,
    counter: u32,
    key_curve: &str,
    pkcs8_key: &[u8],
) -> CipherView {
    let mut cipher = login(
        name,
        None,
        vec![Fido2CredentialView {
            credential_id: format!("a36f3d35-5dae-4d07-8b24-{id:012}"),
            key_type: "public-key".to_string(),
            key_algorithm: "ECDSA".to_string(),
            key_curve: key_curve.to_string(),
            key_value: B64Url::from(pkcs8_key).to_string(),
            rp_id: RP_ID.to_string(),
            user_handle: Some(B64Url::from(user_name.as_bytes()).to_string()),
            user_name: Some(user_name.to_string()),
            counter: counter.to_string(),
            rp_name: None,
            user_display_name: None,
            discoverable: "true".to_string(),
            creation_date: "2024-06-07T14:12:36.150Z".parse().unwrap(),
        }],
    );
    cipher.id = Some(format!("c2c7e624-dcfd-4f23-af41-{id:012}").parse().unwrap());
    cipher
}

fn credential_id(cipher: &CipherView) -> Vec<u8> {
    string_to_guid_bytes(&cipher.get_fido2_credentials()[0].credential_id).unwrap()
}

fn descriptor(id: Vec<u8>) -> PublicKeyCredentialDescriptor {
    PublicKeyCredentialDescriptor {
        ty: "public-key".to_string(),
        id,
        transports: None,
    }
}

fn make_credential_request(
    user_name: &str,
    exclude: Option<Vec<Vec<u8>>>,
) -> MakeCredentialRequest {
    MakeCredentialRequest {
        client_data_hash: vec![0u8; 32],
        rp: PublicKeyCredentialRpEntity {
            id: RP_ID.to_string(),
            name: Some("Example".to_string()),
        },
        user: PublicKeyCredentialUserEntity {
            id: user_name.as_bytes().to_vec(),
            display_name: format!("{user_name} display"),
            name: user_name.to_string(),
        },
        pub_key_cred_params: vec![PublicKeyCredentialParameters {
            ty: "public-key".to_string(),
            alg: -7,
        }],
        exclude_list: exclude.map(|ids| ids.into_iter().map(descriptor).collect()),
        options: Options {
            rk: true,
            uv: UV::Preferred,
        },
        extensions: None,
    }
}

fn get_assertion_request(allow: Option<Vec<Vec<u8>>>) -> GetAssertionRequest {
    GetAssertionRequest {
        rp_id: RP_ID.to_string(),
        client_data_hash: vec![0u8; 32],
        allow_list: allow.map(|ids| ids.into_iter().map(descriptor).collect()),
        options: Options {
            rk: false,
            uv: UV::Preferred,
        },
        extensions: None,
    }
}

async fn make_credential(
    client: &Client,
    ui: &RecordingUi,
    store: &MemoryStore<'_>,
    request: MakeCredentialRequest,
) -> Result<MakeCredentialResult, crate::MakeCredentialError> {
    Fido2Authenticator::new(client, ui, store)
        .make_credential(request)
        .await
}

async fn get_assertion(
    client: &Client,
    ui: &RecordingUi,
    store: &MemoryStore<'_>,
    request: GetAssertionRequest,
) -> Result<GetAssertionResult, crate::GetAssertionError> {
    Fido2Authenticator::new(client, ui, store)
        .get_assertion(request)
        .await
}

/// Signature counter from authenticator data: rpIdHash (32 bytes), flags (1), counter (4, BE).
fn sign_count(authenticator_data: &[u8]) -> u32 {
    u32::from_be_bytes(authenticator_data[33..37].try_into().unwrap())
}

#[tokio::test]
async fn test_new_passkey_is_saved_to_a_new_item_and_signs_in() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let created = make_credential(&client, &ui, &store, make_credential_request("alice", None))
        .await
        .unwrap();

    assert_eq!(
        ui.events(),
        vec![UiEvent::NewCredential {
            user_name: Some("alice".to_string())
        }]
    );
    let item = store.by_name("New item");
    let passkeys = item.get_fido2_credentials();
    assert_eq!(passkeys.len(), 1);
    let passkey = &passkeys[0];
    assert_eq!(
        guid_bytes_to_string(&created.credential_id).unwrap(),
        passkey.credential_id
    );
    assert_eq!(passkey.rp_id, RP_ID);
    assert_eq!(passkey.rp_name.as_deref(), Some("Example"));
    assert_eq!(passkey.user_name.as_deref(), Some("alice"));
    assert_eq!(passkey.user_display_name.as_deref(), Some("alice display"));
    assert_eq!(
        passkey.user_handle.as_deref(),
        Some(B64Url::from(b"alice".as_slice()).to_string().as_str())
    );
    assert_eq!(passkey.counter, "0");
    assert_eq!(passkey.discoverable, "true");

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![created.credential_id.clone()])),
    )
    .await
    .unwrap();

    assert_eq!(assertion.credential_id, created.credential_id);
    assert_eq!(assertion.user_handle, b"alice");
    assert_eq!(sign_count(&assertion.authenticator_data), 0);
    assert_eq!(assertion.selected_credential.cipher.name, "New item");
}

#[tokio::test]
async fn test_new_passkey_saved_to_existing_login_keeps_its_fields() {
    let client = test_client().await;
    let mut existing = login("Existing login", Some("login-user"), vec![]);
    existing.id = Some("c2c7e624-dcfd-4f23-af41-000000000001".parse().unwrap());
    let ui = RecordingUi {
        save_to: Some(existing.clone()),
        ..RecordingUi::new()
    };
    let store = MemoryStore::new(&client, vec![existing.clone()]);

    let created = make_credential(&client, &ui, &store, make_credential_request("bob", None))
        .await
        .unwrap();

    let ciphers = store.ciphers();
    assert_eq!(ciphers.len(), 1, "no new item is created");
    let item = &ciphers[0];
    assert_eq!(item.id, existing.id);
    let login = item.login.as_ref().unwrap();
    let existing_login = existing.login.as_ref().unwrap();
    assert_eq!(login.username, existing_login.username);
    assert_eq!(login.password, existing_login.password);
    // Encryption adds a checksum, so compare the fields the user sees.
    let uris = |l: &LoginView| {
        l.uris
            .iter()
            .flatten()
            .map(|u| (u.uri.clone(), u.r#match))
            .collect::<Vec<_>>()
    };
    assert_eq!(uris(login), uris(existing_login));
    assert_eq!(credential_id(item), created.credential_id);
}

/// Current expected behavior: when the exclude list matches a passkey in the vault, clients tell
/// the user and return `OperationCancelled` from `check_user` for
/// `UiHint::InformExcludedCredentialFound`, so no passkey is created. Android doesn't do this yet
/// (PM-48431).
#[tokio::test]
async fn test_exclude_list_match_aborts_when_user_cancels() {
    let client = test_client().await;
    let existing = saved_login(1, "Has passkey", "carol", 0);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![existing.clone()]);

    let result = make_credential(
        &client,
        &ui,
        &store,
        make_credential_request("carol", Some(vec![credential_id(&existing)])),
    )
    .await;

    assert!(matches!(
        result,
        Err(crate::MakeCredentialError::CredentialExcluded)
    ));
    assert_eq!(
        ui.events(),
        vec![UiEvent::ExcludedCredentialFound("Has passkey".to_string())]
    );
    assert_eq!(store.ciphers().len(), 1, "nothing is saved");
}

/// Whether `error` reports a check declined the way `decline` says.
fn is_declined_make_credential(error: &crate::MakeCredentialError, decline: Decline) -> bool {
    use crate::MakeCredentialError::*;
    match decline {
        Decline::Cancel => matches!(error, OperationCancelled),
        Decline::Absent => matches!(error, OperationDenied),
        Decline::Fail => matches!(error, Other(reason) if reason.contains("check failed")),
        Decline::NeedInterface => matches!(error, UserInterfaceRequired),
    }
}

/// Whether `error` reports a check declined the way `decline` says.
fn is_declined_get_assertion(error: &crate::GetAssertionError, decline: Decline) -> bool {
    use crate::GetAssertionError::*;
    match decline {
        Decline::Cancel => matches!(error, OperationCancelled),
        Decline::Absent => matches!(error, OperationDenied),
        Decline::Fail => matches!(error, Other(reason) if reason.contains("check failed")),
        Decline::NeedInterface => matches!(error, UserInterfaceRequired),
    }
}

/// On an excluded credential, anything but a cancellation follows the usual rules.
#[tokio::test]
async fn test_exclude_list_match_without_cancelling_follows_the_usual_rules() {
    for decline in [Decline::Fail, Decline::Absent, Decline::NeedInterface] {
        let client = test_client().await;
        let existing = saved_login(1, "Has passkey", "carol", 0);
        let ui = RecordingUi {
            decline: Some(decline),
            ..RecordingUi::new()
        };
        let store = MemoryStore::new(&client, vec![existing.clone()]);

        let result = make_credential(
            &client,
            &ui,
            &store,
            make_credential_request("carol", Some(vec![credential_id(&existing)])),
        )
        .await;

        let error = result.err().expect("make_credential fails");
        assert!(
            is_declined_make_credential(&error, decline),
            "{decline:?}: {error:?}"
        );
        assert_eq!(store.ciphers().len(), 1, "{decline:?}: nothing is saved");
    }
}

/// The user was told the passkey already exists and chose to create one anyway. Cancelling after
/// that still reports the excluded credential. Declining any other way follows the usual rules.
#[tokio::test]
async fn test_declining_after_overriding_the_exclude_list() {
    for decline in [
        Decline::Cancel,
        Decline::Fail,
        Decline::Absent,
        Decline::NeedInterface,
    ] {
        let client = test_client().await;
        let existing = saved_login(1, "Has passkey", "carol", 0);
        let ui = RecordingUi {
            override_excluded: true,
            decline: Some(decline),
            ..RecordingUi::new()
        };
        let store = MemoryStore::new(&client, vec![existing.clone()]);

        let result = make_credential(
            &client,
            &ui,
            &store,
            make_credential_request("carol", Some(vec![credential_id(&existing)])),
        )
        .await;

        let error = result.err().expect("make_credential fails");
        let expected = match decline {
            Decline::Cancel => matches!(error, crate::MakeCredentialError::CredentialExcluded),
            _ => is_declined_make_credential(&error, decline),
        };
        assert!(expected, "{decline:?}: {error:?}");
        assert_eq!(
            ui.events(),
            vec![
                UiEvent::ExcludedCredentialFound("Has passkey".to_string()),
                UiEvent::NewCredential {
                    user_name: Some("carol".to_string())
                },
            ],
            "{decline:?}: the user overrode the exclude list"
        );
        assert_eq!(store.ciphers().len(), 1, "{decline:?}: nothing is saved");
    }
}

/// An excluded credential that stopped one operation doesn't change how the next one fails.
#[tokio::test]
async fn test_excluded_credential_does_not_carry_over_to_the_next_operation() {
    let client = test_client().await;
    let existing = saved_login(1, "Has passkey", "carol", 0);
    let ui = RecordingUi {
        decline: Some(Decline::Cancel),
        ..RecordingUi::new()
    };
    let store = MemoryStore::new(&client, vec![existing.clone()]);
    let mut authenticator = Fido2Authenticator::new(&client, &ui, &store);

    let excluded = authenticator
        .make_credential(make_credential_request(
            "carol",
            Some(vec![credential_id(&existing)]),
        ))
        .await;
    let declined = authenticator
        .make_credential(make_credential_request("dana", None))
        .await;

    assert!(matches!(
        excluded,
        Err(crate::MakeCredentialError::CredentialExcluded)
    ));
    assert!(matches!(
        declined,
        Err(crate::MakeCredentialError::OperationCancelled)
    ));
}

#[tokio::test]
async fn test_declining_to_create_a_passkey_reports_why() {
    for decline in [
        Decline::Cancel,
        Decline::Fail,
        Decline::Absent,
        Decline::NeedInterface,
    ] {
        let client = test_client().await;
        let ui = RecordingUi {
            decline: Some(decline),
            ..RecordingUi::new()
        };
        let store = MemoryStore::new(&client, vec![]);

        let result =
            make_credential(&client, &ui, &store, make_credential_request("erin", None)).await;

        let error = result.err().expect("make_credential fails");
        assert!(
            is_declined_make_credential(&error, decline),
            "{decline:?}: {error:?}"
        );
        assert!(store.ciphers().is_empty(), "{decline:?}: nothing is saved");
    }
}

#[tokio::test]
async fn test_declining_to_sign_in_reports_why() {
    for decline in [
        Decline::Cancel,
        Decline::Fail,
        Decline::Absent,
        Decline::NeedInterface,
    ] {
        let client = test_client().await;
        let ui = RecordingUi {
            decline: Some(decline),
            ..RecordingUi::new()
        };
        let store = MemoryStore::new(&client, vec![saved_login(1, "Has passkey", "fay", 7)]);

        let result = get_assertion(&client, &ui, &store, get_assertion_request(None)).await;

        let error = result.err().expect("get_assertion fails");
        assert!(
            is_declined_get_assertion(&error, decline),
            "{decline:?}: {error:?}"
        );
        let counter = &store.by_name("Has passkey").get_fido2_credentials()[0].counter;
        assert_eq!(counter, "7", "{decline:?}: the counter is unchanged");
    }
}

#[tokio::test]
async fn test_cancelling_the_credential_picker_is_cancelled() {
    let client = test_client().await;
    let ui = RecordingUi {
        cancel_pick: true,
        ..RecordingUi::new()
    };
    let store = MemoryStore::new(
        &client,
        vec![
            saved_login(1, "First", "gail", 3),
            saved_login(2, "Second", "gail", 5),
        ],
    );

    let result = get_assertion(&client, &ui, &store, get_assertion_request(None)).await;

    assert!(matches!(
        result,
        Err(crate::GetAssertionError::OperationCancelled)
    ));
    assert!(ui.events().contains(&UiEvent::PickedFrom(vec![
        "First".to_string(),
        "Second".to_string()
    ])));
}

/// After the picker is cancelled, passkey-rs still tells the user interface that no credential was
/// found. The cancellation stopped the operation, so a failure there doesn't replace it.
#[tokio::test]
async fn test_first_failure_is_reported() {
    let client = test_client().await;
    let ui = RecordingUi {
        cancel_pick: true,
        decline: Some(Decline::Fail),
        ..RecordingUi::new()
    };
    let store = MemoryStore::new(&client, vec![saved_login(1, "First", "ida", 3)]);

    let result = get_assertion(&client, &ui, &store, get_assertion_request(None)).await;

    assert!(matches!(
        result,
        Err(crate::GetAssertionError::OperationCancelled)
    ));
    assert!(ui.events().contains(&UiEvent::NoCredentialsFound));
}

/// A failure in the consumer's credential store reaches the caller with the consumer's message.
#[tokio::test]
async fn test_failing_to_save_a_passkey_reports_the_cause() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore {
        save_error: Some("server unavailable".to_string()),
        ..MemoryStore::new(&client, vec![])
    };

    let result = make_credential(&client, &ui, &store, make_credential_request("hana", None)).await;

    let error = result.err().expect("make_credential fails");
    assert!(
        matches!(&error, crate::MakeCredentialError::Other(reason) if reason.contains("server unavailable")),
        "{error:?}"
    );
}

/// The SDK leaves the decision to the client: if `check_user` returns success for
/// `UiHint::InformExcludedCredentialFound`, a second passkey is created. This is kept on purpose
/// for a planned option that lets the user override the exclude list. Until that option exists,
/// clients must return an error instead (see the test above).
#[tokio::test]
async fn test_exclude_list_match_creates_passkey_when_user_overrides() {
    let client = test_client().await;
    let existing = saved_login(1, "Has passkey", "carol", 0);
    let ui = RecordingUi {
        override_excluded: true,
        ..RecordingUi::new()
    };
    let store = MemoryStore::new(&client, vec![existing.clone()]);

    let result = make_credential(
        &client,
        &ui,
        &store,
        make_credential_request("carol", Some(vec![credential_id(&existing)])),
    )
    .await;

    assert_eq!(
        ui.events(),
        vec![
            UiEvent::ExcludedCredentialFound("Has passkey".to_string()),
            UiEvent::NewCredential {
                user_name: Some("carol".to_string())
            },
        ]
    );
    assert!(result.is_ok());
    assert_eq!(store.ciphers().len(), 2);
}

#[tokio::test]
async fn test_exclude_list_without_match_does_not_warn() {
    let client = test_client().await;
    let existing = saved_login(1, "Has passkey", "carol", 0);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![existing]);

    make_credential(
        &client,
        &ui,
        &store,
        make_credential_request("dave", Some(vec![vec![7u8; 16]])),
    )
    .await
    .unwrap();

    assert_eq!(
        ui.events(),
        vec![UiEvent::NewCredential {
            user_name: Some("dave".to_string())
        }]
    );
}

#[tokio::test]
async fn test_sign_in_increments_and_saves_the_counter() {
    let client = test_client().await;
    let existing = saved_login(1, "Counter", "erin", 5);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![existing.clone()]);

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![credential_id(&existing)])),
    )
    .await
    .unwrap();

    assert_eq!(sign_count(&assertion.authenticator_data), 6);
    assert_eq!(
        store.by_name("Counter").get_fido2_credentials()[0].counter,
        "6"
    );

    get_assertion(&client, &ui, &store, get_assertion_request(None))
        .await
        .unwrap();
    assert_eq!(
        store.by_name("Counter").get_fido2_credentials()[0].counter,
        "7"
    );
}

#[tokio::test]
async fn test_discoverable_sign_in_offers_every_match_and_uses_the_pick() {
    let client = test_client().await;
    let first = saved_login(1, "First", "frank", 0);
    let second = saved_login(2, "Second", "grace", 0);
    let ui = RecordingUi {
        pick: Some("Second".to_string()),
        ..RecordingUi::new()
    };
    let store = MemoryStore::new(&client, vec![first, second.clone()]);

    let assertion = get_assertion(&client, &ui, &store, get_assertion_request(None))
        .await
        .unwrap();

    assert_eq!(
        ui.events(),
        vec![
            UiEvent::PickedFrom(vec!["First".to_string(), "Second".to_string()]),
            UiEvent::ExistingCredential("Second".to_string()),
        ]
    );
    assert_eq!(assertion.credential_id, credential_id(&second));
    assert_eq!(assertion.user_handle, b"grace");
    assert_eq!(assertion.selected_credential.cipher.name, "Second");
}

#[tokio::test]
async fn test_allow_list_is_passed_to_the_store() {
    let client = test_client().await;
    let first = saved_login(1, "First", "frank", 0);
    let second = saved_login(2, "Second", "grace", 0);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![first, second.clone()]);

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![credential_id(&second)])),
    )
    .await
    .unwrap();

    assert_eq!(
        *store.find_calls.lock().unwrap(),
        vec![Some(vec![credential_id(&second)])]
    );
    assert_eq!(
        ui.events(),
        vec![
            UiEvent::PickedFrom(vec!["Second".to_string()]),
            UiEvent::ExistingCredential("Second".to_string()),
        ]
    );
    assert_eq!(assertion.credential_id, credential_id(&second));
}

#[tokio::test]
async fn test_sign_in_without_matching_passkey_fails_and_saves_nothing() {
    let client = test_client().await;
    let existing = saved_login(1, "Other", "heidi", 3);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![existing]);

    let result = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![vec![9u8; 16]])),
    )
    .await;

    assert!(result.is_err());
    assert_eq!(
        store.by_name("Other").get_fido2_credentials()[0].counter,
        "3"
    );
}

/// The Android passkey sheet uses `silently_discover_credentials` (decrypted items) and the iOS
/// identity store uses `credentials_for_autofill` (list items). Both must describe the vault the
/// same way.
#[tokio::test]
async fn test_autofill_views_agree_between_discovery_and_identity_store() {
    let client = test_client().await;
    let mut no_user_name = saved_login(2, "No user name", "x", 0);
    {
        let login = no_user_name.login.as_mut().unwrap();
        login.username = Some("login-user".to_string());
        let passkey = &mut login.fido2_credentials.as_mut().unwrap()[0];
        passkey.user_name = None;
        passkey.user_display_name = Some("Display".to_string());
    }
    let store = MemoryStore::new(
        &client,
        vec![saved_login(1, "Plain", "ivan", 4), no_user_name],
    );
    let ui = RecordingUi::new();

    let mut authenticator = Fido2Authenticator::new(&client, &ui, &store);
    let discovered = authenticator
        .silently_discover_credentials(RP_ID.to_string(), None)
        .await
        .unwrap();
    let for_autofill = authenticator.credentials_for_autofill().await.unwrap();

    let as_json = |views: &[Fido2CredentialAutofillView]| serde_json::to_value(views).unwrap();
    assert_eq!(as_json(&discovered), as_json(&for_autofill));
    let names: Vec<_> = discovered
        .iter()
        .map(|v| v.user_name_for_ui.as_deref())
        .collect();
    assert_eq!(names, vec![Some("ivan"), Some("Display")]);
}

/// Clients don't store more than one passkey per item yet. When they do, signing in must only
/// update the passkey that was used.
#[tokio::test]
async fn test_sign_in_keeps_other_passkeys_on_the_item() {
    let client = test_client().await;
    let mut item = saved_login(1, "Two passkeys", "judy", 5);
    let mut other = item.get_fido2_credentials()[0].clone();
    other.credential_id = "0b1e1b9d-0c9a-4b8e-9f64-1d6c4b1f2a3e".to_string();
    other.counter = "9".to_string();
    item.login
        .as_mut()
        .unwrap()
        .fido2_credentials
        .as_mut()
        .unwrap()
        .push(other.clone());
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![item.clone()]);

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![credential_id(&item)])),
    )
    .await
    .unwrap();

    assert_eq!(assertion.credential_id, credential_id(&item));
    assert_eq!(sign_count(&assertion.authenticator_data), 6);
    let passkeys = store.by_name("Two passkeys").get_fido2_credentials();
    assert_eq!(passkeys.len(), 2, "the other passkey is kept");
    assert_eq!(passkeys[0].counter, "6");
    assert_eq!(passkeys[1].credential_id, other.credential_id);
    assert_eq!(passkeys[1].counter, "9");
}

/// A malformed passkey that isn't the one used must neither break sign-in nor be lost when the
/// item is saved with the new counter.
#[tokio::test]
async fn test_malformed_other_passkey_does_not_break_sign_in() {
    let client = test_client().await;
    let mut item = saved_login(1, "Has malformed", "kim", 5);
    let mut malformed = item.get_fido2_credentials()[0].clone();
    malformed.credential_id = "not-a-guid".to_string();
    malformed.key_value = "not base64url!".to_string();
    item.login
        .as_mut()
        .unwrap()
        .fido2_credentials
        .as_mut()
        .unwrap()
        .push(malformed);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![item.clone()]);

    let assertion = get_assertion(&client, &ui, &store, get_assertion_request(None))
        .await
        .unwrap();

    assert_eq!(assertion.credential_id, credential_id(&item));
    let passkeys = store.by_name("Has malformed").get_fido2_credentials();
    assert_eq!(passkeys.len(), 2, "the malformed passkey is kept");
    assert_eq!(passkeys[0].counter, "6");
    assert_eq!(passkeys[1].credential_id, "not-a-guid");
    assert_eq!(passkeys[1].key_value, "not base64url!");
}

/// An item whose passkey can't be read is skipped when checking the exclude list, so the user can
/// register a working passkey to replace it. This is deliberate: such a passkey can't be used to
/// sign in, but it used to count as excluded and block every new registration for the account.
#[tokio::test]
async fn test_unreadable_passkey_in_exclude_list_is_skipped() {
    let client = test_client().await;
    let mut unreadable = saved_login(1, "Unreadable", "liam", 0);
    unreadable
        .login
        .as_mut()
        .unwrap()
        .fido2_credentials
        .as_mut()
        .unwrap()[0]
        .key_value = "not base64url!".to_string();
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![unreadable.clone()]);

    make_credential(
        &client,
        &ui,
        &store,
        make_credential_request("liam", Some(vec![credential_id(&unreadable)])),
    )
    .await
    .unwrap();

    assert_eq!(
        ui.events(),
        vec![UiEvent::NewCredential {
            user_name: Some("liam".to_string())
        }]
    );
    assert_eq!(store.ciphers().len(), 2);
}

/// Passkeys are stored as ECDSA keys, so EdDSA is not offered.
#[tokio::test]
async fn test_unsupported_algorithm_creates_nothing() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);
    let mut request = make_credential_request("mia", None);
    request.pub_key_cred_params = vec![PublicKeyCredentialParameters {
        ty: "public-key".to_string(),
        // EdDSA
        alg: -8,
    }];

    let result = make_credential(&client, &ui, &store, request).await;

    assert!(matches!(
        result,
        Err(crate::MakeCredentialError::NoSupportedAlgorithms)
    ));
    assert_eq!(ui.events(), vec![]);
    assert!(store.ciphers().is_empty());
}

/// A COSE algorithm identifier that IANA hasn't assigned.
const UNASSIGNED_ALGORITHM: i64 = -65_000;

fn param(ty: &str, alg: i64) -> PublicKeyCredentialParameters {
    PublicKeyCredentialParameters {
        ty: ty.to_string(),
        alg,
    }
}

/// WebAuthn requires unrecognized algorithms to be skipped rather than failing the request.
#[tokio::test]
async fn test_unknown_algorithm_is_skipped() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);
    let mut request = make_credential_request("uma", None);
    request.pub_key_cred_params = vec![
        param("public-key", UNASSIGNED_ALGORITHM),
        param("public-key", -7),
    ];

    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-256"]);
    let passkey = &store.by_name("New item").get_fido2_credentials()[0];
    assert_eq!(passkey.key_curve, "P-256");
}

/// WebAuthn requires unrecognized credential types to be skipped rather than failing the request.
#[tokio::test]
async fn test_unknown_credential_type_is_skipped() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);
    let mut request = make_credential_request("vic", None);
    request.pub_key_cred_params = vec![param("future-key", -7), param("public-key", -7)];

    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    let passkey = &store.by_name("New item").get_fido2_credentials()[0];
    assert_eq!(passkey.key_curve, "P-256");
}

/// With nothing recognizable left, the request fails as having no supported algorithms.
#[tokio::test]
async fn test_only_unknown_parameters_create_nothing() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);
    let mut request = make_credential_request("wren", None);
    request.pub_key_cred_params = vec![
        param("public-key", UNASSIGNED_ALGORITHM),
        param("future-key", -7),
    ];

    let result = make_credential(&client, &ui, &store, request).await;

    assert!(matches!(
        result,
        Err(crate::MakeCredentialError::NoSupportedAlgorithms)
    ));
    assert_eq!(ui.events(), vec![]);
    assert!(store.ciphers().is_empty());
}

/// The client returns the item and passkey that the authenticator actually used, looked up by the
/// credential ID in the WebAuthn response.
#[tokio::test]
async fn test_client_returns_the_credential_it_used() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![saved_login(1, "Other", "olga", 0)]);
    let origin = || crate::Origin::Web(format!("https://{RP_ID}"));
    let client_data = || crate::ClientData::DefaultWithCustomHash {
        hash: vec![0u8; 32],
    };
    let mut fido2_client = crate::Fido2Client {
        authenticator: Fido2Authenticator::new(&client, &ui, &store),
    };

    let registered = fido2_client
        .register(
            origin(),
            serde_json::json!({
                "publicKey": {
                    "rp": { "id": RP_ID, "name": "Example" },
                    "user": {
                        "id": B64Url::from(b"nina".as_slice()).to_string(),
                        "name": "nina",
                        "displayName": "Nina",
                    },
                    "challenge": B64Url::from([1u8; 32].as_slice()).to_string(),
                    "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
                    "authenticatorSelection": {
                        "residentKey": "required",
                        "userVerification": "preferred",
                    },
                }
            })
            .to_string(),
            client_data(),
        )
        .await
        .unwrap();

    let selected = &registered.selected_credential;
    assert_eq!(selected.cipher.name, "New item");
    assert_eq!(
        string_to_guid_bytes(&selected.credential.credential_id).unwrap(),
        registered.raw_id
    );

    let authenticated = fido2_client
        .authenticate(
            origin(),
            serde_json::json!({
                "publicKey": {
                    "rpId": RP_ID,
                    "challenge": B64Url::from([2u8; 32].as_slice()).to_string(),
                    "allowCredentials": [{
                        "type": "public-key",
                        "id": B64Url::from(registered.raw_id.clone()).to_string(),
                    }],
                    "userVerification": "preferred",
                }
            })
            .to_string(),
            client_data(),
        )
        .await
        .unwrap();

    assert_eq!(authenticated.raw_id, registered.raw_id);
    let selected = &authenticated.selected_credential;
    assert_eq!(selected.cipher.name, "New item");
    assert_eq!(
        string_to_guid_bytes(&selected.credential.credential_id).unwrap(),
        registered.raw_id
    );
}

const ES256: i64 = -7;
const ES384: i64 = -35;
const ES512: i64 = -36;

fn with_algorithms(mut request: MakeCredentialRequest, algs: &[i64]) -> MakeCredentialRequest {
    request.pub_key_cred_params = algs
        .iter()
        .map(|&alg| PublicKeyCredentialParameters {
            ty: "public-key".to_string(),
            alg,
        })
        .collect();
    request
}

async fn enable_p384_passkeys(client: &Client) {
    client
        .flags()
        .load([("p384-passkeys".to_string(), true)].into())
        .await;
}

/// Verifies an assertion signature with the passkey's stored private key.
fn verify_p384_assertion(passkey: &Fido2CredentialView, assertion: &GetAssertionResult) {
    let pkcs8 = B64Url::try_from(passkey.key_value.as_str()).unwrap();
    let key = bitwarden_crypto_primitives::p384::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
        .expect("stored key is a P-384 key");
    let signed = [assertion.authenticator_data.as_slice(), &[0u8; 32]].concat();
    key.verifying_key()
        .verify_der(&signed, &assertion.signature)
        .expect("signature verifies");
}

async fn enable_p521_passkeys(client: &Client) {
    client
        .flags()
        .load([("p521-passkeys".to_string(), true)].into())
        .await;
}

/// Verifies an assertion signature with the passkey's stored private key.
fn verify_p521_assertion(passkey: &Fido2CredentialView, assertion: &GetAssertionResult) {
    let pkcs8 = B64Url::try_from(passkey.key_value.as_str()).unwrap();
    let key = bitwarden_crypto_primitives::p521::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
        .expect("stored key is a P-521 key");
    let signed = [assertion.authenticator_data.as_slice(), &[0u8; 32]].concat();
    key.verifying_key()
        .verify_der(&signed, &assertion.signature)
        .expect("signature verifies");
}

#[tokio::test]
async fn test_es384_is_not_created_while_the_flag_is_off() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("pia", None), &[ES384, ES256]);
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-256"]);
    let passkey = &store.by_name("New item").get_fido2_credentials()[0];
    assert_eq!(passkey.key_curve, "P-256");
}

#[tokio::test]
async fn test_only_es384_creates_nothing_while_the_flag_is_off() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("quinn", None), &[ES384]);
    let result = make_credential(&client, &ui, &store, request).await;

    assert!(matches!(
        result,
        Err(crate::MakeCredentialError::NoSupportedAlgorithms)
    ));
    assert_eq!(ui.events(), vec![]);
    assert!(store.ciphers().is_empty());
}

#[tokio::test]
async fn test_es384_passkey_is_created_and_signs_in() {
    let client = test_client().await;
    enable_p384_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("rosa", None), &[ES384, ES256]);
    let created = make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-384"]);
    let passkey = store.by_name("New item").get_fido2_credentials()[0].clone();
    assert_eq!(passkey.key_algorithm, "ECDSA");
    assert_eq!(passkey.key_curve, "P-384");

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![created.credential_id.clone()])),
    )
    .await
    .unwrap();

    assert_eq!(assertion.credential_id, created.credential_id);
    verify_p384_assertion(&passkey, &assertion);
}

/// ES384 is preferred over ES256 wherever the relying party lists it.
#[tokio::test]
async fn test_es384_is_preferred_over_es256_regardless_of_rp_order() {
    let client = test_client().await;
    enable_p384_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("sam", None), &[-8, ES256, ES384]);
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-384"]);
    assert_eq!(
        store.by_name("New item").get_fido2_credentials()[0].key_curve,
        "P-384"
    );
}

/// Signing with an existing P-384 passkey, e.g. one created on another client or imported, does
/// not depend on the flag.
#[tokio::test]
async fn test_existing_p384_passkey_signs_in_while_the_flag_is_off() {
    let client = test_client().await;
    let p384_key = bitwarden_crypto_primitives::p384::SigningKey::generate()
        .to_pkcs8_der()
        .unwrap();
    let saved = saved_login_with_key(1, "P-384 login", "tara", 0, "P-384", &p384_key);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![saved.clone()]);

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![credential_id(&saved)])),
    )
    .await
    .unwrap();

    assert_eq!(assertion.selected_credential.cipher.name, "P-384 login");
    verify_p384_assertion(&saved.get_fido2_credentials()[0], &assertion);
}

#[tokio::test]
async fn test_client_registers_an_es384_passkey() {
    let client = test_client().await;
    enable_p384_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);
    let mut fido2_client = crate::Fido2Client {
        authenticator: Fido2Authenticator::new(&client, &ui, &store),
    };

    let registered = fido2_client
        .register(
            crate::Origin::Web(format!("https://{RP_ID}")),
            serde_json::json!({
                "publicKey": {
                    "rp": { "id": RP_ID, "name": "Example" },
                    "user": {
                        "id": B64Url::from(b"uma".as_slice()).to_string(),
                        "name": "uma",
                        "displayName": "Uma",
                    },
                    "challenge": B64Url::from([1u8; 32].as_slice()).to_string(),
                    "pubKeyCredParams": [{ "type": "public-key", "alg": ES384 }],
                    "authenticatorSelection": {
                        "residentKey": "required",
                        "userVerification": "preferred",
                    },
                }
            })
            .to_string(),
            crate::ClientData::DefaultWithCustomHash {
                hash: vec![0u8; 32],
            },
        )
        .await
        .unwrap();

    assert_eq!(registered.response.public_key_algorithm, ES384);
    assert_eq!(ui.new_key_curves(), vec!["P-384"]);
    let passkey = &registered.selected_credential.credential;
    assert_eq!(passkey.key_curve, "P-384");

    // The response carries the SubjectPublicKeyInfo of the stored key.
    let pkcs8 = B64Url::try_from(passkey.key_value.as_str()).unwrap();
    let stored =
        bitwarden_crypto_primitives::p384::SigningKey::from_pkcs8_der(pkcs8.as_bytes()).unwrap();
    assert_eq!(
        registered.response.public_key,
        Some(stored.verifying_key().to_spki_der().unwrap())
    );
}

#[tokio::test]
async fn test_es512_is_not_created_while_the_flag_is_off() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("vera", None), &[ES512, ES256]);
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-256"]);
    let passkey = &store.by_name("New item").get_fido2_credentials()[0];
    assert_eq!(passkey.key_curve, "P-256");
}

#[tokio::test]
async fn test_only_es512_creates_nothing_while_the_flag_is_off() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("wade", None), &[ES512]);
    let result = make_credential(&client, &ui, &store, request).await;

    assert!(matches!(
        result,
        Err(crate::MakeCredentialError::NoSupportedAlgorithms)
    ));
    assert_eq!(ui.events(), vec![]);
    assert!(store.ciphers().is_empty());
}

/// The P-384 flag does not enable ES512.
#[tokio::test]
async fn test_es512_is_not_created_with_only_the_p384_flag() {
    let client = test_client().await;
    enable_p384_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(
        make_credential_request("xena", None),
        &[ES512, ES384, ES256],
    );
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-384"]);
}

/// The P-521 flag does not enable ES384.
#[tokio::test]
async fn test_es384_is_not_created_with_only_the_p521_flag() {
    let client = test_client().await;
    enable_p521_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(
        make_credential_request("yael", None),
        &[ES384, ES512, ES256],
    );
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-521"]);
}

#[tokio::test]
async fn test_es512_passkey_is_created_and_signs_in() {
    let client = test_client().await;
    enable_p521_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("zane", None), &[ES512, ES256]);
    let created = make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-521"]);
    let passkey = store.by_name("New item").get_fido2_credentials()[0].clone();
    assert_eq!(passkey.key_algorithm, "ECDSA");
    assert_eq!(passkey.key_curve, "P-521");

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![created.credential_id.clone()])),
    )
    .await
    .unwrap();

    assert_eq!(assertion.credential_id, created.credential_id);
    verify_p521_assertion(&passkey, &assertion);
}

/// ES512 is preferred over ES256 wherever the relying party lists it.
#[tokio::test]
async fn test_es512_is_preferred_over_es256_regardless_of_rp_order() {
    let client = test_client().await;
    enable_p521_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("abel", None), &[-8, ES256, ES512]);
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_curves(), vec!["P-521"]);
    assert_eq!(
        store.by_name("New item").get_fido2_credentials()[0].key_curve,
        "P-521"
    );
}

/// With both flags on, the relying party's order decides between ES384 and ES512.
#[tokio::test]
async fn test_rp_order_decides_between_es384_and_es512() {
    for (algs, expected) in [
        (&[ES512, ES384, ES256], "P-521"),
        (&[ES384, ES512, ES256], "P-384"),
    ] {
        let client = test_client().await;
        // `load` replaces every flag, so both are set in one call.
        client
            .flags()
            .load(
                [
                    ("p384-passkeys".to_string(), true),
                    ("p521-passkeys".to_string(), true),
                ]
                .into(),
            )
            .await;
        let ui = RecordingUi::new();
        let store = MemoryStore::new(&client, vec![]);

        let request = with_algorithms(make_credential_request("bea", None), algs);
        make_credential(&client, &ui, &store, request)
            .await
            .unwrap();

        assert_eq!(ui.new_key_curves(), vec![expected]);
    }
}

/// Signing with an existing P-521 passkey, e.g. one created on another client or imported, does
/// not depend on the flag.
#[tokio::test]
async fn test_existing_p521_passkey_signs_in_while_the_flag_is_off() {
    let client = test_client().await;
    let p521_key = bitwarden_crypto_primitives::p521::SigningKey::generate()
        .to_pkcs8_der()
        .unwrap();
    let saved = saved_login_with_key(1, "P-521 login", "cora", 0, "P-521", &p521_key);
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![saved.clone()]);

    let assertion = get_assertion(
        &client,
        &ui,
        &store,
        get_assertion_request(Some(vec![credential_id(&saved)])),
    )
    .await
    .unwrap();

    assert_eq!(assertion.selected_credential.cipher.name, "P-521 login");
    verify_p521_assertion(&saved.get_fido2_credentials()[0], &assertion);
}

#[tokio::test]
async fn test_client_registers_an_es512_passkey() {
    let client = test_client().await;
    enable_p521_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);
    let mut fido2_client = crate::Fido2Client {
        authenticator: Fido2Authenticator::new(&client, &ui, &store),
    };

    let registered = fido2_client
        .register(
            crate::Origin::Web(format!("https://{RP_ID}")),
            serde_json::json!({
                "publicKey": {
                    "rp": { "id": RP_ID, "name": "Example" },
                    "user": {
                        "id": B64Url::from(b"dina".as_slice()).to_string(),
                        "name": "dina",
                        "displayName": "Dina",
                    },
                    "challenge": B64Url::from([1u8; 32].as_slice()).to_string(),
                    "pubKeyCredParams": [{ "type": "public-key", "alg": ES512 }],
                    "authenticatorSelection": {
                        "residentKey": "required",
                        "userVerification": "preferred",
                    },
                }
            })
            .to_string(),
            crate::ClientData::DefaultWithCustomHash {
                hash: vec![0u8; 32],
            },
        )
        .await
        .unwrap();

    assert_eq!(registered.response.public_key_algorithm, ES512);
    assert_eq!(ui.new_key_curves(), vec!["P-521"]);
    let passkey = &registered.selected_credential.credential;
    assert_eq!(passkey.key_curve, "P-521");

    // The response carries the SubjectPublicKeyInfo of the stored key.
    let pkcs8 = B64Url::try_from(passkey.key_value.as_str()).unwrap();
    let stored =
        bitwarden_crypto_primitives::p521::SigningKey::from_pkcs8_der(pkcs8.as_bytes()).unwrap();
    assert_eq!(
        registered.response.public_key,
        Some(stored.verifying_key().to_spki_der().unwrap())
    );
}

const ML_DSA_44: i64 = -48;
const ML_DSA_65: i64 = -49;
const ML_DSA_87: i64 = -50;

async fn enable_ml_dsa_passkeys(client: &Client) {
    client
        .flags()
        .load([("ml-dsa-passkeys".to_string(), true)].into())
        .await;
}

/// Verifies an assertion signature with the passkey's stored ML-DSA private key.
fn verify_ml_dsa_assertion(passkey: &Fido2CredentialView, assertion: &GetAssertionResult) {
    let pkcs8 = B64Url::try_from(passkey.key_value.as_str()).unwrap();
    let signed = [assertion.authenticator_data.as_slice(), &[0u8; 32]].concat();
    match passkey.key_algorithm.as_str() {
        "ML-DSA-44" => {
            bitwarden_crypto_primitives::ml_dsa_44::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
                .expect("stored key is an ML-DSA-44 key")
                .verifying_key()
                .verify(&signed, &assertion.signature)
                .expect("signature verifies");
        }
        "ML-DSA-65" => {
            bitwarden_crypto_primitives::ml_dsa_65::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
                .expect("stored key is an ML-DSA-65 key")
                .verifying_key()
                .verify(&signed, &assertion.signature)
                .expect("signature verifies");
        }
        "ML-DSA-87" => {
            bitwarden_crypto_primitives::ml_dsa_87::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
                .expect("stored key is an ML-DSA-87 key")
                .verifying_key()
                .verify(&signed, &assertion.signature)
                .expect("signature verifies");
        }
        other => panic!("not an ML-DSA passkey: {other}"),
    }
}

#[tokio::test]
async fn test_ml_dsa_is_not_created_while_the_flag_is_off() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(
        make_credential_request("elle", None),
        &[ML_DSA_44, ML_DSA_65, ML_DSA_87, ES256],
    );
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_algorithms(), vec!["ECDSA"]);
    assert_eq!(ui.new_key_curves(), vec!["P-256"]);
    let passkey = &store.by_name("New item").get_fido2_credentials()[0];
    assert_eq!(passkey.key_algorithm, "ECDSA");
    assert_eq!(passkey.key_curve, "P-256");
}

#[tokio::test]
async fn test_only_ml_dsa_creates_nothing_while_the_flag_is_off() {
    let client = test_client().await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(
        make_credential_request("fern", None),
        &[ML_DSA_44, ML_DSA_65, ML_DSA_87],
    );
    let result = make_credential(&client, &ui, &store, request).await;

    assert!(matches!(
        result,
        Err(crate::MakeCredentialError::NoSupportedAlgorithms)
    ));
    assert_eq!(ui.events(), vec![]);
    assert!(store.ciphers().is_empty());
}

#[tokio::test]
async fn test_ml_dsa_passkeys_are_created_and_sign_in() {
    for (alg, expected) in [
        (ML_DSA_44, "ML-DSA-44"),
        (ML_DSA_65, "ML-DSA-65"),
        (ML_DSA_87, "ML-DSA-87"),
    ] {
        let client = test_client().await;
        enable_ml_dsa_passkeys(&client).await;
        let ui = RecordingUi::new();
        let store = MemoryStore::new(&client, vec![]);

        let request = with_algorithms(make_credential_request("gwen", None), &[alg, ES256]);
        let created = make_credential(&client, &ui, &store, request)
            .await
            .unwrap();

        // The new credential shown to the user carries the algorithm and no curve.
        assert_eq!(ui.new_key_algorithms(), vec![expected]);
        assert_eq!(ui.new_key_curves(), vec![""]);
        let passkey = store.by_name("New item").get_fido2_credentials()[0].clone();
        assert_eq!(passkey.key_algorithm, expected);
        assert_eq!(passkey.key_curve, "");

        let assertion = get_assertion(
            &client,
            &ui,
            &store,
            get_assertion_request(Some(vec![created.credential_id.clone()])),
        )
        .await
        .unwrap();

        assert_eq!(assertion.credential_id, created.credential_id);
        verify_ml_dsa_assertion(&passkey, &assertion);
    }
}

/// ML-DSA is preferred over ES256 wherever the relying party lists it.
#[tokio::test]
async fn test_ml_dsa_is_preferred_over_es256_regardless_of_rp_order() {
    let client = test_client().await;
    enable_ml_dsa_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(make_credential_request("hana", None), &[ES256, ML_DSA_65]);
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_algorithms(), vec!["ML-DSA-65"]);
}

/// The ECDSA flags do not enable ML-DSA.
#[tokio::test]
async fn test_ml_dsa_is_not_created_with_only_the_ecdsa_flags() {
    let client = test_client().await;
    client
        .flags()
        .load(
            [
                ("p384-passkeys".to_string(), true),
                ("p521-passkeys".to_string(), true),
            ]
            .into(),
        )
        .await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(
        make_credential_request("ivy", None),
        &[ML_DSA_44, ML_DSA_65, ML_DSA_87, ES384, ES256],
    );
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_algorithms(), vec!["ECDSA"]);
    assert_eq!(ui.new_key_curves(), vec!["P-384"]);
}

/// The ML-DSA flag does not enable ES384 or ES512.
#[tokio::test]
async fn test_ecdsa_curves_are_not_created_with_only_the_ml_dsa_flag() {
    let client = test_client().await;
    enable_ml_dsa_passkeys(&client).await;
    let ui = RecordingUi::new();
    let store = MemoryStore::new(&client, vec![]);

    let request = with_algorithms(
        make_credential_request("jade", None),
        &[ES512, ES384, ML_DSA_44, ES256],
    );
    make_credential(&client, &ui, &store, request)
        .await
        .unwrap();

    assert_eq!(ui.new_key_algorithms(), vec!["ML-DSA-44"]);
}

/// With every flag on, the relying party's order decides between ML-DSA and the ECDSA curves.
#[tokio::test]
async fn test_rp_order_decides_between_ml_dsa_and_ecdsa() {
    for (algs, expected_algorithm, expected_curve) in [
        (&[ML_DSA_44, ML_DSA_65, ES384, ES256], "ML-DSA-44", ""),
        (&[ML_DSA_65, ML_DSA_44, ES384, ES256], "ML-DSA-65", ""),
        (&[ES384, ML_DSA_44, ML_DSA_65, ES256], "ECDSA", "P-384"),
        (&[ES512, ML_DSA_65, ML_DSA_44, ES256], "ECDSA", "P-521"),
        (&[ML_DSA_87, ES512, ML_DSA_44, ES256], "ML-DSA-87", ""),
        (&[ES512, ML_DSA_87, ML_DSA_65, ES256], "ECDSA", "P-521"),
    ] {
        let client = test_client().await;
        // `load` replaces every flag, so all are set in one call.
        client
            .flags()
            .load(
                [
                    ("p384-passkeys".to_string(), true),
                    ("p521-passkeys".to_string(), true),
                    ("ml-dsa-passkeys".to_string(), true),
                ]
                .into(),
            )
            .await;
        let ui = RecordingUi::new();
        let store = MemoryStore::new(&client, vec![]);

        let request = with_algorithms(make_credential_request("kira", None), algs);
        make_credential(&client, &ui, &store, request)
            .await
            .unwrap();

        assert_eq!(ui.new_key_algorithms(), vec![expected_algorithm]);
        assert_eq!(ui.new_key_curves(), vec![expected_curve]);
    }
}

/// Signing with an existing ML-DSA passkey, e.g. one created on another client or imported, does
/// not depend on the flag.
#[tokio::test]
async fn test_existing_ml_dsa_passkeys_sign_in_while_the_flag_is_off() {
    let ml_dsa_44_key = bitwarden_crypto_primitives::ml_dsa_44::SigningKey::generate()
        .to_pkcs8_der()
        .unwrap();
    let ml_dsa_65_key = bitwarden_crypto_primitives::ml_dsa_65::SigningKey::generate()
        .to_pkcs8_der()
        .unwrap();
    let ml_dsa_87_key = bitwarden_crypto_primitives::ml_dsa_87::SigningKey::generate()
        .to_pkcs8_der()
        .unwrap();
    for (key_algorithm, pkcs8) in [
        ("ML-DSA-44", ml_dsa_44_key.as_slice()),
        ("ML-DSA-65", ml_dsa_65_key.as_slice()),
        ("ML-DSA-87", ml_dsa_87_key.as_slice()),
    ] {
        let client = test_client().await;
        let mut saved = saved_login_with_key(1, "ML-DSA login", "lena", 0, "", pkcs8);
        saved
            .login
            .as_mut()
            .unwrap()
            .fido2_credentials
            .as_mut()
            .unwrap()[0]
            .key_algorithm = key_algorithm.to_string();
        let ui = RecordingUi::new();
        let store = MemoryStore::new(&client, vec![saved.clone()]);

        let assertion = get_assertion(
            &client,
            &ui,
            &store,
            get_assertion_request(Some(vec![credential_id(&saved)])),
        )
        .await
        .unwrap();

        assert_eq!(assertion.selected_credential.cipher.name, "ML-DSA login");
        verify_ml_dsa_assertion(&saved.get_fido2_credentials()[0], &assertion);
    }
}

#[tokio::test]
async fn test_client_registers_ml_dsa_passkeys() {
    for (alg, expected) in [
        (ML_DSA_44, "ML-DSA-44"),
        (ML_DSA_65, "ML-DSA-65"),
        (ML_DSA_87, "ML-DSA-87"),
    ] {
        let client = test_client().await;
        enable_ml_dsa_passkeys(&client).await;
        let ui = RecordingUi::new();
        let store = MemoryStore::new(&client, vec![]);
        let mut fido2_client = crate::Fido2Client {
            authenticator: Fido2Authenticator::new(&client, &ui, &store),
        };

        let registered = fido2_client
            .register(
                crate::Origin::Web(format!("https://{RP_ID}")),
                serde_json::json!({
                    "publicKey": {
                        "rp": { "id": RP_ID, "name": "Example" },
                        "user": {
                            "id": B64Url::from(b"mona".as_slice()).to_string(),
                            "name": "mona",
                            "displayName": "Mona",
                        },
                        "challenge": B64Url::from([1u8; 32].as_slice()).to_string(),
                        "pubKeyCredParams": [{ "type": "public-key", "alg": alg }],
                        "authenticatorSelection": {
                            "residentKey": "required",
                            "userVerification": "preferred",
                        },
                    }
                })
                .to_string(),
                crate::ClientData::DefaultWithCustomHash {
                    hash: vec![0u8; 32],
                },
            )
            .await
            .unwrap();

        assert_eq!(registered.response.public_key_algorithm, alg);
        assert_eq!(ui.new_key_algorithms(), vec![expected]);
        let passkey = &registered.selected_credential.credential;
        assert_eq!(passkey.key_algorithm, expected);
        assert_eq!(passkey.key_curve, "");

        // The response carries the SubjectPublicKeyInfo of the stored key.
        let pkcs8 = B64Url::try_from(passkey.key_value.as_str()).unwrap();
        let spki = match expected {
            "ML-DSA-44" => {
                bitwarden_crypto_primitives::ml_dsa_44::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
                    .unwrap()
                    .verifying_key()
                    .to_spki_der()
                    .unwrap()
            }
            "ML-DSA-65" => {
                bitwarden_crypto_primitives::ml_dsa_65::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
                    .unwrap()
                    .verifying_key()
                    .to_spki_der()
                    .unwrap()
            }
            "ML-DSA-87" => {
                bitwarden_crypto_primitives::ml_dsa_87::SigningKey::from_pkcs8_der(pkcs8.as_bytes())
                    .unwrap()
                    .verifying_key()
                    .to_spki_der()
                    .unwrap()
            }
            _ => {
                unreachable!()
            }
        };
        assert_eq!(registered.response.public_key, Some(spki));
    }
}
