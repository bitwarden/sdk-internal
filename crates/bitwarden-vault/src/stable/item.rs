use chrono::{DateTime, Utc};

/// Identifier of an [`Item`].
pub use crate::CipherId as ItemId;
use crate::{CipherType, CipherView, FolderId, LoginUriView, LoginView};

/// A vault item, as exposed by the stable Rust API.
///
/// Holds the subset of the vault data model that this API version supports. Reading an item
/// never fails because of unsupported data: data outside this subset is not visible here.
/// Writing a full item back is refused when the stored item holds such data, see
/// [`VaultClient::edit_item`](super::VaultClient::edit_item).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct Item {
    /// Server-assigned identifier. `None` for an item that has not been created yet.
    pub id: Option<ItemId>,
    /// Folder the item is placed in, if any.
    pub folder_id: Option<FolderId>,
    /// Display name.
    pub name: String,
    /// Free-form notes.
    pub notes: Option<String>,
    /// Kind of item and its kind-specific data.
    pub kind: ItemKind,
    /// Whether the user marked the item as a favorite.
    pub favorite: bool,
    /// When the item was last changed on the server. `None` for an item that has not been
    /// created yet. Sent back on edit so the server can detect conflicting changes.
    pub revision_date: Option<DateTime<Utc>>,
}

impl Item {
    /// Creates a new, not yet saved, item with the given name and kind.
    pub fn new(name: impl Into<String>, kind: ItemKind) -> Self {
        Self {
            id: None,
            folder_id: None,
            name: name.into(),
            notes: None,
            kind,
            favorite: false,
            revision_date: None,
        }
    }
}

/// Kind of an [`Item`] and the data specific to that kind.
///
/// New kinds are added in minor versions, so matches on this enum need a wildcard arm.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub enum ItemKind {
    /// A login: username, password, URIs and TOTP.
    Login(Login),
    /// A secure note. Its content is the item's [`notes`](Item::notes).
    SecureNote,
    /// A kind of item this API version does not model, for example a card or an identity.
    ///
    /// Such items can be read (name, notes, folder and so on), but their kind-specific data is
    /// not visible and they cannot be edited through this API. A later API version may report
    /// these items with a dedicated variant.
    Unsupported,
}

/// Login data of an [`Item`].
#[non_exhaustive]
#[derive(Clone, Default, PartialEq)]
pub struct Login {
    /// Username.
    pub username: Option<String>,
    /// Password.
    pub password: Option<String>,
    /// URIs the login is used for.
    pub uris: Vec<LoginUri>,
    /// TOTP secret or `otpauth://` URI.
    pub totp: Option<String>,
}

impl Login {
    /// Creates an empty login.
    pub fn new() -> Self {
        Self::default()
    }
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("uris", &self.uris)
            .field("totp", &self.totp.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// A URI of a [`Login`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct LoginUri {
    /// The URI.
    pub uri: Option<String>,
    /// How the URI is matched against a website or app. `None` means the user's default.
    pub match_type: Option<UriMatchType>,
}

impl LoginUri {
    /// Creates a URI that uses the user's default match type.
    pub fn new(uri: impl Into<String>) -> Self {
        Self {
            uri: Some(uri.into()),
            match_type: None,
        }
    }
}

/// How a [`LoginUri`] is matched against a website or app.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriMatchType {
    /// Same base domain.
    Domain,
    /// Same host and port.
    Host,
    /// URL starts with the URI.
    StartsWith,
    /// URL is exactly the URI.
    Exact,
    /// URL matches the URI as a regular expression.
    RegularExpression,
    /// Never matched, used to hide the login from autofill.
    Never,
}

impl From<crate::UriMatchType> for UriMatchType {
    fn from(value: crate::UriMatchType) -> Self {
        match value {
            crate::UriMatchType::Domain => Self::Domain,
            crate::UriMatchType::Host => Self::Host,
            crate::UriMatchType::StartsWith => Self::StartsWith,
            crate::UriMatchType::Exact => Self::Exact,
            crate::UriMatchType::RegularExpression => Self::RegularExpression,
            crate::UriMatchType::Never => Self::Never,
        }
    }
}

impl From<UriMatchType> for crate::UriMatchType {
    fn from(value: UriMatchType) -> Self {
        match value {
            UriMatchType::Domain => Self::Domain,
            UriMatchType::Host => Self::Host,
            UriMatchType::StartsWith => Self::StartsWith,
            UriMatchType::Exact => Self::Exact,
            UriMatchType::RegularExpression => Self::RegularExpression,
            UriMatchType::Never => Self::Never,
        }
    }
}

impl From<&CipherView> for Item {
    fn from(view: &CipherView) -> Self {
        let kind = match (view.r#type, &view.login) {
            (CipherType::Login, Some(login)) => ItemKind::Login(Login::from(login)),
            (CipherType::Login, None) => ItemKind::Login(Login::default()),
            (CipherType::SecureNote, _) => ItemKind::SecureNote,
            _ => ItemKind::Unsupported,
        };

        Self {
            id: view.id,
            folder_id: view.folder_id,
            name: view.name.clone(),
            notes: view.notes.clone(),
            kind,
            favorite: view.favorite,
            revision_date: Some(view.revision_date),
        }
    }
}

impl From<&LoginView> for Login {
    fn from(login: &LoginView) -> Self {
        Self {
            username: login.username.clone(),
            password: login.password.clone(),
            uris: login.uris.iter().flatten().map(LoginUri::from).collect(),
            totp: login.totp.clone(),
        }
    }
}

impl From<&LoginUriView> for LoginUri {
    fn from(uri: &LoginUriView) -> Self {
        Self {
            uri: uri.uri.clone(),
            match_type: uri.r#match.map(UriMatchType::from),
        }
    }
}
