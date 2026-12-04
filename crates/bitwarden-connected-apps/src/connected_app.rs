use bitwarden_core::MissingFieldError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_repr::{Deserialize_repr, Serialize_repr};
use uuid::Uuid;

/// The kind of connected app a record represents. Agent access is the only type today; the
/// discriminator lets other "connected app" integrations reuse the same storage later.
///
/// Uses `#[wasm_object]` (like `SendType`) rather than `Tsify` so the generated TypeScript is a
/// numeric enum matching the `serde_repr` wire format, not a string union.
#[derive(Serialize_repr, Deserialize_repr, Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[bitwarden_ffi::wasm_object]
pub enum ConnectedAppType {
    /// A "Login with Bitwarden" agent-access connection.
    AgentAccess = 1,
}

impl From<ConnectedAppType> for bitwarden_api_api::models::ConnectedAppType {
    fn from(value: ConnectedAppType) -> Self {
        match value {
            ConnectedAppType::AgentAccess => {
                bitwarden_api_api::models::ConnectedAppType::AgentAccess
            }
        }
    }
}

impl TryFrom<bitwarden_api_api::models::ConnectedAppType> for ConnectedAppType {
    type Error = ConnectedAppParseError;

    fn try_from(value: bitwarden_api_api::models::ConnectedAppType) -> Result<Self, Self::Error> {
        match value {
            bitwarden_api_api::models::ConnectedAppType::AgentAccess => {
                Ok(ConnectedAppType::AgentAccess)
            }
            bitwarden_api_api::models::ConnectedAppType::__Unknown(v) => {
                Err(ConnectedAppParseError::UnknownType(v))
            }
        }
    }
}

/// Error mapping a server [`ConnectedAppResponseModel`] into a [`ConnectedApp`].
///
/// [`ConnectedAppResponseModel`]: bitwarden_api_api::models::ConnectedAppResponseModel
#[derive(Debug, thiserror::Error)]
pub enum ConnectedAppParseError {
    /// A required field was absent from the server response.
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    /// The server sent a connected-app type this client does not understand.
    #[error("Unknown connected-app type: {0}")]
    UnknownType(i64),
    /// A date field could not be parsed.
    #[error("Invalid date: {0}")]
    InvalidDate(#[from] chrono::ParseError),
}

/// Storage-layer connected app, as synced to and from the server. [`protected_data`] is the sealed
/// secret blob (a `DataEnvelope` plus its wrapped content-encryption-key); the server stores and
/// relays it as ciphertext it cannot read.
///
/// [`protected_data`]: ConnectedApp::protected_data
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
pub struct ConnectedApp {
    /// Server id; `None` for a record that has not been persisted yet.
    pub id: Option<Uuid>,
    pub r#type: ConnectedAppType,
    /// The registered partner's OAuth client id (e.g. `partner.acme`).
    pub partner_client_id: String,
    /// User-chosen display name.
    pub name: String,
    /// Opaque sealed secret blob. Never interpreted by the server.
    pub protected_data: String,
    pub creation_date: DateTime<Utc>,
    pub revision_date: DateTime<Utc>,
    pub revoked_date: Option<DateTime<Utc>>,
}
bitwarden_ffi::impl_wire_record!(ConnectedApp);

bitwarden_state::register_repository_item!(String => ConnectedApp, "ConnectedApp");

impl TryFrom<bitwarden_api_api::models::ConnectedAppResponseModel> for ConnectedApp {
    type Error = ConnectedAppParseError;

    fn try_from(
        model: bitwarden_api_api::models::ConnectedAppResponseModel,
    ) -> Result<Self, Self::Error> {
        use bitwarden_core::require;

        Ok(ConnectedApp {
            id: model.id,
            r#type: require!(model.r#type).try_into()?,
            partner_client_id: require!(model.partner_client_id),
            name: require!(model.name),
            protected_data: require!(model.key),
            creation_date: require!(model.creation_date).parse()?,
            revision_date: require!(model.revision_date).parse()?,
            revoked_date: model.revoked_date.map(|d| d.parse()).transpose()?,
        })
    }
}

/// The decrypted, typed payload sealed inside an agent-access connected app. Which payload type
/// applies is decided by the connected app's [`ConnectedAppType`] (the record's `type`), so there is
/// no in-blob discriminator — a different connected-app type would define its own payload struct,
/// selected by that same `type`. Protected Data — never log it or send the plaintext to the server.
///
/// The web client fills [`psk`](AgentAccessData::psk) during pairing, and a client fills
/// [`transport`](AgentAccessData::transport) once it has initialized the `MultiDeviceTransport`. Both
/// are optional because the blob evolves over the connection's life.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
pub struct AgentAccessData {
    /// The agent-access pre-shared key (base64), generated by the web client during pairing. Present
    /// until the transport has been established.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub psk: Option<String>,
    /// The serialized `MultiDeviceTransport` state, written once a client initializes the transport.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub transport: Option<String>,
}
bitwarden_ffi::impl_wire_record!(AgentAccessData);

/// Decrypted connected app. [`data`] is the typed plaintext agent-access payload — Protected Data:
/// never log it or send the plaintext to the server.
///
/// [`data`]: ConnectedAppView::data
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
pub struct ConnectedAppView {
    pub id: Option<Uuid>,
    pub r#type: ConnectedAppType,
    pub partner_client_id: String,
    pub name: String,
    /// The decrypted, typed agent-access payload. Protected Data.
    pub data: AgentAccessData,
    pub creation_date: DateTime<Utc>,
    pub revision_date: DateTime<Utc>,
    pub revoked_date: Option<DateTime<Utc>>,
}
bitwarden_ffi::impl_wire_record!(ConnectedAppView);
