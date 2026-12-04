use bitwarden_core::{ApiError, MissingFieldError, require};
use bitwarden_error::bitwarden_error;
use bitwarden_state::repository::RepositoryError;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    AgentAccessData, ConnectedApp, ConnectedAppType, ConnectedAppView,
    connected_app::ConnectedAppParseError,
    connected_apps_client::{ConnectedAppCryptoError, ConnectedAppsClient},
};

/// Error type for the server-backed connected-app operations.
#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum ConnectedAppsError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    Crypto(#[from] ConnectedAppCryptoError),
    #[error(transparent)]
    MissingField(#[from] MissingFieldError),
    #[error(transparent)]
    Parse(#[from] ConnectedAppParseError),
    #[error(transparent)]
    Repository(#[from] RepositoryError),
    /// The id was not a valid UUID, or no connected app with that id is stored locally.
    #[error("Connected app not found")]
    NotFound,
}

/// Input for creating a connected app. The PSK is generated inside the SDK during the call, so the
/// caller only supplies the non-secret descriptors.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
pub struct ConnectedAppCreateRequest {
    pub r#type: ConnectedAppType,
    pub partner_client_id: String,
    pub name: String,
}
bitwarden_ffi::impl_wire_record!(ConnectedAppCreateRequest);

/// Result of [`ConnectedAppsClient::create`]: the stored record plus the one-time plaintext PSK the
/// caller hands to the agent over the loopback channel. The PSK is Protected Data — never send it to
/// the server or log it.
#[allow(missing_docs)]
#[derive(Serialize, Deserialize, Debug, Clone)]
#[cfg_attr(feature = "wasm", derive(tsify::Tsify))]
pub struct ConnectedAppCreateResult {
    pub connected_app: ConnectedApp,
    pub psk: String,
}
bitwarden_ffi::impl_wire_record!(ConnectedAppCreateResult);

#[bitwarden_ffi::wasm_export]
impl ConnectedAppsClient {
    /// Create a connected app: generate a fresh PSK in the SDK, seal it under the user key, persist
    /// the record on the server, store it locally, and return the stored record plus the one-time
    /// plaintext PSK for the agent hand-off.
    pub async fn create(
        &self,
        request: ConnectedAppCreateRequest,
    ) -> Result<ConnectedAppCreateResult, ConnectedAppsError> {
        let psk = Self::generate_psk();
        let sealed = self.seal_secret(AgentAccessData {
            psk: Some(psk.clone()),
            transport: None,
        })?;

        let model = bitwarden_api_api::models::ConnectedAppRequestModel {
            partner_client_id: request.partner_client_id,
            name: request.name,
            r#type: Some(request.r#type.into()),
            data: sealed,
        };

        let config = self.client.internal.get_api_configurations();
        let resp = config
            .api_client
            .connected_apps_api()
            .post(Some(model))
            .await?;

        let connected_app: ConnectedApp = resp.try_into()?;

        self.get_repository()?
            .set(
                require!(connected_app.id).to_string(),
                connected_app.clone(),
            )
            .await?;

        Ok(ConnectedAppCreateResult { connected_app, psk })
    }

    /// List the locally-stored connected apps, decrypted. The local store is populated by sync (see
    /// `ConnectedAppSyncHandler`). An app whose sealed secret fails to open is logged and skipped
    /// rather than failing the whole list — one bad record must not hide every other connection.
    pub async fn list(&self) -> Result<Vec<ConnectedAppView>, ConnectedAppsError> {
        let apps = self.get_repository()?.list().await?;
        Ok(apps
            .into_iter()
            .filter_map(|app| {
                let id = app.id;
                self.decrypt(app)
                    .inspect_err(|e| {
                        tracing::error!(id = ?id, error = ?e, "Failed to decrypt connected app")
                    })
                    .ok()
            })
            .collect())
    }

    /// Get a locally-stored connected app by id, decrypted.
    pub async fn get(&self, id: String) -> Result<ConnectedAppView, ConnectedAppsError> {
        let app = self
            .get_repository()?
            .get(id)
            .await?
            .ok_or(ConnectedAppsError::NotFound)?;
        Ok(self.decrypt(app)?)
    }

    /// Rename a connected app on the server and update the local store.
    pub async fn update_name(
        &self,
        id: String,
        name: String,
    ) -> Result<ConnectedApp, ConnectedAppsError> {
        self.update(
            id,
            bitwarden_api_api::models::ConnectedAppUpdateRequestModel {
                name: Some(name),
                data: None,
            },
        )
        .await
    }

    /// Re-seal and store a new agent-access `data` blob for a connected app — the sync path for
    /// transport state once a client has initialized it. The client owns the blob's structure; this
    /// seals it under the user key, writes it to the server, and refreshes the local store.
    pub async fn update_data(
        &self,
        id: String,
        data: AgentAccessData,
    ) -> Result<ConnectedApp, ConnectedAppsError> {
        let sealed = self.seal_secret(data)?;
        self.update(
            id,
            bitwarden_api_api::models::ConnectedAppUpdateRequestModel {
                name: None,
                data: Some(sealed),
            },
        )
        .await
    }

    /// Revoke a connected app: delete it on the server (which also revokes its OAuth consent grant)
    /// and remove it from the local store.
    pub async fn delete(&self, id: String) -> Result<(), ConnectedAppsError> {
        let uuid = Uuid::parse_str(&id).map_err(|_| ConnectedAppsError::NotFound)?;

        let config = self.client.internal.get_api_configurations();
        config.api_client.connected_apps_api().delete(uuid).await?;

        self.get_repository()?.remove(id).await?;
        Ok(())
    }
}

impl ConnectedAppsClient {
    /// Shared `PUT /connected-apps/{id}` + local-store refresh for the `update_*` methods.
    async fn update(
        &self,
        id: String,
        model: bitwarden_api_api::models::ConnectedAppUpdateRequestModel,
    ) -> Result<ConnectedApp, ConnectedAppsError> {
        let uuid = Uuid::parse_str(&id).map_err(|_| ConnectedAppsError::NotFound)?;

        let config = self.client.internal.get_api_configurations();
        let resp = config
            .api_client
            .connected_apps_api()
            .put(uuid, Some(model))
            .await?;

        let connected_app: ConnectedApp = resp.try_into()?;

        self.get_repository()?
            .set(require!(connected_app.id).to_string(), connected_app.clone())
            .await?;

        Ok(connected_app)
    }
}
