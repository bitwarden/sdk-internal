use std::sync::Arc;

use bitwarden_core::{Client, FromClient};
use bitwarden_error::bitwarden_error;
use bitwarden_state::repository::{Repository, RepositoryError, RepositoryOption};
use bitwarden_sync::{SyncHandler, SyncHandlerError};
use thiserror::Error;

use crate::{ConnectedApp, ConnectedAppsClientExt as _};

/// Persists `apps`, dropping any with a missing id (logged, not fatal).
async fn replace_connected_apps(
    repository: Arc<dyn Repository<ConnectedApp>>,
    apps: Vec<ConnectedApp>,
) -> Result<(), RepositoryError> {
    let apps: Vec<(String, ConnectedApp)> = apps
        .into_iter()
        .filter_map(|app| {
            let id = app.id.or_else(|| {
                tracing::error!("Skipping connected app with missing id");
                None
            })?;
            Some((id.to_string(), app))
        })
        .collect();

    repository.replace_all(apps).await
}

/// Sync handler for connected apps.
///
/// This handler persists the user's connected apps to SDK-managed storage on each sync.
#[derive(FromClient)]
pub struct ConnectedAppSyncHandler {
    repository: Option<Arc<dyn Repository<ConnectedApp>>>,
}

#[async_trait::async_trait]
impl SyncHandler for ConnectedAppSyncHandler {
    async fn on_sync(
        &self,
        response: &bitwarden_api_api::models::SyncResponseModel,
    ) -> Result<(), SyncHandlerError> {
        let repository = self.repository.require()?.clone();
        // Optional field: a server that predates the feature (or an older self-hosted install)
        // omits it entirely. That is not an error — there is simply nothing to persist, and we must
        // not clear the existing local store on its absence.
        let Some(api_apps) = response.connected_apps.as_ref() else {
            return Ok(());
        };

        let apps: Vec<ConnectedApp> = api_apps
            .iter()
            .filter_map(|a| {
                ConnectedApp::try_from(a.clone())
                    .inspect_err(|e| {
                        tracing::error!(id = ?a.id, error = ?e, "Failed to deserialize connected app")
                    })
                    .ok()
            })
            .collect();

        replace_connected_apps(repository, apps).await?;

        Ok(())
    }
}

/// Errors returned by [`ConnectedAppSyncHandlerClient::on_sync`].
#[allow(missing_docs)]
#[bitwarden_error(flat)]
#[derive(Debug, Error)]
pub enum ConnectedAppSyncError {
    #[error(transparent)]
    Repository(#[from] RepositoryError),
}

/// Client for the connected-app sync handler, for callers that fetch sync data themselves (e.g. the
/// Web client) and only want the connected-app-persistence part of a sync run.
///
/// WASM-only for now: connected apps are a web-first feature and the model types are not yet
/// exposed over UniFFI. Add the UniFFI bindings here if a mobile consumer needs them.
#[derive(Clone)]
#[bitwarden_ffi::wasm_object]
pub struct ConnectedAppSyncHandlerClient {
    client: Client,
}

impl ConnectedAppSyncHandlerClient {
    fn new(client: Client) -> Self {
        Self { client }
    }
}

#[bitwarden_ffi::wasm_export]
impl ConnectedAppSyncHandlerClient {
    /// Persists the connected apps from a sync response. Call this after each sync.
    pub async fn on_sync(
        &self,
        connected_apps: Vec<ConnectedApp>,
    ) -> Result<(), ConnectedAppSyncError> {
        let repository = self.client.connected_apps().get_repository()?;
        Ok(replace_connected_apps(repository, connected_apps).await?)
    }
}

/// Extension trait to add the connected-app sync handler client to the main Bitwarden SDK client.
pub trait ConnectedAppSyncHandlerClientExt {
    /// Get the connected-app sync handler client.
    fn connected_app_sync_handler(&self) -> ConnectedAppSyncHandlerClient;
}

impl ConnectedAppSyncHandlerClientExt for Client {
    fn connected_app_sync_handler(&self) -> ConnectedAppSyncHandlerClient {
        ConnectedAppSyncHandlerClient::new(self.clone())
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_api_api::models::{ConnectedAppResponseModel, SyncResponseModel};
    use bitwarden_test::MemoryRepository;

    use super::*;

    fn make_response(id: uuid::Uuid) -> ConnectedAppResponseModel {
        ConnectedAppResponseModel {
            object: Some("connectedApp".to_string()),
            id: Some(id),
            r#type: Some(bitwarden_api_api::models::ConnectedAppType::AgentAccess),
            partner_client_id: Some("partner.acme".to_string()),
            name: Some("My Agent".to_string()),
            // The sync handler does not decrypt, so any opaque string stands in for the sealed
            // blob.
            data: Some("opaque-sealed-blob".to_string()),
            creation_date: Some("2025-01-01T00:00:00Z".to_string()),
            revision_date: Some("2025-01-01T00:00:00Z".to_string()),
            revoked_date: None,
        }
    }

    #[tokio::test]
    async fn on_sync_replaces_existing_connected_apps() {
        let repository = Arc::new(MemoryRepository::<ConnectedApp>::default());
        let handler = ConnectedAppSyncHandler {
            repository: Some(repository.clone()),
        };

        let id1 = uuid::Uuid::new_v4();
        let id2 = uuid::Uuid::new_v4();
        let response = SyncResponseModel {
            connected_apps: Some(vec![make_response(id1), make_response(id2)]),
            ..Default::default()
        };
        handler.on_sync(&response).await.unwrap();
        assert_eq!(repository.list().await.unwrap().len(), 2);
        assert!(
            repository
                .get(id1.to_string())
                .await
                .unwrap()
                .is_some_and(|a| a.partner_client_id == "partner.acme")
        );

        // A later sync with a single app replaces the whole set.
        let id3 = uuid::Uuid::new_v4();
        let response = SyncResponseModel {
            connected_apps: Some(vec![make_response(id3)]),
            ..Default::default()
        };
        handler.on_sync(&response).await.unwrap();

        assert_eq!(repository.list().await.unwrap().len(), 1);
        assert!(repository.get(id1.to_string()).await.unwrap().is_none());
        assert!(repository.get(id3.to_string()).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn on_sync_skips_unknown_type() {
        let repository = Arc::new(MemoryRepository::<ConnectedApp>::default());
        let handler = ConnectedAppSyncHandler {
            repository: Some(repository.clone()),
        };

        let mut bad = make_response(uuid::Uuid::new_v4());
        bad.r#type = Some(bitwarden_api_api::models::ConnectedAppType::__Unknown(99));
        let good = make_response(uuid::Uuid::new_v4());

        let response = SyncResponseModel {
            connected_apps: Some(vec![bad, good]),
            ..Default::default()
        };
        handler.on_sync(&response).await.unwrap();

        // The unparseable record is dropped (logged), the valid one persists.
        assert_eq!(repository.list().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn on_sync_absent_field_is_a_noop() {
        let repository = Arc::new(MemoryRepository::<ConnectedApp>::default());
        let handler = ConnectedAppSyncHandler {
            repository: Some(repository.clone()),
        };

        // Seed an existing app, as if from an earlier sync against a newer server.
        let existing = uuid::Uuid::new_v4();
        handler
            .on_sync(&SyncResponseModel {
                connected_apps: Some(vec![make_response(existing)]),
                ..Default::default()
            })
            .await
            .unwrap();

        // A server that predates the feature omits the field entirely (`None`). This must not error
        // the whole sync, and must not clear the previously-stored apps.
        let response = SyncResponseModel {
            connected_apps: None,
            ..Default::default()
        };
        handler.on_sync(&response).await.unwrap();

        assert_eq!(repository.list().await.unwrap().len(), 1);
        assert!(repository.get(existing.to_string()).await.unwrap().is_some());
    }
}
