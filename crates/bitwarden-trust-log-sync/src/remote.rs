use std::sync::Arc;

use bitwarden_api_base::{AuthRequired, process_with_json_response};
use bitwarden_core::client::ApiConfigurations;
use bitwarden_trust_log::{
    ActorId, ActorKind, Bitwarden, Replay,
    sync::{FetchRequest, Fetched, RemoteError, Submission, SubmitOutcome, SyncRemote},
};
use reqwest::StatusCode;
use thiserror::Error;

use crate::wire::{FetchedModel, SubmissionModel};

const TYPES_PARAMETER: &str = "types";
const PROVE_FROM_PARAMETER: &str = "proveFrom";

/// The server gave an answer that is not part of the API.
#[derive(Debug, Error)]
#[error("Unexpected status {0}")]
struct UnexpectedStatusError(StatusCode);

/// Trust logs on the Bitwarden API.
pub struct HttpRemote {
    configurations: Arc<ApiConfigurations>,
}

impl HttpRemote {
    /// Creates a remote that sends authenticated requests to the configured API.
    pub fn new(configurations: Arc<ApiConfigurations>) -> Self {
        Self { configurations }
    }

    fn url(&self, actor: ActorId) -> String {
        format!(
            "{}/trust-logs/{}/{}",
            self.configurations.api_config.base_path,
            kind_name(actor.kind),
            actor.id
        )
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl SyncRemote<Bitwarden> for HttpRemote {
    async fn fetch(&self, request: &FetchRequest) -> Result<Fetched, RemoteError> {
        let mut http_request = self
            .configurations
            .api_config
            .client
            .get(self.url(request.actor))
            .with_extension(AuthRequired::Bearer);
        if let Replay::Sparse { types } = &request.replay {
            let types: Vec<String> = types.iter().map(|kind| kind.0.to_string()).collect();
            http_request = http_request.query(&[(TYPES_PARAMETER, types.join(","))]);
        }

        if let Some(sequence) = request.prove_from {
            http_request = http_request.query(&[(PROVE_FROM_PARAMETER, sequence)]);
        }

        let fetched: FetchedModel = process_with_json_response(http_request)
            .await
            .map_err(RemoteError::new)?;
        fetched.try_into().map_err(RemoteError::new)
    }

    async fn submit(
        &self,
        actor: ActorId,
        submission: &Submission,
    ) -> Result<SubmitOutcome, RemoteError> {
        let response = self
            .configurations
            .api_config
            .client
            .post(format!("{}/links", self.url(actor)))
            .with_extension(AuthRequired::Bearer)
            .json(&SubmissionModel::from(submission))
            .send()
            .await
            .map_err(RemoteError::new)?;

        let status = response.status();
        outcome(status).ok_or_else(|| RemoteError::new(UnexpectedStatusError(status)))
    }
}

/// Returns what a status says about the link, if anything. A page behind a redirect answers with
/// `200`, so that does not count as accepted.
fn outcome(status: StatusCode) -> Option<SubmitOutcome> {
    match status {
        StatusCode::NO_CONTENT => Some(SubmitOutcome::Accepted),
        StatusCode::CONFLICT => Some(SubmitOutcome::Conflict),
        StatusCode::BAD_REQUEST
        | StatusCode::FORBIDDEN
        | StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::UNPROCESSABLE_ENTITY => Some(SubmitOutcome::Rejected),
        _ => None,
    }
}

pub(crate) fn kind_name(kind: ActorKind) -> &'static str {
    match kind {
        ActorKind::User => "user",
        ActorKind::Organization => "organization",
        ActorKind::Provider => "provider",
    }
}
