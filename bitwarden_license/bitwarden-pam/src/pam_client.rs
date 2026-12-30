use std::sync::Arc;

use bitwarden_core::{Client, FromClient, client::ApiConfigurations, key_management::KeySlotIds};
use bitwarden_crypto::KeyStore;

use crate::{
    access_requests::AccessRequestsClient, access_rules::AccessRulesClient,
    approvals::ApprovalsClient, governance::GovernanceClient, leases::LeasesClient,
    rotation::RotationClient,
};

/// Entry point for Privileged Access Management (PAM) operations.
#[derive(Clone, FromClient)]
#[bitwarden_ffi::wasm_object]
pub struct PamClient {
    pub(crate) key_store: KeyStore<KeySlotIds>,
    pub(crate) api_configurations: Arc<ApiConfigurations>,
}

#[bitwarden_ffi::wasm_export]
impl PamClient {
    /// Access rule CRUD operations.
    pub fn access_rules(&self) -> AccessRulesClient {
        AccessRulesClient {
            api_configurations: self.api_configurations.clone(),
        }
    }

    /// Access request operations (submit, activate, cancel, and read the caller's requests).
    pub fn access_requests(&self) -> AccessRequestsClient {
        AccessRequestsClient {
            api_configurations: self.api_configurations.clone(),
        }
    }

    /// Approver-side access request operations (inbox, history, and recording a decision).
    pub fn approvals(&self) -> ApprovalsClient {
        ApprovalsClient {
            api_configurations: self.api_configurations.clone(),
        }
    }

    /// Governance reporting (how much of the organization's shared vault is gated).
    pub fn governance(&self) -> GovernanceClient {
        GovernanceClient {
            api_configurations: self.api_configurations.clone(),
        }
    }

    /// Access lease operations (read, extend, and end the caller's leases).
    pub fn leases(&self) -> LeasesClient {
        LeasesClient {
            key_store: self.key_store.clone(),
            api_configurations: self.api_configurations.clone(),
        }
    }

    /// Credential rotation operations (access connectors, target systems, and managed credentials).
    pub fn rotation(&self) -> RotationClient {
        RotationClient {
            key_store: self.key_store.clone(),
            api_configurations: self.api_configurations.clone(),
        }
    }
}

/// Extension trait that exposes [`PamClient`] on [`Client`].
pub trait PamClientExt {
    /// Returns a [`PamClient`] backed by this client.
    fn pam(&self) -> PamClient;
}

impl PamClientExt for Client {
    fn pam(&self) -> PamClient {
        PamClient::from_client(self)
    }
}
