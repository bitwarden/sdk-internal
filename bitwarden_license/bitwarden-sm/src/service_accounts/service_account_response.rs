use bitwarden_api_api::models::ServiceAccountResponseModel;
use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
    require,
};
use bitwarden_crypto::{Decryptable, EncString, KeyStoreContext};
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::SecretsManagerError;

/// A decrypted service account.
#[allow(missing_docs)]
#[derive(Debug)]
pub struct ServiceAccountResponse {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub creation_date: DateTime<Utc>,
    pub revision_date: DateTime<Utc>,
}

impl ServiceAccountResponse {
    /// Decrypts a service account from the server with the organization key.
    pub fn process_response(
        response: ServiceAccountResponseModel,
        ctx: &mut KeyStoreContext<KeySlotIds>,
    ) -> Result<Self, SecretsManagerError> {
        let organization_id = require!(response.organization_id);
        let key = SymmetricKeySlotId::Organization(OrganizationId::new(organization_id));

        let name = require!(response.name)
            .parse::<EncString>()?
            .decrypt(ctx, key)?;

        Ok(ServiceAccountResponse {
            id: require!(response.id),
            organization_id,
            name,

            creation_date: require!(response.creation_date).parse()?,
            revision_date: require!(response.revision_date).parse()?,
        })
    }
}
