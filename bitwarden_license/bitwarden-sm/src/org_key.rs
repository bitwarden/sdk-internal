use bitwarden_core::{
    OrganizationId,
    key_management::{KeySlotIds, SymmetricKeySlotId},
};
use bitwarden_crypto::KeyStore;

use crate::error::SecretsManagerError;

/// Key slot of an organization whose key is loaded, either by an access token login or by
/// a member login.
pub(crate) fn org_key(
    key_store: &KeyStore<KeySlotIds>,
    organization_id: OrganizationId,
) -> Result<SymmetricKeySlotId, SecretsManagerError> {
    let slot = SymmetricKeySlotId::Organization(organization_id);
    if key_store.context().has_symmetric_key(slot) {
        Ok(slot)
    } else {
        Err(SecretsManagerError::MissingOrganizationKey(organization_id))
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use bitwarden_core::{OrganizationId, key_management::SymmetricKeySlotId};
    use bitwarden_crypto::{Decryptable, EncString, PrimitiveEncryptable};
    use uuid::Uuid;
    use wiremock::MockServer;

    use crate::{ClientSettings, SecretsManagerClient};

    /// A client pointed at `server` whose key store holds a random key for `org`.
    pub(crate) fn client_with_org_key(server: &MockServer, org: Uuid) -> SecretsManagerClient {
        let client = SecretsManagerClient::new(Some(ClientSettings {
            api_url: server.uri(),
            identity_url: server.uri(),
            ..Default::default()
        }));
        {
            let mut ctx = client.client().internal.get_key_store().context_mut();
            let local = ctx.generate_symmetric_key();
            ctx.persist_symmetric_key(local, org_slot(org))
                .expect("key persists");
        }
        client
    }

    fn org_slot(org: Uuid) -> SymmetricKeySlotId {
        SymmetricKeySlotId::Organization(OrganizationId::new(org))
    }

    pub(crate) fn encrypt(client: &SecretsManagerClient, org: Uuid, value: &str) -> String {
        let mut ctx = client.client().internal.get_key_store().context();
        value
            .encrypt(&mut ctx, org_slot(org))
            .expect("encrypts")
            .to_string()
    }

    pub(crate) fn decrypt(client: &SecretsManagerClient, org: Uuid, value: &str) -> String {
        let mut ctx = client.client().internal.get_key_store().context();
        value
            .parse::<EncString>()
            .expect("valid EncString")
            .decrypt(&mut ctx, org_slot(org))
            .expect("decrypts")
    }
}
