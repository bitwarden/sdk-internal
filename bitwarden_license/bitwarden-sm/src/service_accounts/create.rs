use bitwarden_api_api::models::ServiceAccountCreateRequestModel;
use bitwarden_core::key_management::{KeySlotIds, SymmetricKeySlotId};
use bitwarden_crypto::{CryptoError, KeyStoreContext, PrimitiveEncryptable};
use uuid::Uuid;

/// A request to create a service account.
#[derive(Debug)]
pub struct ServiceAccountCreateRequest {
    /// Organization where the service account will be created
    pub organization_id: Uuid,
    /// Name of the service account
    pub name: String,
}

/// Encrypts a request to create a service account with the organization key.
pub fn encrypt_service_account(
    ctx: &mut KeyStoreContext<KeySlotIds>,
    key: SymmetricKeySlotId,
    input: &ServiceAccountCreateRequest,
) -> Result<ServiceAccountCreateRequestModel, CryptoError> {
    Ok(ServiceAccountCreateRequestModel {
        name: input.name.clone().encrypt(ctx, key)?.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use bitwarden_core::{
        OrganizationId, key_management::create_test_crypto_with_user_and_org_key,
    };
    use bitwarden_crypto::{Decryptable, EncString, SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;

    #[test]
    fn test_encrypt_service_account() {
        let organization_id = OrganizationId::new(Uuid::new_v4());
        let key_store = create_test_crypto_with_user_and_org_key(
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            organization_id,
            SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
        );
        let organization_key = SymmetricKeySlotId::Organization(organization_id);
        let mut ctx = key_store.context();

        let request = encrypt_service_account(
            &mut ctx,
            organization_key,
            &ServiceAccountCreateRequest {
                organization_id: organization_id.into(),
                name: "Service account".into(),
            },
        )
        .unwrap();

        let name: EncString = request.name.parse().unwrap();
        let name: String = name.decrypt(&mut ctx, organization_key).unwrap();
        assert_eq!(name, "Service account");
    }
}
