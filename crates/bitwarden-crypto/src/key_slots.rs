//! The key slot identifiers that the SDK crates use. Any code that needs to interact with the
//! [KeyStore](crate::KeyStore) should use these types.
//!
//! - [SymmetricKeySlotId] identifies symmetric keys: the master key, the user key, organization
//!   keys, provider keys and the local user data key.
//! - [PrivateKeySlotId] identifies private keys.
//! - [SigningKeySlotId] identifies signing keys.
//! - [KeySlotIds] combines the symmetric, private and signing key slot identifiers. This is usually
//!   used in the type bounds of [KeyStore](crate::KeyStore),
//!   [KeyStoreContext](crate::KeyStoreContext),
//!   [PrimitiveEncryptable](crate::PrimitiveEncryptable),
//!   [CompositeEncryptable](crate::CompositeEncryptable), and [Decryptable](crate::Decryptable).

use bitwarden_uuid::{OrganizationId, ProviderId};

use crate::key_slot_ids;

key_slot_ids! {
    #[symmetric]
    pub enum SymmetricKeySlotId {
        Master,
        User,
        Organization(OrganizationId),
        Provider(ProviderId),
        LocalUserData,
        #[local]
        Local(LocalId),
    }

    #[private]
    pub enum PrivateKeySlotId {
        Organization(OrganizationId),
        UserPrivateKey,
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub enum SigningKeySlotId {
        UserSigningKey,
        #[local]
        Local(LocalId),
    }

    pub KeySlotIds => SymmetricKeySlotId, PrivateKeySlotId, SigningKeySlotId;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeySlotId;

    #[test]
    fn provider_slot_is_not_local() {
        assert!(!SymmetricKeySlotId::Provider(ProviderId::new_v4()).is_local());
    }
}
