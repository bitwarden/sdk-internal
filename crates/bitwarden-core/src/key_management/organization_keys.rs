use bitwarden_crypto::{KeyStore, KeyStoreContext};

use super::{KeySlotIds, SymmetricKeySlotId};
use crate::OrganizationId;

/// Looks up the slot of an organization's symmetric key in a key store.
pub trait OrganizationKeyLookup {
    /// Returns the slot holding the organization's symmetric key if that key is loaded in the key
    /// store.
    fn organization_key(&self, organization_id: OrganizationId) -> Option<SymmetricKeySlotId>;
}

impl OrganizationKeyLookup for KeyStoreContext<'_, KeySlotIds> {
    fn organization_key(&self, organization_id: OrganizationId) -> Option<SymmetricKeySlotId> {
        let slot = SymmetricKeySlotId::Organization(organization_id);
        self.has_symmetric_key(slot).then_some(slot)
    }
}

impl OrganizationKeyLookup for KeyStore<KeySlotIds> {
    fn organization_key(&self, organization_id: OrganizationId) -> Option<SymmetricKeySlotId> {
        self.context().organization_key(organization_id)
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_crypto::{SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;

    #[test]
    fn organization_key_is_none_when_absent() {
        let store = KeyStore::<KeySlotIds>::default();
        let id = OrganizationId::new_v4();
        assert_eq!(store.organization_key(id), None);
        assert_eq!(store.context().organization_key(id), None);
    }

    #[test]
    fn organization_key_returns_slot_when_present() {
        let store = KeyStore::<KeySlotIds>::default();
        let id = OrganizationId::new_v4();
        let slot = SymmetricKeySlotId::Organization(id);
        #[expect(deprecated)]
        store
            .context_mut()
            .set_symmetric_key(
                slot,
                SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac),
            )
            .unwrap();

        assert_eq!(store.organization_key(id), Some(slot));
        assert_eq!(store.context().organization_key(id), Some(slot));
        assert_eq!(store.organization_key(OrganizationId::new_v4()), None);
    }
}
