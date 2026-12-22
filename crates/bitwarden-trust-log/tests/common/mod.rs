//! Key slots shared by the integration tests.

use bitwarden_crypto::key_slot_ids;

key_slot_ids! {
    #[symmetric]
    pub enum SimSymmetricKey {
        #[local]
        Local(LocalId),
    }

    #[private]
    pub enum SimPrivateKey {
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub enum SimSigningKey {
        Account(u8),
        #[local]
        Local(LocalId),
    }

    pub SimIds => SimSymmetricKey, SimPrivateKey, SimSigningKey;
}
