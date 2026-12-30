//! Key slots of devices and auditors.

use bitwarden_crypto::{KeyStore, SignatureAlgorithm, VerifyingKey, key_slot_ids};

key_slot_ids! {
    #[symmetric]
    pub enum E2eSymmetricKey {
        #[local]
        Local(LocalId),
    }

    #[private]
    pub enum E2ePrivateKey {
        #[local]
        Local(LocalId),
    }

    #[signing]
    pub enum E2eSigningKey {
        Account(u8),
        Auditor(usize),
        #[local]
        Local(LocalId),
    }

    pub E2eIds => E2eSymmetricKey, E2ePrivateKey, E2eSigningKey;
}

pub const FIRST_KEY: E2eSigningKey = E2eSigningKey::Account(0);
pub const SECOND_KEY: E2eSigningKey = E2eSigningKey::Account(1);

/// Creates a signature key.
pub fn add_key(store: &KeyStore<E2eIds>, slot: E2eSigningKey) -> VerifyingKey {
    let mut ctx = store.context_mut();
    let key = ctx.make_signing_key(SignatureAlgorithm::MlDsa44);
    ctx.persist_signing_key(key, slot).unwrap();
    ctx.get_verifying_key(slot).unwrap()
}

/// Creates the two keys of an account.
pub fn account_keys() -> KeyStore<E2eIds> {
    let keys = KeyStore::default();
    add_key(&keys, FIRST_KEY);
    add_key(&keys, SECOND_KEY);
    keys
}
