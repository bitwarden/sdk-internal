//! Functionality for re-encrypting account cryptographic state during user key rotation.
use bitwarden_api_api::models::{
    AccountKeysRequestModel, WrappedAccountCryptographicStateRequestModel,
};
use bitwarden_core::key_management::{
    KeySlotIds, SymmetricKeySlotId, account_cryptographic_state::WrappedAccountCryptographicState,
};
use tracing::debug;

/// Rotates an account cryptographic state and upgrades it to V2 if necessary.
/// This function fails and logs an error via tracing if the passed keys are invalid, or if the
/// account cryptographic state is malformed.
pub(super) fn rotate_account_cryptographic_state_to_request_model(
    wrapped_account_cryptographic_state: &WrappedAccountCryptographicState,
    current_user_key_id: &SymmetricKeySlotId,
    new_user_key_id: &SymmetricKeySlotId,
    ctx: &mut bitwarden_crypto::KeyStoreContext<KeySlotIds>,
) -> Result<AccountKeysRequestModel, ()> {
    let rotated_account_cryptographic_state = rotate_account_cryptographic_state(
        wrapped_account_cryptographic_state,
        current_user_key_id,
        new_user_key_id,
        ctx,
    )?;

    debug!("Converting rotated account cryptographic state to account keys request model",);

    // Rotate the account keys for the user
    let account_keys_model = rotated_account_cryptographic_state
        .to_request_model(new_user_key_id, ctx)
        .map_err(|_| ())?;
    Ok(account_keys_model)
}

/// Converts a rotated account cryptographic state to a wrapped model for the request.
/// This function fails and logs an error via tracing if the passed keys are invalid, or if the
/// account cryptographic state is malformed.
pub(super) fn account_cryptographic_state_to_wrapped_model(
    wrapped_account_cryptographic_state: &WrappedAccountCryptographicState,
    new_user_key_id: &SymmetricKeySlotId,
    ctx: &mut bitwarden_crypto::KeyStoreContext<KeySlotIds>,
) -> Result<WrappedAccountCryptographicStateRequestModel, ()> {
    debug!("Converting rotated account cryptographic state to wrapped request model",);

    // Rotate the account keys for the user
    let wrapped_request_model = wrapped_account_cryptographic_state
        .to_wrapped_request_model(new_user_key_id, ctx)
        .map_err(|_| ())?;
    Ok(wrapped_request_model)
}

pub(super) fn rotate_account_cryptographic_state(
    wrapped_account_cryptographic_state: &WrappedAccountCryptographicState,
    current_user_key_id: &SymmetricKeySlotId,
    new_user_key_id: &SymmetricKeySlotId,
    ctx: &mut bitwarden_crypto::KeyStoreContext<KeySlotIds>,
) -> Result<WrappedAccountCryptographicState, ()> {
    debug!(
        ?current_user_key_id,
        ?new_user_key_id,
        "Rotating account cryptographic state",
    );

    // `WrappedAccountCryptographicState::rotate` always upgrades V1 to V2. A V1 user key keeps
    // the account on V1, so only the private key is re-wrapped.
    if let WrappedAccountCryptographicState::V1 { private_key } =
        wrapped_account_cryptographic_state
        && ctx.is_v1_symmetric_key(*new_user_key_id).map_err(|_| ())?
    {
        let private_key_id = ctx
            .unwrap_private_key(*current_user_key_id, private_key)
            .map_err(|_| ())?;
        let private_key = ctx
            .wrap_private_key(*new_user_key_id, private_key_id)
            .map_err(|_| ())?;
        return Ok(WrappedAccountCryptographicState::V1 { private_key });
    }

    // We can't really handle the error variants here. Either the provided account cryptographic
    // state is broken, or a key is missing.
    let rotated_account_cryptographic_state = WrappedAccountCryptographicState::rotate(
        wrapped_account_cryptographic_state,
        current_user_key_id,
        new_user_key_id,
        ctx,
    )
    .map_err(|_| ())?;

    Ok(rotated_account_cryptographic_state)
}

#[cfg(test)]
mod tests {
    use bitwarden_core::key_management::account_cryptographic_state::WrappedAccountCryptographicState;
    use bitwarden_crypto::{
        CoseSerializable, KeyStore, PublicKey, PublicKeyEncryptionAlgorithm, SymmetricKeyAlgorithm,
    };
    use bitwarden_encoding::B64;

    use super::*;

    /// Creates a V1 wrapped state for testing. This mimics what make_v1 does in bitwarden-core,
    /// but is accessible from this crate.
    fn make_v1_wrapped_state(
        ctx: &mut bitwarden_crypto::KeyStoreContext<KeySlotIds>,
    ) -> (
        SymmetricKeySlotId,
        PublicKey,
        WrappedAccountCryptographicState,
    ) {
        let user_key = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let private_key = ctx.make_private_key(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let wrapped_private_key = ctx.wrap_private_key(user_key, private_key).unwrap();

        (
            user_key,
            ctx.get_public_key(private_key).unwrap(),
            WrappedAccountCryptographicState::V1 {
                private_key: wrapped_private_key,
            },
        )
    }

    fn assert_wrapped_request_model_fields(
        model: &WrappedAccountCryptographicStateRequestModel,
        actual_public_key: &B64,
    ) {
        let model_public_key = model
            .public_key_encryption_key_pair
            .public_key
            .as_ref()
            .expect("public_key should be present");
        assert_eq!(
            actual_public_key.to_string(),
            *model_public_key,
            "Public key should be correctly included in the model"
        );

        // Assert signed_public_key is present
        assert!(
            model
                .public_key_encryption_key_pair
                .signed_public_key
                .is_some(),
            "signed_public_key should be present for V2 state"
        );

        // Note: The actual cryptographic correctness of these values (signatures, key material)
        // is verified in the account_cryptographic_state tests. This test only asserts that
        // the conversion to AccountKeysRequestModel is reasonable (i.e., expected fields are
        // present).
        assert!(
            model.signature_key_pair.verifying_key.is_some(),
            "verifying_key should be present"
        );
        assert!(
            model.signature_key_pair.wrapped_signing_key.is_some(),
            "wrapped_signing_key should be present"
        );
        assert!(
            model.signature_key_pair.signature_algorithm.is_some(),
            "signature_algorithm should be present"
        );
        assert!(
            model.security_state.security_state.is_some(),
            "security_state content should be present"
        );
    }

    #[test]
    fn test_rotate_v1_to_v2_returns_wrapped_request_model() {
        // Create a key store and context
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        // Create a V1-style wrapped state
        let (old_user_key_id, public_key, wrapped_state) = make_v1_wrapped_state(&mut ctx);

        // Create a new user key for rotation
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let rotated_state = rotate_account_cryptographic_state(
            &wrapped_state,
            &old_user_key_id,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("rotate_account_cryptographic_state should succeed");
        let model = account_cryptographic_state_to_wrapped_model(
            &rotated_state,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("rotate_account_cryptographic_state_to_wrapped_model should succeed");

        let actual_public_key: B64 = public_key.to_der().unwrap().into();
        assert_wrapped_request_model_fields(&model, &actual_public_key);
    }

    #[test]
    fn test_rotate_v2_to_v2_returns_wrapped_request_model() {
        // Create a key store and context
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        // Create a V2-style wrapped state
        let (old_user_key_id, wrapped_state) =
            WrappedAccountCryptographicState::make(&mut ctx, false).unwrap();

        // Get the public key before rotation
        let private_key_id = match &wrapped_state {
            WrappedAccountCryptographicState::V2 { private_key, .. } => ctx
                .unwrap_private_key(old_user_key_id, private_key)
                .unwrap(),
            _ => panic!("Expected V2 state"),
        };
        let signing_key_id = match &wrapped_state {
            WrappedAccountCryptographicState::V2 { signing_key, .. } => ctx
                .unwrap_signing_key(old_user_key_id, signing_key)
                .unwrap(),
            _ => panic!("Expected V2 state"),
        };
        let public_key = ctx.get_public_key(private_key_id).unwrap();
        ctx.get_verifying_key(signing_key_id)
            .expect("verifying key should be obtainable");

        // Create a new user key for rotation
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let rotated_state = rotate_account_cryptographic_state(
            &wrapped_state,
            &old_user_key_id,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("rotate_account_cryptographic_state should succeed");
        let model = account_cryptographic_state_to_wrapped_model(
            &rotated_state,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("account_cryptographic_state_to_wrapped_model should succeed");

        let actual_public_key: B64 = public_key.to_der().unwrap().into();
        assert_wrapped_request_model_fields(&model, &actual_public_key);
    }

    #[test]
    fn test_rotate_v1_to_v2_returns_account_keys_model() {
        // Create a key store and context
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        // Create a V1-style wrapped state
        let (old_user_key_id, public_key, wrapped_state) = make_v1_wrapped_state(&mut ctx);

        // Create a new user key for rotation
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let model = rotate_account_cryptographic_state_to_request_model(
            &wrapped_state,
            &old_user_key_id,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("rotate_account_cryptographic_state_to_request_model should succeed");

        let actual_public_key: B64 = public_key.to_der().unwrap().into();
        let public_key_encryption_key_pair = model
            .public_key_encryption_key_pair
            .as_ref()
            .expect("public_key_encryption_key_pair should be present");
        let model_public_key = public_key_encryption_key_pair
            .public_key
            .as_ref()
            .expect("public_key should be present");
        assert_eq!(
            actual_public_key.to_string(),
            *model_public_key,
            "Public key should be correctly included in the model"
        );

        // Assert signed_public_key is present
        assert!(
            public_key_encryption_key_pair.signed_public_key.is_some(),
            "signed_public_key should be present for V2 state"
        );

        // Note: The actual cryptographic correctness of these values (signatures, key material)
        // is verified in the account_cryptographic_state tests. This test only asserts that
        // the conversion to AccountKeysRequestModel is reasonable (i.e., expected fields are
        // present).

        // Assert signature_key_pair (verifying key) is present
        let signature_key_pair = model
            .signature_key_pair
            .as_ref()
            .expect("signature_key_pair should be present for V2 state");
        assert!(
            signature_key_pair.verifying_key.is_some(),
            "verifying_key should be present"
        );
        assert!(
            signature_key_pair.wrapped_signing_key.is_some(),
            "wrapped_signing_key should be present"
        );
        assert!(
            signature_key_pair.signature_algorithm.is_some(),
            "signature_algorithm should be present"
        );

        // Assert security_state is present
        let security_state = model
            .security_state
            .as_ref()
            .expect("security_state should be present for V2 state");
        assert!(
            security_state.security_state.is_some(),
            "security_state content should be present"
        );
    }

    #[test]
    fn test_rotate_v2_to_v2_returns_account_keys_model() {
        // Create a key store and context
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();

        // Create a V2-style wrapped state
        let (old_user_key_id, wrapped_state) =
            WrappedAccountCryptographicState::make(&mut ctx, false).unwrap();

        // Get the public key before rotation
        let private_key_id = match &wrapped_state {
            WrappedAccountCryptographicState::V2 { private_key, .. } => ctx
                .unwrap_private_key(old_user_key_id, private_key)
                .unwrap(),
            _ => panic!("Expected V2 state"),
        };
        let signing_key_id = match &wrapped_state {
            WrappedAccountCryptographicState::V2 { signing_key, .. } => ctx
                .unwrap_signing_key(old_user_key_id, signing_key)
                .unwrap(),
            _ => panic!("Expected V2 state"),
        };
        let public_key = ctx.get_public_key(private_key_id).unwrap();
        let verifying_key = ctx
            .get_verifying_key(signing_key_id)
            .expect("verifying key should be obtainable");

        // Create a new user key for rotation
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);

        let model = rotate_account_cryptographic_state_to_request_model(
            &wrapped_state,
            &old_user_key_id,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("rotate_account_cryptographic_state_to_request_model should succeed");

        let actual_public_key: B64 = public_key.to_der().unwrap().into();
        let public_key_encryption_key_pair = model
            .public_key_encryption_key_pair
            .as_ref()
            .expect("public_key_encryption_key_pair should be present");
        let model_public_key = public_key_encryption_key_pair
            .public_key
            .as_ref()
            .expect("public_key should be present");
        assert_eq!(
            actual_public_key.to_string(),
            *model_public_key,
            "Public key should be correctly included in the model"
        );

        // Assert signed_public_key is present
        assert!(
            public_key_encryption_key_pair.signed_public_key.is_some(),
            "signed_public_key should be present for V2 state"
        );

        // Note: The actual cryptographic correctness of these values (signatures, key material)
        // is verified in the account_cryptographic_state tests. This test only asserts that
        // the conversion to AccountKeysRequestModel is reasonable (i.e., expected fields are
        // present).

        // Assert signature_key_pair (verifying key) is present and equal to the old key
        let signature_key_pair = model
            .signature_key_pair
            .as_ref()
            .expect("signature_key_pair should be present for V2 state");
        let actual_verifying_key: B64 = verifying_key.to_cose().into();
        let model_verifying_key = signature_key_pair
            .verifying_key
            .as_ref()
            .expect("verifying_key should be present");
        assert_eq!(
            actual_verifying_key.to_string(),
            *model_verifying_key,
            "Verifying key should be correctly included in the model"
        );

        assert!(
            signature_key_pair.wrapped_signing_key.is_some(),
            "wrapped_signing_key should be present"
        );
        assert!(
            signature_key_pair.signature_algorithm.is_some(),
            "signature_algorithm should be present"
        );

        // Assert security_state is present
        let security_state = model
            .security_state
            .as_ref()
            .expect("security_state should be present for V2 state");
        assert!(
            security_state.security_state.is_some(),
            "security_state content should be present"
        );
    }

    #[test]
    fn test_rotate_v1_to_v1_keeps_v1_state() {
        let store: KeyStore<KeySlotIds> = KeyStore::default();
        let mut ctx = store.context_mut();
        let (old_user_key_id, public_key, wrapped_state) = make_v1_wrapped_state(&mut ctx);
        let new_user_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);

        let rotated_state = rotate_account_cryptographic_state(
            &wrapped_state,
            &old_user_key_id,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("rotate_account_cryptographic_state should succeed");

        // The private key opens under the new user key, and is the same key pair
        let WrappedAccountCryptographicState::V1 { private_key } = &rotated_state else {
            panic!("a V1 user key must keep the account on V1");
        };
        let private_key_id = ctx
            .unwrap_private_key(new_user_key_id, private_key)
            .expect("private key should unwrap with the new user key");
        assert_eq!(ctx.get_public_key(private_key_id).unwrap(), public_key);

        // The request model carries no V2 fields
        let model = rotate_account_cryptographic_state_to_request_model(
            &wrapped_state,
            &old_user_key_id,
            &new_user_key_id,
            &mut ctx,
        )
        .expect("rotate_account_cryptographic_state_to_request_model should succeed");
        assert!(model.signature_key_pair.is_none());
        assert!(model.security_state.is_none());
    }
}
