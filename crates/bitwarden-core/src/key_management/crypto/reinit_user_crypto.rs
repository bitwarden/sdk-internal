//! `reinit_user_crypto`: refresh an unlocked user's cryptographic state
//! intended to be used for mobile clients.

#![cfg(any(feature = "uniffi", feature = "wasm"))]

use bitwarden_crypto::SymmetricKeyAlgorithm;
use bitwarden_error::bitwarden_error;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{debug, error, info, warn};

#[cfg(feature = "wasm")]
use crate::key_management::wasm_unlock_state::copy_user_key_to_state;
use crate::{
    Client,
    key_management::{
        SymmetricKeySlotId, V2UpgradeToken,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};

/// State used to re-initialize an unlocked user's cryptographic state after
/// `accountCryptographicState` and `V2UpgradeToken` are received in a sync.
///
/// This presumes the SDK is already unlocked (has user key in memory).
#[derive(Serialize, Deserialize, Debug)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReinitUserCryptoRequest {
    /// The user's account cryptographic state, encrypted under the user key
    pub account_cryptographic_state: WrappedAccountCryptographicState,

    /// The SDK uses the in-store (V1) user key to extract the V2 user key from the token,
    /// then sets the V2 user key as the active user key before decrypting
    /// `account_cryptographic_state`.
    pub upgrade_token: V2UpgradeToken,
}

/// Errors that can occur when re-initializing user cryptography state.
#[derive(Debug, Error)]
#[bitwarden_error(flat)]
pub enum ReinitUserCryptoError {
    /// The SDK is not in an unlocked state, so it cannot re-initialize user crypto.
    #[error("The SDK must be unlocked to re-initialize user crypto")]
    NotUnlocked,
    /// The provided account cryptographic state is not V2. Re-initialization is only supported for
    /// upgrading to V2 encryption.
    #[error(
        "The provided account cryptographic state is not V2. Re-initialization is only supported for upgrading to V2 encryption."
    )]
    InvalidAccountCryptographicState,
    /// The local migrations (pin key and local user data key) that runs as part of the V1->V2
    /// upgrade failed, likely due to missing state or keys that should be present during the
    /// upgrade process. Clients should deconstruct the SDK and initialize a fresh instance to
    /// recover.
    #[error("Unable to run local migrations after user key upgrade")]
    LocalMigrationFailed,
    /// The provided upgrade token was invalid, such as not decrypting properly with the active user
    /// key, or containing unexpected data.
    #[error("Invalid upgrade token")]
    InvalidUpgradeToken,
    /// An error occurred during the cryptographic operations to re-initialize user crypto.
    #[error("Cryptography Initialization error")]
    CryptoInitialization,
    /// The SDK does not have a state bridge registered, which is required to perform V1->V2 local
    /// data migrations.
    #[error("No state bridge registered, re-initialization is not supported")]
    StateBridgeNotRegistered,
}

/// Re-initialize the user's cryptographic state during an unlock session for a V1 -> V2 upgrade.
/// If the user is already V2 this function is a no-op.
///
/// Requires the SDK to be unlocked and the client to have registered a state bridge. Replaces the
/// in-memory account cryptographic state with the provided one, and upgrades the active user key
/// from V1 to V2. Performs local data migrations for the local user data key and pin key.
///
/// Intended for mobile clients with `accountCryptographicState` and `V2UpgradeToken` received in
/// a sync for a V1 -> V2 encryption upgrade. This allows the client to apply the received account
/// cryptographic state and update to reinitialize the SDK without tearing down and recreating the
/// client.
pub(crate) async fn reinit_user_crypto(
    client: &Client,
    req: ReinitUserCryptoRequest,
) -> Result<(), ReinitUserCryptoError> {
    if !matches!(
        req.account_cryptographic_state,
        WrappedAccountCryptographicState::V2 { .. }
    ) {
        return Err(ReinitUserCryptoError::InvalidAccountCryptographicState);
    }

    if !client.internal.state_bridge.is_registered() {
        warn!("No state bridge registered, re-initialization is not supported.");
        return Err(ReinitUserCryptoError::StateBridgeNotRegistered);
    }

    {
        let mut ctx = client.internal.get_key_store().context_mut();

        if !ctx.has_symmetric_key(SymmetricKeySlotId::User) {
            return Err(ReinitUserCryptoError::NotUnlocked);
        }

        let current_algorithm = ctx
            .get_symmetric_key_algorithm(SymmetricKeySlotId::User)
            .map_err(|_| ReinitUserCryptoError::CryptoInitialization)?;

        let local_v2_user_key_id = match current_algorithm {
            SymmetricKeyAlgorithm::Aes256CbcHmac => {
                info!("V1 user key detected with upgrade token, extracting V2 key");
                req.upgrade_token
                    .unwrap_v2(SymmetricKeySlotId::User, &mut ctx)
                    .map_err(|_| ReinitUserCryptoError::InvalidUpgradeToken)?
            }
            SymmetricKeyAlgorithm::XAes256Gcm => {
                // If the active user key is already V2, then the upgrade token should not be
                // applied. We return here so calling reinit_user_crypto with the
                // same sync payload after a successful V2 upgrade is a no-op.
                debug!("Active user key is already V2, skipping re-initialization.");
                return Ok(());
            }
            SymmetricKeyAlgorithm::XChaCha20Poly1305 | SymmetricKeyAlgorithm::Aes256Gcm => {
                error!(
                    ?current_algorithm,
                    "Unexpected user key algorithm during reinit_user_crypto"
                );
                return Err(ReinitUserCryptoError::CryptoInitialization);
            }
        };

        req.account_cryptographic_state
            .set_to_context(
                &client.internal.security_state,
                local_v2_user_key_id,
                client.internal.get_key_store(),
                ctx,
            )
            .map_err(|e| {
                error!(error = ?e, "Failed to set account cryptographic state to context during reinit_user_crypto");
                ReinitUserCryptoError::CryptoInitialization
            })?;
    }

    client
        .internal
        .state_bridge
        .set_v2_upgrade_token(&req.upgrade_token)
        .await;

    // Without this the client state keeps the V1 key, and the next re-creation of the SDK from
    // state reads it back and runs a second rotation.
    #[cfg(feature = "wasm")]
    copy_user_key_to_state(client).await.map_err(|_| {
        error!("Failed to copy the upgraded user key to state during reinit_user_crypto");
        ReinitUserCryptoError::CryptoInitialization
    })?;

    super::on_unlock_handler(client, None).await.map_err(|e| {
        error!(error = ?e, "Failure in on_unlock_handler during reinit_user_crypto.");
        ReinitUserCryptoError::LocalMigrationFailed
    })?;

    info!("User crypto re-initialized successfully");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use bitwarden_crypto::{EncString, KeyStore, SymmetricCryptoKey, SymmetricKeyAlgorithm};

    use super::*;
    use crate::{
        Client, UserId,
        client::test_accounts::{test_bitwarden_com_account, test_bitwarden_com_account_v2},
        key_management::{
            KeySlotIds, PrivateKeySlotId, SigningKeySlotId, UnlockHandler, V2UpgradeToken,
            state_bridge::test_support::InMemoryStateBridge,
        },
    };

    // v2
    const TEST_VECTOR_USER_KEY_V2_B64: &str = "pQEEAlCxZkKFDpp70P5mWPmOjf3xAzoAARF5BIQDBAUGIFggCFcd6XLISUfLaITyU9yimrYHacdS5XhBayO2663jdSUB";
    const TEST_VECTOR_PRIVATE_KEY_V2: &str = "7.g1gdowE6AAEReQMZARwEULFmQoUOmnvQ/mZY+Y6N/fGhBVgYe16rmgYXX3Orgo6y5U5Z8eb+JHTGfcivWQTR+1rVWtHJhEm8G/AtE78Ud3S8qxZmstUKhC5u9xgPvx2e8Fe8QL80Dv0WoEsy0XEb+5EFd8xDlu7OBuCVv2MaoJ/XzAkbpn9IT1vMCPhvRuaktIWMNrQgJ1jnmqjTGObftA02sHnj938tLRNfilw8ln/PBO2GBZQVzTUYfnc+mBeedGyZAxhSxyUwtFB8h3HC/t9BGtLT/bm83Df8rwTc+rGFL5r+T6vczQ+6hvF6kKpUb37XwgLEDsc+J4UTb+4zHaDcTioOYq6Hki8PrsN9PWL57nkhRMi3fKgfz8GDtY+pjp7D9HYV6OMuveSK9l+h16enJwiFDy6XEx+eth4aHPT5hybnOfTWbkEIhUmPD3K2JKvUUxeL9Z6e1EtSylVitO4Lit485KYaY8VASW4MnAzPOUQVwZ4jowHr5X8g0jVtHiLeUuOwDGcqjO/q6//tkiCwjW/W79jk4eqMtqPbOl0XelYVmM4KZCslPZ+2IYS56g/gl8Q2Oj9UGq7QJCsZvV9rBNa4wS3uC9atoWWRqO2PTWkVTurakkK3Fc9VP2bC1lJaWoWVjYpyJJVZh77ktpD3VrFdrT62+de0iaWUAtAr/1ALToNzoTYu3ihyGb6FZMN//XLTKk8GhZGVCluEDClHnziBxCX7Qg/0HRiU7EjsYGhpFnmG2XkvZQb9Pds8gucTbmbUeVfjXZ/IOLm16G/tdit2VIf80zcsvhgxTYys4Cm12N+62fM3aT5L9lqWvBYOMDksy00/3uLPzWbLFWbKItaC1c+bceGS7UDrLim6Pm/Voo2jXCi6EHpXX2/THrJybRDwqmQi7UVWXR3aPx//q9busEXxRyeu0m4lq2AjhQWhOvfPjpJzNX1hRE9Bu7UKYJhUF6DAsXFFKpob0LoARpcjGLFLcO61yV6He2nQFAa+ULXxhrKbISzqO3Q2xMs2p3jQ4Ctm0T+03w9Y5/Yf1qNKaL6AayA2nf0thYgh+OHNEnnkFwvBnTyB5B32E+/cUy7bb3329Pz7h+ruLo5IhGZM5GiEjF4vOSZmZJZ1t2eR4U7oxX0VTpwFPPBUQ3O7A5C2l0g/pGCFda4QlgR5qRA09kaAd9VBSJbQABGH0zWlXNPAjPQ6M9CxxTv9lM/72RSzTvnJqjQNpWGQjYuTi++EN5QZ37Nmlcw9eSa6X1C97ADndWV46dlFowUUDXiczi+Q0bZmFtpvkRg0TWlicS/cURLIfpG7sGwgqIis5R4haQ+RDB1+4oC0xmncWqy7vMESW6trh+icEL2PybwGPnzdngUqEIw5fG9huX3BmxbJjukSjWWk2CH8AaY2lHRXttzpOhpfP9c1cmrwXXUuHwTFMiKdmdwSqGbgebUP25kB9priXO88Jri3Wb739KRV5M2k6/9AspCwpOqlKN6MZm2vElNI+cXSWMHeX3666p4ALr7Vu7+q7iw4s4cO09MMJWsaiTaZBsVRhdoocsej+091JM/yJ29TVDJEMp2vEiia8HQ4k2bH9W9XCB71cpygRMYTFRDJ3Yjly4MYg7whBQnkeu8IYagCY6UZ60V73qhKRZJKuiV6ZTC+objnMPMmi9Kd05WmYFab8ZDP8s4yhU0WJNXdZGwpX7pnoi0T+g/y94sfZNGs5QuKgNEX";
    const TEST_VECTOR_SIGNED_PUBLIC_KEY_V2: &str = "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";
    const TEST_VECTOR_SIGNING_KEY_V2: &str = "7.g1gcowE6AAEReQMYZQRQsWZChQ6ae9D+Zlj5jo398aEFWBhuyrTAdu+3y8YJWlKBfdotEItt7r6hGOJZBXJck5n99qNAKrGsn/anHAgVFNV8qbyMrh3X+hyF7F4yVDo2GLUckq91RK5oUCIjrjkZRPhuE4oKYcR0sAr6SM7JLXj/E+VyTNk5vyN3oluI8gMsuKqErWFqJC9pAhAXM8V8ju/x4f64IkA68NkWe3p0av6reJBaSrKjgMmP/fGtSegx2EMDnAu7BMf3p0VL3NJrFWOqyRhReJoVvxjXHqZryGuf81h3G7aPWoAUJNTLy1kYuqM6uEOgHo2Te8BKviM5I5sK8QDbc+8TgL9JNqckcDDnlYNhZLNpMlCr2OSgAMzKib4QP+Jf92jl4rtkpZ5MbQ7ZV8r5ojCZbbbRIKWGbILpHlgiyR3QlgoBYStlQ6PSDY8muSrYAWhT5ACecs2N7tsMAF+ri2I085YEbzYy7mioR39hKAcTAvQKumlYxBalam8Ic4JA2cma5V6SISknYP9XKjtzqJQrS9umLsK3kjr+aHvhhB3nCQhtKcwq+lQnTGHTYLlZx57ReJil3aGQeEA7SJR3QhGWRhM8TTxI9npIbOZ92/EMlWcVzuxBAK9/g5iYc2Eq/4HeodiQmJDXf6+wmzW8h5XfJsCkGOvHIr8BQpZEaC9NNAeMhDrJGYntV6NtsPLbM2x++dZR3drf8FtKO7jUd83b5O/FB8jwHto9WqEVNiIVZYeGJcRgbrzkngv9PGZWkqaAwrID7ZkA1etsjo3hnMKDAYKawujAOcz6QiPMg0GcSJIKWHtSU9pE0xnbevHxFbCgcuQVZ1EpeMx4p7UwYtstAgJkUs2vcLE1qWi2vaCDltDXmnGRWbDbl4atY1wjk1lrOQ9WNqNw8+dvOpay8V++EO3NovbflWvLb+OCM/iVDzkBYJ9GJ1mJ3QT2gPMrEmUWGCJZdGdemSoqzHDp6WSBelvuqCFxr7XRk+LjqVxNe5aZayucYkm7xYEmI6ygL9rticjYjot0imeMbEVZNz7QYtuOh385Y9ajArkK7KpwPy0Zfmqd8o2xh8Ov9pcw2PlZYwfCw808Namdi33SZRJgVt8lErk87hd0qNxdAY5vk9KPUmdNTLsMJ2+nWuNqgH6hPHijxOwi5TlaRERMZdepoq7LjLvW9QPpHtSDh28YSPSdWo4Dpc0kQlXttUu6KSmzMlelPNRPNafXK3tnAlyxTBGo1PEQymJWJAqLTWgEF4ai13QDjZnkcXR60XXRMu55fK2hoicND+rI9ienV0Q5ICM7RPNuEdiOTtd89cKO1CtD3wDiR+L3fy+PV+rSgz5uMYIXAetEmmHKV4NrIOxNJmzryoFcoCg9jjFYZqjUM3Mo//fC4Kx1r3lFhO6Md0pjcOzW91e3p4Qq7FKgxBisViKBJiqySVaLCCm711mLU0Pjz4RGyErUWamKr1CXaha8d90tbQsQyHkHf6aLtYYCsnUR+W/zjUFwIaPxjL03G8j/Csm+BqtD8YIoxdVSkMj8DMeVKrZ+LwM2FKi3+XMNYos1n8E+VY7HQKhqrWCMDzyVQdwal3iLKw4ropoGofgJ/jL8evbOCRRZ83GJOHqRgAK9jvhq16IeEYdGLx10W7CF2HDz/QmkcoDtpWtkvRCgPMV/Ze2r2+dujl8PHfY8kM6sWKPxPNww2vYBy1VnIn5x6FRBNNfh6e5I/jXkD1gCs906pCdXBP07288FnFq7NOKpasyVxpEACo7NAo/XwQQaME8ipVvnH0T5TDnhhkCLKrx5Z8N2gUKmfAfeTgOPs0EgQ0+mrK7tUJ7KsU1TBPLhS+DzqHA75IV/zOMbzaM1DhO++2E73bOwIZZ7JKWAJUFSJBudfedH1xMBvKFRAm8n1HOAASKipROmfTYglMDRHwgdtdxpqw==";
    const TEST_VECTOR_SECURITY_STATE_V2: &str = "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";

    // v1
    const TEST_VECTOR_PRIVATE_KEY_V1: &str = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";

    fn make_mock_upgrade_token() -> V2UpgradeToken {
        let key_store = KeyStore::<KeySlotIds>::default();
        let mut ctx = key_store.context_mut();
        let v1_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let v2_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);
        V2UpgradeToken::create(v1_id, v2_id, &ctx).unwrap()
    }

    fn register_in_memory_bridge(client: &Client) {
        client
            .km_state_bridge()
            .register_bridge(Box::new(InMemoryStateBridge::default()));
    }

    /// Assert that the client's active user key is XAES-256-GCM and matches `expected_v2_key`.
    fn assert_active_user_key_is_v2(client: &Client, expected_v2_key: &SymmetricCryptoKey) {
        let key_store = client.internal.get_key_store();
        let ctx = key_store.context();
        let algorithm = ctx
            .get_symmetric_key_algorithm(SymmetricKeySlotId::User)
            .unwrap();
        assert_eq!(
            algorithm,
            SymmetricKeyAlgorithm::XAes256Gcm,
            "user-slot algorithm must be XAES-256-GCM after upgrade"
        );

        #[allow(deprecated)]
        let user_key = ctx
            .dangerous_get_symmetric_key(SymmetricKeySlotId::User)
            .unwrap();
        assert_eq!(user_key, expected_v2_key);
    }

    /// V2 wrapped state from the test vectors. Wrapped under the V2 test user
    /// key, so it only decrypts cleanly when paired with that key.
    fn test_vector_v2_account_state() -> WrappedAccountCryptographicState {
        WrappedAccountCryptographicState::V2 {
            private_key: TEST_VECTOR_PRIVATE_KEY_V2.parse().unwrap(),
            signing_key: TEST_VECTOR_SIGNING_KEY_V2.parse().unwrap(),
            security_state: TEST_VECTOR_SECURITY_STATE_V2.parse().unwrap(),
            signed_public_key: TEST_VECTOR_SIGNED_PUBLIC_KEY_V2.parse().unwrap(),
        }
    }

    fn test_vector_v1_account_state() -> WrappedAccountCryptographicState {
        WrappedAccountCryptographicState::V1 {
            private_key: TEST_VECTOR_PRIVATE_KEY_V1.parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn reinit_user_crypto_returns_not_unlocked_when_locked() {
        let client = Client::new_test(None);
        register_in_memory_bridge(&client);

        let result = reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token: make_mock_upgrade_token(),
            },
        )
        .await;

        assert!(
            matches!(result, Err(ReinitUserCryptoError::NotUnlocked)),
            "reinit on a locked SDK must return NotUnlocked, got {result:?}"
        );
    }

    #[tokio::test]
    async fn reinit_user_crypto_is_noop_when_active_user_is_already_v2() {
        let client = Client::init_test_account(test_bitwarden_com_account_v2()).await;
        register_in_memory_bridge(&client);

        let result = reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token: make_mock_upgrade_token(),
            },
        )
        .await;

        assert!(
            result.is_ok(),
            "reinit on an already-V2 user must be a no-op and return Ok, got {result:?}"
        );

        let expected_v2_key =
            SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        assert_active_user_key_is_v2(&client, &expected_v2_key);

        let upgrade_token = client.internal.state_bridge.get_v2_upgrade_token().await;
        assert!(
            upgrade_token.is_none(),
            "reinit on an already-V2 user must not set the upgrade token"
        );
    }

    #[tokio::test]
    async fn reinit_user_crypto_upgrades_v1_to_v2_with_token() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        register_in_memory_bridge(&client);

        // Build a V2 user key, install it into a temporary local slot, and
        // create an upgrade token linking the active V1 user key to it.
        let expected_v2_key =
            SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        let upgrade_token = {
            let mut ctx = client.internal.get_key_store().context_mut();
            let v2_key_id = ctx.add_local_symmetric_key(expected_v2_key.clone());
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token: upgrade_token.clone(),
            },
        )
        .await
        .expect("V1→V2 reinit with a valid upgrade token should succeed");

        assert_active_user_key_is_v2(&client, &expected_v2_key);

        assert_eq!(
            client.internal.get_security_version(),
            2,
            "security version must reflect the V2 state"
        );

        {
            let key_store = client.internal.get_key_store();
            let ctx = key_store.context();
            assert!(
                ctx.has_signing_key(SigningKeySlotId::UserSigningKey),
                "user signing key must be set after V1→V2 upgrade"
            );
            assert!(
                ctx.has_private_key(PrivateKeySlotId::UserPrivateKey),
                "user private key must be set after V1→V2 upgrade"
            );
        }

        let stored_token = client
            .internal
            .state_bridge
            .get_v2_upgrade_token()
            .await
            .expect("the upgrade token must be set on the state bridge after reinit");
        assert_eq!(
            stored_token.wrapped_user_key_1,
            upgrade_token.wrapped_user_key_1
        );
        assert_eq!(
            stored_token.wrapped_user_key_2,
            upgrade_token.wrapped_user_key_2
        );
    }

    #[tokio::test]
    async fn reinit_user_crypto_called_twice_with_same_payload_is_noop() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        register_in_memory_bridge(&client);

        let expected_v2_key =
            SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        let upgrade_token = {
            let mut ctx = client.internal.get_key_store().context_mut();
            let v2_key_id = ctx.add_local_symmetric_key(expected_v2_key.clone());
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        let request = || ReinitUserCryptoRequest {
            account_cryptographic_state: test_vector_v2_account_state(),
            upgrade_token: upgrade_token.clone(),
        };

        // First call performs the V1→V2 upgrade.
        reinit_user_crypto(&client, request())
            .await
            .expect("V1→V2 reinit with a valid upgrade token should succeed");
        assert_active_user_key_is_v2(&client, &expected_v2_key);

        // Second call with the same payload is a no-op: the active user key is
        // already V2, so the token is never re-applied.
        reinit_user_crypto(&client, request())
            .await
            .expect("re-applying the same upgrade after success should be a no-op");
        assert_active_user_key_is_v2(&client, &expected_v2_key);
    }

    #[derive(Default)]
    struct CountingUnlockHandler {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl UnlockHandler for CountingUnlockHandler {
        async fn on_unlock(&self, _client: &Client) {
            self.calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn reinit_user_crypto_does_not_run_unlock_handlers() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        register_in_memory_bridge(&client);
        let handler = Arc::new(CountingUnlockHandler::default());
        client.register_unlock_handler(handler.clone());
        let expected_v2_key =
            SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        let upgrade_token = {
            let mut ctx = client.internal.get_key_store().context_mut();
            let v2_key_id = ctx.add_local_symmetric_key(expected_v2_key.clone());
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token,
            },
        )
        .await
        .expect("V1→V2 reinit with a valid upgrade token should succeed");

        assert_active_user_key_is_v2(&client, &expected_v2_key);
        assert_eq!(handler.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn reinit_user_crypto_invalid_upgrade_token_returns_error() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        register_in_memory_bridge(&client);

        // Token built with a different V1 key — unwrapping with the client's
        // V1 key will fail.
        let mismatched_token = make_mock_upgrade_token();

        let result = reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token: mismatched_token,
            },
        )
        .await;

        assert!(
            matches!(result, Err(ReinitUserCryptoError::InvalidUpgradeToken)),
            "mismatched upgrade token must return InvalidUpgradeToken, got {result:?}"
        );
    }

    #[tokio::test]
    async fn reinit_user_crypto_returns_crypto_initialization_on_key_mismatch() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        register_in_memory_bridge(&client);

        // Build an upgrade token whose V2 target is a fresh random key (not the
        // test-vector key). `unwrap_v2` only checks internal token consistency,
        // so it succeeds, but the resolved V2 key cannot decrypt the
        // test-vector account state.
        let upgrade_token = {
            let mut ctx = client.internal.get_key_store().context_mut();
            let v2_key_id = ctx.make_symmetric_key(SymmetricKeyAlgorithm::XAes256Gcm);
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        let result = reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token,
            },
        )
        .await;

        assert!(
            matches!(result, Err(ReinitUserCryptoError::CryptoInitialization)),
            "a V2 key that cannot decrypt the account state must return CryptoInitialization, got {result:?}"
        );

        // `set_to_context` resolves the V2 key into a local slot and fails
        // before it ever rewrites the User slot, so the original V1 user key is
        // left intact. The active session remains usable on failure.
        let key_store = client.internal.get_key_store();
        let ctx = key_store.context();
        assert!(
            ctx.has_symmetric_key(SymmetricKeySlotId::User),
            "the original V1 user key must remain in the User slot on failure"
        );
        assert_eq!(
            ctx.get_symmetric_key_algorithm(SymmetricKeySlotId::User)
                .unwrap(),
            SymmetricKeyAlgorithm::Aes256CbcHmac,
            "the User slot must still hold the original V1 key on failure"
        );
    }

    #[tokio::test]
    async fn reinit_user_crypto_returns_invalid_account_state_on_v1_request() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;

        let result = reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v1_account_state(),
                upgrade_token: make_mock_upgrade_token(),
            },
        )
        .await;

        assert!(
            matches!(
                result,
                Err(ReinitUserCryptoError::InvalidAccountCryptographicState)
            ),
            "a V1 account state must return InvalidAccountState, got {result:?}"
        );
    }

    #[tokio::test]
    async fn reinit_user_crypto_returns_state_bridge_not_registered_when_no_bridge() {
        let client = Client::init_test_account(test_bitwarden_com_account()).await;

        let result = reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token: make_mock_upgrade_token(),
            },
        )
        .await;

        assert!(
            matches!(result, Err(ReinitUserCryptoError::StateBridgeNotRegistered)),
            "reinit without a registered state bridge must return StateBridgeNotRegistered, got {result:?}"
        );
    }

    #[tokio::test]
    async fn reinit_user_crypto_v1_v2_upgrade_rewraps_local_user_data_key() {
        use crate::key_management::LocalUserDataKeyState;

        // Bootstrap a V1 client to materialize a V1-wrapped LocalUserDataKey state.
        let client = Client::init_test_account(test_bitwarden_com_account()).await;
        let user_id = UserId::new(uuid::uuid!("060000fb-0922-4dd3-b170-6e15cb5df8c8"));
        register_in_memory_bridge(&client);

        // The V1 init plants a V1-wrapped local user data key in state.
        let v1_user_data_key = client
            .platform()
            .state()
            .get::<LocalUserDataKeyState>()
            .unwrap()
            .get(user_id)
            .await
            .unwrap()
            .expect("V1 init should plant a LocalUserDataKey state");
        assert!(
            matches!(
                v1_user_data_key.wrapped_key,
                EncString::Aes256Cbc_HmacSha256_B64 { .. }
            ),
            "initial local user data key should be V1-wrapped"
        );

        let v2_key = SymmetricCryptoKey::try_from(TEST_VECTOR_USER_KEY_V2_B64.to_string()).unwrap();
        let upgrade_token = {
            let mut ctx = client.internal.get_key_store().context_mut();
            let v2_key_id = ctx.add_local_symmetric_key(v2_key.clone());
            V2UpgradeToken::create(SymmetricKeySlotId::User, v2_key_id, &ctx).unwrap()
        };

        reinit_user_crypto(
            &client,
            ReinitUserCryptoRequest {
                account_cryptographic_state: test_vector_v2_account_state(),
                upgrade_token,
            },
        )
        .await
        .expect("V1→V2 reinit with a valid upgrade token should succeed");

        // The persisted wrapped local user data key must now be sealed with the V2 user key.
        let rewrapped_state = client
            .platform()
            .state()
            .get::<LocalUserDataKeyState>()
            .unwrap()
            .get(user_id)
            .await
            .unwrap()
            .expect("LocalUserDataKey state must remain present");
        assert!(
            matches!(
                rewrapped_state.wrapped_key,
                EncString::Cose_Encrypt0_B64 { .. }
            ),
            "rewrapped key should be sealed with the V2 user key"
        );
        assert_ne!(rewrapped_state.wrapped_key, v1_user_data_key.wrapped_key);
    }
}
