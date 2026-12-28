/// Internal Feature flag representation for the Bitwarden SDK client.
///
/// **Note:** The struct should be deserialized directly from the `api/config` endpoint. Take care
/// to ensure any appropriate aliases are used. By default we use `kebab-schema` but there may be
/// value in having shorter names.
///
/// **Note:** This struct while public, is intended for internal use and may change in future
/// releases.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Flags {
    /// Enable strict cipher field decryption (propagates errors instead of nulling fields).
    #[serde(alias = "pm-34500-strict-cipher-decryption")]
    pub strict_cipher_decryption: bool,

    /// Enable FedRAMP government region behavior.
    #[serde(alias = "fedrampGovRegion")]
    pub fedramp_gov_region: bool,

    /// Finish SSO JIT provisioning through the `sso-jit-provision-finish` endpoints. These
    /// endpoints let the client choose whether the organization membership stays Invited.
    #[serde(alias = "pm-34429-invite-link-auto-confirm")]
    pub invite_link_auto_confirm: bool,

    /// Generate composite ML-KEM key pairs instead of RSA key pairs for auth requests and new
    /// accounts.
    pub post_quantum_e2e_crypto_m1: bool,

    /// Replace the RSA key pairs of existing users with composite ML-KEM key pairs.
    pub post_quantum_migrate_existing_users: bool,

    /// Upgrade V1 user keys to V2 on key rotation. While off, a V1 user key rotates to a new V1
    /// user key, so older devices that cannot read V2 data keep working.
    pub force_upgrade_v2_encryption: bool,

    /// Allow creating ML-DSA passkeys. Signing with existing ML-DSA passkeys is not gated.
    pub ml_dsa_passkeys: bool,

    /// Allow creating ES384 (P-384) passkeys. Signing with existing P-384 passkeys is not gated.
    pub p384_passkeys: bool,

    /// Allow creating ES512 (P-521) passkeys. Signing with existing P-521 passkeys is not gated.
    pub p521_passkeys: bool,
}

impl Flags {
    /// Create a new `Flags` instance from a map of flag names and values.
    pub fn load_from_map(map: std::collections::HashMap<String, bool>) -> Self {
        let map = map
            .into_iter()
            .map(|(k, v)| (k, serde_json::Value::Bool(v)))
            .collect();
        serde_json::from_value(serde_json::Value::Object(map)).expect("Valid map")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_empty_map() {
        let map = std::collections::HashMap::new();
        let flags = Flags::load_from_map(map);
        assert!(!flags.strict_cipher_decryption);
    }

    #[test]
    fn test_load_valid_map() {
        let mut map = std::collections::HashMap::new();
        map.insert("strict-cipher-decryption".into(), true);
        let flags = Flags::load_from_map(map);
        assert!(flags.strict_cipher_decryption);
    }

    #[test]
    fn test_load_valid_map_alias() {
        let mut map = std::collections::HashMap::new();
        map.insert("pm-34500-strict-cipher-decryption".into(), true);
        let flags = Flags::load_from_map(map);
        assert!(flags.strict_cipher_decryption);
    }

    #[test]
    fn test_load_invite_link_auto_confirm_alias() {
        let mut map = std::collections::HashMap::new();
        map.insert("pm-34429-invite-link-auto-confirm".into(), true);
        let flags = Flags::load_from_map(map);
        assert!(flags.invite_link_auto_confirm);
    }

    #[test]
    fn test_load_post_quantum_e2e_crypto_m1() {
        let mut map = std::collections::HashMap::new();
        map.insert("post-quantum-e2e-crypto-m1".into(), true);
        let flags = Flags::load_from_map(map);
        assert!(flags.post_quantum_e2e_crypto_m1);
    }

    #[test]
    fn test_load_post_quantum_migrate_existing_users() {
        let mut map = std::collections::HashMap::new();
        map.insert("post-quantum-migrate-existing-users".into(), true);
        let flags = Flags::load_from_map(map);
        assert!(flags.post_quantum_migrate_existing_users);
    }

    #[test]
    fn test_load_invalid_map() {
        let mut map = std::collections::HashMap::new();
        map.insert("thisIsNotAFlag".into(), true);
        let flags = Flags::load_from_map(map);
        assert!(!flags.strict_cipher_decryption);
    }
}
