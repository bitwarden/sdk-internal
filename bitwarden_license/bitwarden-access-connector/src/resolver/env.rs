//! Environment variable naming for per-target credentials.

use bitwarden_pam_sealed::SealedTargetSystemKind;
use uuid::Uuid;

pub(crate) const LDAP_HOST_SUFFIX: &str = "LDAP_HOST";
pub(crate) const BIND_DN_SUFFIX: &str = "BIND_DN";
pub(crate) const BASE_DN_SUFFIX: &str = "BASE_DN";
pub(crate) const BIND_PASSWORD_SUFFIX: &str = "BIND_PASSWORD";
pub(crate) const CA_CERTIFICATE_SUFFIX: &str = "CA_CERTIFICATE";
pub(crate) const DB_ENGINE_SUFFIX: &str = "DB_ENGINE";
pub(crate) const DB_HOST_SUFFIX: &str = "DB_HOST";
pub(crate) const DB_PORT_SUFFIX: &str = "DB_PORT";
pub(crate) const DB_NAME_SUFFIX: &str = "DB_NAME";
pub(crate) const DB_ADMIN_USER_SUFFIX: &str = "DB_ADMIN_USER";
pub(crate) const DB_ADMIN_PASSWORD_SUFFIX: &str = "DB_ADMIN_PASSWORD";
pub(crate) const DB_TLS_SUFFIX: &str = "DB_TLS";
pub(crate) const SSH_HOST_SUFFIX: &str = "SSH_HOST";
pub(crate) const SSH_USER_SUFFIX: &str = "SSH_USER";
pub(crate) const SSH_HOST_KEY_SUFFIX: &str = "SSH_HOST_KEY";
pub(crate) const SSH_PRIVATE_KEY_FILE_SUFFIX: &str = "SSH_PRIVATE_KEY_FILE";
pub(crate) const SSH_PASSWORD_SUFFIX: &str = "SSH_PASSWORD";
pub(crate) const SSH_PASSWORD_COMMAND_SUFFIX: &str = "SSH_PASSWORD_COMMAND";
pub(crate) const HOST_OS_SUFFIX: &str = "HOST_OS";

/// Environment variable suffixes required per target kind.
pub(crate) fn required_suffixes(kind: SealedTargetSystemKind) -> &'static [&'static str] {
    match kind {
        SealedTargetSystemKind::Entra => &["TENANT_ID", "CLIENT_ID", "CLIENT_SECRET"],
        SealedTargetSystemKind::CustomScript => &["SCRIPT"],
        SealedTargetSystemKind::ActiveDirectory => &[
            LDAP_HOST_SUFFIX,
            BIND_DN_SUFFIX,
            BASE_DN_SUFFIX,
            BIND_PASSWORD_SUFFIX,
        ],
        SealedTargetSystemKind::Database => &[
            DB_ENGINE_SUFFIX,
            DB_HOST_SUFFIX,
            DB_ADMIN_USER_SUFFIX,
            DB_ADMIN_PASSWORD_SUFFIX,
        ],
        // The privileged login is a key file or a password, so the driver checks for one of them.
        SealedTargetSystemKind::HostLocalAdmin => {
            &[SSH_HOST_SUFFIX, SSH_USER_SUFFIX, SSH_HOST_KEY_SUFFIX]
        }
    }
}

/// Env var prefix for a target, e.g. `BWAC_EC2C1D46_6A4B_4751_A310_AF9601317F2D_`. The `BWAC_`
/// keeps the name from starting with a digit, which systemd rejects.
pub(crate) fn prefix_for(id: Uuid) -> String {
    let mut s = id.to_string().to_uppercase();
    s = s.replace('-', "_");
    s.push('_');
    format!("BWAC_{s}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_plain_uuid() {
        let id: Uuid = "ec2c1d46-6a4b-4751-a310-af9601317f2d".parse().unwrap();
        assert_eq!(prefix_for(id), "BWAC_EC2C1D46_6A4B_4751_A310_AF9601317F2D_");
    }

    #[test]
    fn prefix_hyphens_replaced_by_underscores() {
        let id: Uuid = "00000000-0000-0000-0000-000000000001".parse().unwrap();
        let p = prefix_for(id);
        assert!(!p.contains('-'), "hyphens must be replaced: {p}");
        assert!(p.ends_with('_'), "must have trailing underscore: {p}");
    }

    #[test]
    fn prefix_fully_uppercased() {
        let id: Uuid = "aabbccdd-eeff-1122-3344-556677889900".parse().unwrap();
        let p = prefix_for(id);
        assert_eq!(p, p.to_uppercase(), "prefix must be all-uppercase: {p}");
    }
}
