use std::{fmt, net::Ipv6Addr};

use bitwarden_pam::RotationFailureCode;
use bitwarden_sensitive_value::ExposeSensitive as _;

use crate::{
    error::{Retry, SafeDetail},
    integrations::{IntegrationError, TargetEffect},
    resolver::{
        ResolvedCredentials,
        env::{
            CA_CERTIFICATE_SUFFIX, DB_ADMIN_PASSWORD_SUFFIX, DB_ADMIN_USER_SUFFIX,
            DB_ENGINE_SUFFIX, DB_HOST_SUFFIX, DB_NAME_SUFFIX, DB_PORT_SUFFIX, DB_TLS_SUFFIX,
        },
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Engine {
    Postgres,
    MySql,
}

impl Engine {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" => Some(Self::Postgres),
            "mysql" | "mariadb" => Some(Self::MySql),
            _ => None,
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::MySql => 3306,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tls<'a> {
    /// Encrypted, with the certificate chain and host name verified. `ca_certificate` is a PEM
    /// file of trust anchors used on top of the platform's.
    Required { ca_certificate: Option<&'a str> },
    /// Plaintext. Only reachable through an explicit `DB_TLS=disabled`.
    Disabled,
}

pub(super) struct Target<'a> {
    pub(super) engine: Engine,
    pub(super) host: &'a str,
    pub(super) port: u16,
    /// The database to open; the engine's default when `None`.
    pub(super) database: Option<&'a str>,
    pub(super) admin_user: &'a str,
    pub(super) admin_password: &'a str,
    pub(super) tls: Tls<'a>,
}

// Hand-written to keep the admin password and the identity of the host out of the output.
impl fmt::Debug for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("engine", &self.engine)
            .field("host", &"[REDACTED]")
            .field("admin_user", &"[REDACTED]")
            .field("admin_password", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl<'a> Target<'a> {
    pub(super) fn resolve(creds: &'a ResolvedCredentials) -> Result<Self, IntegrationError> {
        let engine = Engine::parse(get(creds, DB_ENGINE_SUFFIX)?)
            .ok_or_else(|| invalid("InvalidDbEngine"))?;
        let host = get(creds, DB_HOST_SUFFIX)?;
        if !is_plain_host(host) {
            return Err(invalid("InvalidDbHost"));
        }
        let port = match optional(creds, DB_PORT_SUFFIX) {
            None => engine.default_port(),
            Some(raw) => raw
                .trim()
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| invalid("InvalidDbPort"))?,
        };
        let ca_certificate =
            optional(creds, CA_CERTIFICATE_SUFFIX).filter(|path| !path.trim().is_empty());
        let tls = match optional(creds, DB_TLS_SUFFIX).map(|tls| tls.trim().to_ascii_lowercase()) {
            None => Tls::Required { ca_certificate },
            Some(tls) if tls == "required" => Tls::Required { ca_certificate },
            // A CA means the operator expects an encrypted connection; plaintext would drop it
            // without a word.
            Some(tls) if tls == "disabled" && ca_certificate.is_some() => {
                return Err(invalid("DbTlsDisabledWithCaCertificate"));
            }
            Some(tls) if tls == "disabled" => Tls::Disabled,
            Some(_) => return Err(invalid("InvalidDbTls")),
        };
        Ok(Self {
            engine,
            host,
            port,
            database: optional(creds, DB_NAME_SUFFIX).filter(|name| !name.trim().is_empty()),
            admin_user: get_nonblank(creds, DB_ADMIN_USER_SUFFIX)?,
            admin_password: get_non_empty(creds, DB_ADMIN_PASSWORD_SUFFIX)?,
            tls,
        })
    }
}

/// A bare host name or IP address. A URL, a path (which a client would take for a Unix socket
/// and so talk plaintext), a comma-separated host list, a port or whitespace is refused, so a
/// mistyped value can't silently change where or how the client connects. Only an IPv6 literal
/// may contain a colon.
fn is_plain_host(host: &str) -> bool {
    if host.contains(':') {
        return host.parse::<Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn optional<'a>(creds: &'a ResolvedCredentials, suffix: &'static str) -> Option<&'a str> {
    creds.get(suffix).map(|s| s.expose().as_ref() as &str)
}

fn get<'a>(
    creds: &'a ResolvedCredentials,
    suffix: &'static str,
) -> Result<&'a str, IntegrationError> {
    optional(creds, suffix).ok_or_else(|| invalid(suffix))
}

/// A setting that is present but empty is as good as missing: an empty admin login would let a
/// `trust` rule in the server's access list through.
fn get_non_empty<'a>(
    creds: &'a ResolvedCredentials,
    suffix: &'static str,
) -> Result<&'a str, IntegrationError> {
    get(creds, suffix).and_then(|value| {
        if value.is_empty() {
            Err(invalid(suffix))
        } else {
            Ok(value)
        }
    })
}

fn get_nonblank<'a>(
    creds: &'a ResolvedCredentials,
    suffix: &'static str,
) -> Result<&'a str, IntegrationError> {
    get(creds, suffix).and_then(|value| {
        if value.trim().is_empty() {
            Err(invalid(suffix))
        } else {
            Ok(value)
        }
    })
}

fn invalid(kind: &'static str) -> IntegrationError {
    IntegrationError::new(
        Retry::Permanent,
        TargetEffect::NotApplied,
        RotationFailureCode::CredentialsUnresolved,
        SafeDetail::from_kind(kind),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "admin-pw-sentinel";

    fn creds(engine: &str) -> ResolvedCredentials {
        let mut creds = ResolvedCredentials::new();
        for (k, v) in [
            (DB_ENGINE_SUFFIX, engine),
            (DB_HOST_SUFFIX, "db.corp.example"),
            (DB_ADMIN_USER_SUFFIX, "rotator"),
            (DB_ADMIN_PASSWORD_SUFFIX, PASSWORD),
        ] {
            creds.insert(k.to_string(), v.to_string());
        }
        creds
    }

    #[test]
    fn defaults_follow_the_engine() {
        let c = creds("postgres");
        let t = Target::resolve(&c).unwrap();
        assert_eq!(t.engine, Engine::Postgres);
        assert_eq!(t.port, 5432);
        assert_eq!(
            t.tls,
            Tls::Required {
                ca_certificate: None
            }
        );
        assert_eq!(t.database, None);

        let c = creds("MariaDB");
        let t = Target::resolve(&c).unwrap();
        assert_eq!(t.engine, Engine::MySql);
        assert_eq!(t.port, 3306);
    }

    #[test]
    fn explicit_port_database_and_ca_are_picked_up() {
        let mut c = creds("mysql");
        c.insert(DB_PORT_SUFFIX.into(), "3307".into());
        c.insert(DB_NAME_SUFFIX.into(), "app".into());
        c.insert(CA_CERTIFICATE_SUFFIX.into(), "/etc/ca.pem".into());
        let t = Target::resolve(&c).unwrap();
        assert_eq!(t.port, 3307);
        assert_eq!(t.database, Some("app"));
        assert_eq!(
            t.tls,
            Tls::Required {
                ca_certificate: Some("/etc/ca.pem")
            }
        );
    }

    #[test]
    fn plaintext_needs_the_explicit_opt_out() {
        let mut c = creds("postgres");
        c.insert(DB_TLS_SUFFIX.into(), "disabled".into());
        assert_eq!(Target::resolve(&c).unwrap().tls, Tls::Disabled);

        for other in ["off", "false", "none", "prefer", ""] {
            let mut c = creds("postgres");
            c.insert(DB_TLS_SUFFIX.into(), other.into());
            let err = Target::resolve(&c).expect_err(other);
            assert_eq!(err.detail.as_str(), "error kind: InvalidDbTls", "{other}");
        }
    }

    #[test]
    fn tls_values_are_matched_without_regard_to_case() {
        for (value, disabled) in [
            ("DISABLED", true),
            (" Disabled ", true),
            ("Required", false),
            ("REQUIRED", false),
        ] {
            let mut c = creds("postgres");
            c.insert(DB_TLS_SUFFIX.into(), value.into());
            let tls = Target::resolve(&c).expect(value).tls;
            assert_eq!(tls == Tls::Disabled, disabled, "{value}");
        }
    }

    #[test]
    fn plaintext_with_a_ca_certificate_is_refused() {
        for tls in ["disabled", "DISABLED"] {
            let mut c = creds("postgres");
            c.insert(DB_TLS_SUFFIX.into(), tls.into());
            c.insert(CA_CERTIFICATE_SUFFIX.into(), "/etc/ca.pem".into());
            let err = Target::resolve(&c).expect_err(tls);
            assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
            assert_eq!(err.effect, TargetEffect::NotApplied);
            assert_eq!(
                err.detail.as_str(),
                "error kind: DbTlsDisabledWithCaCertificate"
            );
        }
        let mut c = creds("postgres");
        c.insert(DB_TLS_SUFFIX.into(), "disabled".into());
        c.insert(CA_CERTIFICATE_SUFFIX.into(), "  ".into());
        assert_eq!(Target::resolve(&c).unwrap().tls, Tls::Disabled);
    }

    #[test]
    fn required_is_accepted_explicitly() {
        let mut c = creds("postgres");
        c.insert(DB_TLS_SUFFIX.into(), "required".into());
        assert!(matches!(
            Target::resolve(&c).unwrap().tls,
            Tls::Required { .. }
        ));
    }

    #[test]
    fn missing_credentials_are_named_by_suffix() {
        for suffix in [
            DB_ENGINE_SUFFIX,
            DB_HOST_SUFFIX,
            DB_ADMIN_USER_SUFFIX,
            DB_ADMIN_PASSWORD_SUFFIX,
        ] {
            let mut c = ResolvedCredentials::new();
            for (k, v) in creds("postgres").iter() {
                if k != suffix {
                    c.insert(k.clone(), (*v.expose()).clone());
                }
            }
            let err = Target::resolve(&c).expect_err(suffix);
            assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
            assert_eq!(err.effect, TargetEffect::NotApplied);
            assert_eq!(err.detail.as_str(), format!("error kind: {suffix}"));
        }
    }

    #[test]
    fn an_unknown_engine_is_refused() {
        let err = Target::resolve(&creds("oracle")).expect_err("unsupported engine");
        assert_eq!(err.detail.as_str(), "error kind: InvalidDbEngine");
        let err = Target::resolve(&creds("sqlserver")).expect_err("cut from this build");
        assert_eq!(err.detail.as_str(), "error kind: InvalidDbEngine");
    }

    #[test]
    fn hosts_that_could_change_the_transport_are_refused() {
        for host in [
            "",
            "postgres://db",
            "/var/run/postgresql",
            "a,b",
            "db host",
            "db/",
            "user@db",
            "db?sslmode=disable",
        ] {
            let mut c = creds("postgres");
            c.insert(DB_HOST_SUFFIX.into(), host.into());
            let err = Target::resolve(&c).expect_err(host);
            assert_eq!(err.detail.as_str(), "error kind: InvalidDbHost", "{host}");
        }
        for host in ["db.corp.example", "10.0.0.5", "::1", "db_1"] {
            let mut c = creds("postgres");
            c.insert(DB_HOST_SUFFIX.into(), host.into());
            assert!(Target::resolve(&c).is_ok(), "{host}");
        }
    }

    #[test]
    fn a_host_with_a_port_or_stray_colons_is_refused() {
        for host in [
            "db.corp:5433",
            "db:",
            ":",
            "::::",
            "10.0.0.5:5433",
            "localhost:3306",
            "[::1]:5432",
            "::1:5432:zz",
            "fe80::1%eth0",
        ] {
            let mut c = creds("mysql");
            c.insert(DB_HOST_SUFFIX.into(), host.into());
            let err = Target::resolve(&c).expect_err(host);
            assert_eq!(
                err.code,
                RotationFailureCode::CredentialsUnresolved,
                "{host}"
            );
            assert_eq!(err.effect, TargetEffect::NotApplied, "{host}");
            assert_eq!(err.detail.as_str(), "error kind: InvalidDbHost", "{host}");
        }
        for host in ["::1", "2001:db8::5", "::ffff:10.0.0.5"] {
            let mut c = creds("postgres");
            c.insert(DB_HOST_SUFFIX.into(), host.into());
            assert!(Target::resolve(&c).is_ok(), "{host}");
        }
    }

    #[test]
    fn empty_or_blank_admin_settings_count_as_missing() {
        for (suffix, value) in [
            (DB_ADMIN_USER_SUFFIX, ""),
            (DB_ADMIN_USER_SUFFIX, "  "),
            (DB_ADMIN_USER_SUFFIX, "\t\n"),
            (DB_ADMIN_PASSWORD_SUFFIX, ""),
        ] {
            let mut c = creds("postgres");
            c.insert(suffix.into(), value.into());
            let err = Target::resolve(&c).expect_err(suffix);
            assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
            assert_eq!(err.effect, TargetEffect::NotApplied);
            assert_eq!(err.detail.as_str(), format!("error kind: {suffix}"));
        }
        let mut c = creds("postgres");
        c.insert(DB_ADMIN_PASSWORD_SUFFIX.into(), " ".into());
        assert_eq!(Target::resolve(&c).unwrap().admin_password, " ");
    }

    #[test]
    fn a_blank_database_name_falls_back_to_the_default() {
        for name in ["", "  ", "\t"] {
            let mut c = creds("postgres");
            c.insert(DB_NAME_SUFFIX.into(), name.into());
            assert_eq!(Target::resolve(&c).unwrap().database, None, "{name:?}");
        }
    }

    #[test]
    fn bad_ports_are_refused() {
        for port in ["0", "70000", "abc", "-1", ""] {
            let mut c = creds("postgres");
            c.insert(DB_PORT_SUFFIX.into(), port.into());
            let err = Target::resolve(&c).expect_err(port);
            assert_eq!(err.detail.as_str(), "error kind: InvalidDbPort", "{port}");
        }
    }

    #[test]
    fn debug_holds_no_secrets() {
        let c = creds("postgres");
        let debug = format!("{:?}", Target::resolve(&c).unwrap());
        assert!(!debug.contains(PASSWORD), "{debug}");
        assert!(!debug.contains("rotator"), "{debug}");
        assert!(!debug.contains("db.corp.example"), "{debug}");
    }
}
