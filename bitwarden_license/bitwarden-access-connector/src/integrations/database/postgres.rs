use std::{error::Error as _, num::NonZeroU32};

use async_trait::async_trait;
use tokio_postgres::{Client, Config, NoTls, config::SslMode};
use tokio_postgres_rustls::MakeRustlsConnect;

use super::{
    Driver, TIMEOUTS, account_error,
    failure::{Failure, Phase, Role, bounded, io_kind_name},
    scram::{self, ScramVerifier},
    settings::{Target, Tls},
    tls,
};
use crate::{error::SafeDetail, integrations::IntegrationError};

/// The database to open when the target names none. Every PostgreSQL server has it.
const DEFAULT_DATABASE: &str = "postgres";

/// PostgreSQL truncates a longer identifier to this many bytes instead of refusing it, which
/// would aim the reset at a different role.
const MAX_ROLE_BYTES: usize = 63;

/// Rotates PostgreSQL roles with `ALTER ROLE ... PASSWORD`, sending a SCRAM-SHA-256 verifier so the
/// plaintext never reaches the server, its logs or its statistics views.
#[derive(Debug, Default)]
pub(super) struct PostgresDriver;

impl PostgresDriver {
    pub(super) async fn connect(
        target: &Target<'_>,
        user: &str,
        password: &str,
    ) -> Result<Client, Failure> {
        let mut config = Config::new();
        config
            .host(target.host)
            .port(target.port)
            .user(user)
            .password(password)
            .dbname(target.database.unwrap_or(DEFAULT_DATABASE))
            .connect_timeout(TIMEOUTS.connect);

        match target.tls {
            Tls::Required { ca_certificate } => {
                config.ssl_mode(SslMode::Require);
                let make_tls = MakeRustlsConnect::new(tls::client_config(ca_certificate)?);
                bounded(TIMEOUTS.connect, async {
                    let (client, connection) =
                        config.connect(make_tls).await.map_err(|e| pg_failure(&e))?;
                    tokio::spawn(connection);
                    Ok(client)
                })
                .await
            }
            Tls::Disabled => {
                config.ssl_mode(SslMode::Disable);
                bounded(TIMEOUTS.connect, async {
                    let (client, connection) =
                        config.connect(NoTls).await.map_err(|e| pg_failure(&e))?;
                    tokio::spawn(connection);
                    Ok(client)
                })
                .await
            }
        }
    }
}

#[async_trait]
impl Driver for PostgresDriver {
    async fn reset_password(
        &self,
        target: &Target<'_>,
        identity: &str,
        new_password: &str,
    ) -> Result<(), IntegrationError> {
        let role = parse_role(identity, target)?;
        // No PostgreSQL client can send a NUL in a login, so such a password could never be used.
        if new_password.contains('\0') {
            return Err(account_error("PasswordNotEncodable"));
        }
        let before_write = |f: Failure| f.into_error(Phase::BeforeWrite, Role::Admin);
        let client = Self::connect(target, target.admin_user, target.admin_password)
            .await
            .map_err(before_write)?;
        // A separate statement, because a timeout set inside the same query string doesn't
        // govern the rest of it on every supported server version.
        bounded(TIMEOUTS.operation, async {
            client
                .batch_execute(&session_settings_sql())
                .await
                .map_err(|e| pg_failure(&e))
        })
        .await
        .map_err(before_write)?;
        let setting = bounded(TIMEOUTS.operation, async {
            client
                .simple_query(SCRAM_ITERATIONS_SQL)
                .await
                .map_err(|e| pg_failure(&e))
        })
        .await
        .map_err(before_write)?;
        let iterations = scram_iterations(first_value(&setting));
        let password = new_password.to_owned();
        // A server may raise `scram_iterations` far above the default, so the key derivation
        // stays off the runtime's worker threads.
        let verifier =
            tokio::task::spawn_blocking(move || ScramVerifier::make(&password, iterations))
                .await
                .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()));
        let statement = alter_role_sql(role, &verifier)
            .ok_or_else(|| account_error("InvalidAccountIdentity"))?;
        bounded(TIMEOUTS.operation, async {
            client
                .batch_execute(&statement)
                .await
                .map_err(|e| pg_failure(&e))
        })
        .await
        .map_err(|f| f.into_error(Phase::Write, Role::Admin))
    }

    async fn verify_login(
        &self,
        target: &Target<'_>,
        identity: &str,
        new_password: &str,
    ) -> Result<(), IntegrationError> {
        // Opening the connection is the proof: the server authenticated the new password. The
        // database privilege check comes after authentication, so a role that may not open the
        // configured database has still proven the password.
        match Self::connect(target, identity, new_password).await {
            Ok(_) | Err(Failure::PermissionDenied) => Ok(()),
            Err(f) => Err(f.into_error(Phase::AfterWrite, Role::Rotated)),
        }
    }

    async fn terminate_sessions(
        &self,
        target: &Target<'_>,
        identity: &str,
    ) -> Result<(), IntegrationError> {
        let role = parse_role(identity, target)?;
        let as_error = |f: Failure| f.into_error(Phase::AfterWrite, Role::Admin);
        let client = Self::connect(target, target.admin_user, target.admin_password)
            .await
            .map_err(as_error)?;
        bounded(TIMEOUTS.operation, async {
            client
                .query(TERMINATE_SQL, &[&role])
                .await
                .map(drop)
                .map_err(|e| pg_failure(&e))
        })
        .await
        .map_err(as_error)
    }
}

/// `usename` is bound as a parameter, so no role name is ever spliced into this statement. Every
/// function, view and operator is schema-qualified because the admin role's `search_path` is
/// whatever its owner configured, and an unqualified name could resolve to an object that
/// redirects the termination.
const TERMINATE_SQL: &str = "SELECT pg_catalog.pg_terminate_backend(pid) \
     FROM pg_catalog.pg_stat_activity \
     WHERE usename OPERATOR(pg_catalog.=) $1 \
     AND pid OPERATOR(pg_catalog.<>) pg_catalog.pg_backend_pid()";

/// A role name the driver can aim a statement at. The connector's own admin login is refused:
/// resetting it would cut off the connection that every later rotation depends on.
fn parse_role<'a>(identity: &'a str, target: &Target<'_>) -> Result<&'a str, IntegrationError> {
    if identity.is_empty() || identity.len() > MAX_ROLE_BYTES || identity.contains('\0') {
        return Err(account_error("InvalidAccountIdentity"));
    }
    if truncate_identifier(identity) == truncate_identifier(target.admin_user) {
        return Err(account_error("AdminAccountNotRotatable"));
    }
    Ok(identity)
}

/// The name the server resolves a login to: it clips an identifier longer than 63 bytes at a
/// character boundary, so a longer admin name logs in as its clipped form.
fn truncate_identifier(name: &str) -> &str {
    let mut end = name.len().min(MAX_ROLE_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name.get(..end).unwrap_or(name)
}

/// The server's `scram_iterations`, which exists from PostgreSQL 16 on and is NULL before that.
const SCRAM_ITERATIONS_SQL: &str = "SELECT current_setting('scram_iterations', true)";

fn first_value(messages: &[tokio_postgres::SimpleQueryMessage]) -> Option<&str> {
    messages.iter().find_map(|message| match message {
        tokio_postgres::SimpleQueryMessage::Row(row) => row.get(0),
        _ => None,
    })
}

/// The iteration count the server would use itself, so the connector's verifier is never weaker
/// than one the server makes.
fn scram_iterations(setting: Option<&str>) -> NonZeroU32 {
    setting
        .and_then(|value| value.parse().ok())
        .and_then(NonZeroU32::new)
        .unwrap_or(scram::DEFAULT_ITERATIONS)
}

/// A double-quoted identifier, with embedded quotes doubled. `None` if it holds a NUL, which no
/// quoting can carry.
fn quote_ident(name: &str) -> Option<String> {
    (!name.contains('\0')).then(|| format!("\"{}\"", name.replace('"', "\"\"")))
}

/// An `E'...'` string literal. The escape-string form reads backslashes the same whatever
/// `standard_conforming_strings` says, so the value can't be reinterpreted by a server setting.
/// `None` if it holds a NUL.
fn quote_literal(value: &str) -> Option<String> {
    (!value.contains('\0')).then(|| {
        let escaped = value.replace('\\', "\\\\").replace('\'', "''");
        format!("E'{escaped}'")
    })
}

/// Makes the server cancel the password statement, lock waits included, before the client gives
/// up on it, so it can't stay queued and land later. It also forces a synchronous commit: a role
/// or database default of `off` would acknowledge a password change that a crash can still lose,
/// leaving the server on the old password while the vault holds the new one.
fn session_settings_sql() -> String {
    format!(
        "SET statement_timeout = {}; SET synchronous_commit = on",
        TIMEOUTS.server_statement.as_millis()
    )
}

/// `ALTER ROLE` is a utility statement, which takes no bind parameters, so both operands are
/// quoted. The server stores a value in verifier form as is, so the statement, and every log line
/// or statistics row that repeats it, holds no password.
fn alter_role_sql(role: &str, verifier: &ScramVerifier) -> Option<String> {
    Some(format!(
        "ALTER ROLE {} WITH PASSWORD {}",
        quote_ident(role)?,
        quote_literal(verifier.as_str())?
    ))
}

/// Maps an SQLSTATE to what it means for a rotation. Codes are listed in
/// <https://www.postgresql.org/docs/current/errcodes-appendix.html>.
fn failure_from_sql_state(state: &str) -> Failure {
    match state {
        // invalid_authorization_specification, invalid_password
        "28000" | "28P01" => Failure::AuthRejected,
        // insufficient_privilege
        "42501" => Failure::PermissionDenied,
        // undefined_object: the role to alter doesn't exist
        "42704" => Failure::AccountNotFound,
        // invalid_parameter_value: what `passwordcheck` raises for a weak password
        "22023" => Failure::PasswordPolicy,
        // read_only_sql_transaction
        "25006" => Failure::ReadOnly,
        // query_canceled, lock_not_available: the statement timeout or a lock timeout stopped the
        // statement, and the transaction rolled back
        "57014" | "55P03" => Failure::Busy,
        // admin_shutdown, crash_shutdown: can arrive after the commit record was flushed
        "57P01" | "57P02" => Failure::ServerShutdown,
        // too_many_connections, cannot_connect_now, insufficient_resources, out_of_memory,
        // serialization_failure, deadlock_detected
        "53300" | "57P03" | "53000" | "53200" | "40001" | "40P01" => Failure::Busy,
        s if s.starts_with("08") => Failure::Network("ConnectionClosed"),
        other => Failure::Other(SafeDetail::from_sql_state(other)),
    }
}

fn pg_failure(err: &tokio_postgres::Error) -> Failure {
    if let Some(db) = err.as_db_error() {
        return failure_from_sql_state(db.code().code());
    }
    if err.is_closed() {
        return Failure::Network("ConnectionClosed");
    }
    let mut source = err.source();
    while let Some(cause) = source {
        if cause.is::<rustls::Error>() {
            return Failure::Tls;
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            let wraps_tls = io
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>());
            return if wraps_tls {
                Failure::Tls
            } else {
                Failure::Network(io_kind_name(io.kind()))
            };
        }
        source = cause.source();
    }
    // The client reports a server that refuses TLS, or a failed handshake, without a typed cause.
    if err.to_string().contains("TLS") {
        Failure::Tls
    } else {
        Failure::Network("NetworkError")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_quoted_with_embedded_quotes_doubled() {
        assert_eq!(quote_ident("app").as_deref(), Some("\"app\""));
        assert_eq!(quote_ident("a\"b").as_deref(), Some("\"a\"\"b\""));
        assert_eq!(
            quote_ident("x\"; DROP ROLE y; --").as_deref(),
            Some("\"x\"\"; DROP ROLE y; --\"")
        );
        assert_eq!(quote_ident("a\0b"), None);
    }

    #[test]
    fn literals_are_quoted_as_escape_strings() {
        assert_eq!(quote_literal("plain").as_deref(), Some("E'plain'"));
        assert_eq!(quote_literal("it's").as_deref(), Some("E'it''s'"));
        assert_eq!(quote_literal("a\\b").as_deref(), Some("E'a\\\\b'"));
        assert_eq!(quote_literal("\\'").as_deref(), Some("E'\\\\'''"));
        assert_eq!(quote_literal("a\0b"), None);
    }

    #[test]
    fn alter_role_sends_a_verifier_and_never_the_password() {
        let password = "p'w-sentinel";
        let verifier = ScramVerifier::make(password, scram::DEFAULT_ITERATIONS);
        let sql = alter_role_sql("svc app", &verifier).unwrap();
        assert_eq!(
            sql,
            format!(
                "ALTER ROLE \"svc app\" WITH PASSWORD E'{}'",
                verifier.as_str()
            )
        );
        assert!(!sql.contains(password));
        assert_eq!(alter_role_sql("a\0", &verifier), None);
    }

    #[test]
    fn the_server_iteration_count_is_used_when_it_has_one() {
        assert_eq!(scram_iterations(Some("10000")).get(), 10000);
        for unusable in [None, Some(""), Some("0"), Some("-1"), Some("many")] {
            assert_eq!(scram_iterations(unusable), scram::DEFAULT_ITERATIONS);
        }
    }

    #[test]
    fn the_server_side_limit_is_in_milliseconds() {
        assert!(session_settings_sql().starts_with("SET statement_timeout = 20000;"));
    }

    #[test]
    fn the_admin_session_commits_synchronously() {
        assert!(session_settings_sql().contains("SET synchronous_commit = on"));
    }

    #[test]
    fn the_termination_statement_qualifies_every_catalog_object() {
        assert!(TERMINATE_SQL.contains("pg_catalog.pg_terminate_backend("));
        assert!(TERMINATE_SQL.contains("pg_catalog.pg_stat_activity"));
        assert!(TERMINATE_SQL.contains("pg_catalog.pg_backend_pid()"));
        assert!(TERMINATE_SQL.contains("OPERATOR(pg_catalog.=)"));
        assert!(TERMINATE_SQL.contains("OPERATOR(pg_catalog.<>)"));
    }

    #[test]
    fn an_admin_name_over_63_bytes_is_refused_as_its_clipped_form() {
        let clipped = "a".repeat(63);
        let long = format!("{clipped}yyy");
        assert_eq!(truncate_identifier(&long), clipped);
        let wide = format!("{}é", "a".repeat(62));
        assert_eq!(truncate_identifier(&wide).len(), 62);
    }

    #[test]
    fn the_termination_statement_binds_the_role_and_spares_the_admin_session() {
        assert!(TERMINATE_SQL.contains("usename OPERATOR(pg_catalog.=) $1"));
        assert!(TERMINATE_SQL.contains("pid OPERATOR(pg_catalog.<>) pg_catalog.pg_backend_pid()"));
    }

    #[test]
    fn sql_states_map_to_what_they_mean() {
        assert_eq!(failure_from_sql_state("28P01"), Failure::AuthRejected);
        assert_eq!(failure_from_sql_state("28000"), Failure::AuthRejected);
        assert_eq!(failure_from_sql_state("42501"), Failure::PermissionDenied);
        assert_eq!(failure_from_sql_state("42704"), Failure::AccountNotFound);
        assert_eq!(failure_from_sql_state("22023"), Failure::PasswordPolicy);
        assert_eq!(failure_from_sql_state("25006"), Failure::ReadOnly);
        assert_eq!(failure_from_sql_state("53300"), Failure::Busy);
        assert_eq!(failure_from_sql_state("57P03"), Failure::Busy);
        assert_eq!(failure_from_sql_state("40P01"), Failure::Busy);
        assert_eq!(failure_from_sql_state("57014"), Failure::Busy);
        assert_eq!(failure_from_sql_state("55P03"), Failure::Busy);
        assert_eq!(failure_from_sql_state("57P01"), Failure::ServerShutdown);
        assert_eq!(failure_from_sql_state("57P02"), Failure::ServerShutdown);
        assert_eq!(
            failure_from_sql_state("08006"),
            Failure::Network("ConnectionClosed")
        );
        assert_eq!(
            failure_from_sql_state("42601"),
            Failure::Other(SafeDetail::from_sql_state("42601"))
        );
    }
}
