use std::{future::Future, time::Duration};

use bitwarden_pam::RotationFailureCode;

use crate::{
    error::{Retry, SafeDetail},
    integrations::{IntegrationError, TargetEffect},
};

/// What a database failure means, independent of the engine that reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Failure {
    /// The server refused the login: wrong password, or a role that may not connect.
    AuthRejected,
    /// The server refused the login because no account fits the client's host.
    #[allow(
        dead_code,
        reason = "constructed by the MySQL driver added in the next change"
    )]
    HostNotAllowed,
    /// The server blocked the client's host after too many aborted connections.
    #[allow(
        dead_code,
        reason = "constructed by the MySQL driver added in the next change"
    )]
    HostBlocked,
    /// The account is locked or its password expired, so it can't log in.
    #[allow(
        dead_code,
        reason = "constructed by the MySQL driver added in the next change"
    )]
    AccountUnusable,
    /// No login from this host reaches the rotated account: another account of the same user name,
    /// or none, fits the client's host.
    #[allow(
        dead_code,
        reason = "constructed by the MySQL driver added in the next change"
    )]
    AccountNotReachable,
    /// The server stopped the statement, for example for a restart; it may have committed first.
    #[allow(
        dead_code,
        reason = "constructed by the MySQL driver added in the next change"
    )]
    Interrupted,
    /// The server refused the statement for lack of privilege.
    PermissionDenied,
    /// The account to rotate doesn't exist.
    AccountNotFound,
    /// The server refused `ALTER USER` without saying why: MySQL and MariaDB answer the same code
    /// for a missing account and, on MariaDB, for a password the policy plugin refused.
    #[allow(
        dead_code,
        reason = "constructed by the MySQL driver added in the next change"
    )]
    AccountMissingOrRejected,
    /// A password policy or complexity check rejected the new password.
    PasswordPolicy,
    /// The server is a read-only replica or in read-only mode.
    ReadOnly,
    /// The server refused the request without running it, for lack of connections or a lock
    /// conflict; the same request can succeed later.
    Busy,
    /// The server went down or dropped the session; a statement in flight may have committed.
    ServerShutdown,
    /// TLS could not be negotiated or the certificate was refused.
    Tls,
    /// The transport failed; a request in flight may or may not have been processed.
    Network(&'static str),
    /// No answer within the time limit.
    Timeout,
    /// A target setting is unusable, named by a fixed kind.
    Config(&'static str),
    /// Any other answer from the server, identified by its error code.
    Other(SafeDetail),
}

/// Whose credentials a failing connection presented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// The privileged connection that resets the password.
    Admin,
    /// The rotated account, holding the new password.
    Rotated,
}

/// Where in a rotation a failure happened, which decides what it says about the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// Connecting as the admin; nothing has been written.
    BeforeWrite,
    /// The password statement.
    Write,
    /// After a successful write.
    AfterWrite,
}

impl Phase {
    /// The effect when the outcome is known: the server answered, or nothing was sent.
    fn settled(self) -> TargetEffect {
        match self {
            Self::BeforeWrite | Self::Write => TargetEffect::NotApplied,
            Self::AfterWrite => TargetEffect::Applied,
        }
    }

    /// The effect when the request may have gone out before the failure.
    fn indeterminate(self) -> TargetEffect {
        match self {
            Self::BeforeWrite => TargetEffect::NotApplied,
            Self::Write => TargetEffect::Unknown,
            Self::AfterWrite => TargetEffect::Applied,
        }
    }
}

impl Failure {
    /// Only fixed kinds and server error codes reach the detail, never the server's message,
    /// which can echo role names and statement text.
    pub(super) fn into_error(self, phase: Phase, role: Role) -> IntegrationError {
        let settled = phase.settled();
        let rejected = |kind: &'static str| {
            IntegrationError::new(
                Retry::Permanent,
                settled,
                RotationFailureCode::TargetRejected,
                SafeDetail::from_kind(kind),
            )
        };
        let unreachable = |retry, effect, kind: &'static str| {
            IntegrationError::new(
                retry,
                effect,
                RotationFailureCode::TargetUnreachable,
                SafeDetail::from_kind(kind),
            )
        };
        match self {
            Self::AuthRejected if role == Role::Rotated => IntegrationError::new(
                Retry::Permanent,
                TargetEffect::Applied,
                RotationFailureCode::VerificationFailed,
                SafeDetail::from_kind("LoginRejected"),
            ),
            Self::AuthRejected => rejected("AdminAuthenticationFailed"),
            Self::HostNotAllowed | Self::AccountUnusable | Self::AccountNotReachable
                if role == Role::Rotated =>
            {
                let kind = match self {
                    Self::HostNotAllowed => "LoginHostNotAllowed",
                    Self::AccountUnusable => "LoginAccountLockedOrExpired",
                    _ => "LoginAccountNotReachable",
                };
                IntegrationError::new(
                    Retry::Permanent,
                    TargetEffect::Applied,
                    RotationFailureCode::VerificationFailed,
                    SafeDetail::from_kind(kind),
                )
            }
            Self::HostNotAllowed => rejected("AdminHostNotAllowed"),
            Self::AccountUnusable => rejected("AdminAccountLockedOrExpired"),
            Self::AccountNotReachable => rejected("LoginAccountNotReachable"),
            Self::HostBlocked => unreachable(Retry::Permanent, settled, "ClientHostBlocked"),
            Self::Interrupted => {
                unreachable(Retry::Transient, phase.indeterminate(), "QueryInterrupted")
            }
            Self::PermissionDenied => rejected("PermissionDenied"),
            Self::AccountNotFound => rejected("AccountNotFound"),
            Self::AccountMissingOrRejected => rejected("AccountMissingOrPasswordRejected"),
            Self::PasswordPolicy => rejected("PasswordPolicyRejected"),
            Self::ReadOnly => rejected("ServerReadOnly"),
            Self::Busy => unreachable(Retry::Transient, settled, "ServerBusy"),
            // A TLS error can also arrive while waiting for the answer to the statement.
            Self::Tls => unreachable(
                Retry::Permanent,
                phase.indeterminate(),
                "TlsHandshakeFailed",
            ),
            Self::ServerShutdown => {
                unreachable(Retry::Transient, phase.indeterminate(), "ServerShutdown")
            }
            Self::Network(kind) => unreachable(Retry::Transient, phase.indeterminate(), kind),
            Self::Timeout => {
                unreachable(Retry::Transient, phase.indeterminate(), "OperationTimeout")
            }
            Self::Config(kind) => IntegrationError::new(
                Retry::Permanent,
                settled,
                RotationFailureCode::CredentialsUnresolved,
                SafeDetail::from_kind(kind),
            ),
            Self::Other(detail) => IntegrationError::new(
                Retry::Permanent,
                settled,
                RotationFailureCode::TargetRejected,
                detail,
            ),
        }
    }
}

/// The database client crates set no overall time limit, so without this a server that stops
/// answering would hang the rotation.
pub(super) async fn bounded<T>(
    limit: Duration,
    work: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or(Err(Failure::Timeout))
}

/// Like [`io_kind_name`], for an error that may come from a name lookup. A failed lookup has no
/// kind of its own on stable Rust, so it is told by the message `std` gives it, which is read
/// here and never reported.
pub(super) fn io_error_name(err: &std::io::Error) -> &'static str {
    if err
        .to_string()
        .starts_with("failed to lookup address information")
    {
        return "HostNotFound";
    }
    io_kind_name(err.kind())
}

/// A stable name for a transport failure, never the OS message, which can carry addresses.
fn io_kind_name(kind: std::io::ErrorKind) -> &'static str {
    use std::io::ErrorKind::*;
    match kind {
        ConnectionRefused => "ConnectionRefused",
        ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof => "ConnectionClosed",
        TimedOut => "OperationTimeout",
        NotFound | AddrNotAvailable => "HostNotFound",
        HostUnreachable | NetworkUnreachable | NetworkDown => "HostUnreachable",
        _ => "NetworkError",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(failure: Failure, phase: Phase, role: Role) -> IntegrationError {
        failure.into_error(phase, role)
    }

    #[test]
    fn rotated_login_rejection_is_a_verification_failure_with_the_target_updated() {
        let e = err(Failure::AuthRejected, Phase::AfterWrite, Role::Rotated);
        assert_eq!(e.code, RotationFailureCode::VerificationFailed);
        assert_eq!(e.effect, TargetEffect::Applied);
        assert_eq!(e.retry, Retry::Permanent);
    }

    #[test]
    fn admin_login_rejection_leaves_the_target_unchanged() {
        let e = err(Failure::AuthRejected, Phase::BeforeWrite, Role::Admin);
        assert_eq!(e.code, RotationFailureCode::TargetRejected);
        assert_eq!(e.effect, TargetEffect::NotApplied);
        assert_eq!(e.detail.as_str(), "error kind: AdminAuthenticationFailed");
    }

    #[test]
    fn a_rejected_write_leaves_the_target_unchanged() {
        for failure in [
            Failure::PermissionDenied,
            Failure::AccountNotFound,
            Failure::AccountMissingOrRejected,
            Failure::PasswordPolicy,
            Failure::ReadOnly,
            Failure::Other(SafeDetail::from_kind("StatementRejected")),
        ] {
            let e = err(failure.clone(), Phase::Write, Role::Admin);
            assert_eq!(e.effect, TargetEffect::NotApplied, "{failure:?}");
            assert_eq!(e.retry, Retry::Permanent, "{failure:?}");
            assert_eq!(e.code, RotationFailureCode::TargetRejected, "{failure:?}");
        }
    }

    #[test]
    fn a_busy_server_is_transient_and_the_write_did_not_land() {
        let e = err(Failure::Busy, Phase::Write, Role::Admin);
        assert_eq!(e.retry, Retry::Transient);
        assert_eq!(e.effect, TargetEffect::NotApplied);
        assert_eq!(e.code, RotationFailureCode::TargetUnreachable);
    }

    #[test]
    fn a_transport_failure_during_the_write_is_unknown() {
        for failure in [
            Failure::Network("ConnectionClosed"),
            Failure::Timeout,
            Failure::ServerShutdown,
        ] {
            let e = err(failure.clone(), Phase::Write, Role::Admin);
            assert_eq!(e.effect, TargetEffect::Unknown, "{failure:?}");
            assert_eq!(e.retry, Retry::Transient, "{failure:?}");
            assert_eq!(
                e.code,
                RotationFailureCode::TargetUnreachable,
                "{failure:?}"
            );
        }
    }

    #[test]
    fn a_transport_failure_before_the_write_leaves_the_target_unchanged() {
        let e = err(Failure::Timeout, Phase::BeforeWrite, Role::Admin);
        assert_eq!(e.effect, TargetEffect::NotApplied);
    }

    #[test]
    fn a_transport_failure_after_the_write_keeps_the_target_updated() {
        let e = err(
            Failure::Network("ConnectionRefused"),
            Phase::AfterWrite,
            Role::Rotated,
        );
        assert_eq!(e.effect, TargetEffect::Applied);
    }

    #[test]
    fn a_tls_failure_during_the_write_is_unknown_but_permanent() {
        let e = err(Failure::Tls, Phase::Write, Role::Admin);
        assert_eq!(e.effect, TargetEffect::Unknown);
        assert_eq!(e.retry, Retry::Permanent);
        let e = err(Failure::Tls, Phase::AfterWrite, Role::Admin);
        assert_eq!(e.effect, TargetEffect::Applied);
    }

    #[test]
    fn tls_failures_are_permanent() {
        let e = err(Failure::Tls, Phase::BeforeWrite, Role::Admin);
        assert_eq!(e.retry, Retry::Permanent);
        assert_eq!(e.code, RotationFailureCode::TargetUnreachable);
        assert_eq!(e.detail.as_str(), "error kind: TlsHandshakeFailed");
    }

    #[test]
    fn config_failures_are_credentials_unresolved() {
        let e = err(
            Failure::Config("CaCertificateEmpty"),
            Phase::BeforeWrite,
            Role::Admin,
        );
        assert_eq!(e.code, RotationFailureCode::CredentialsUnresolved);
        assert_eq!(e.effect, TargetEffect::NotApplied);
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_turns_a_stalled_call_into_a_timeout() {
        let stalled = std::future::pending::<Result<(), Failure>>();
        let out = bounded(Duration::from_secs(5), stalled).await;
        assert_eq!(out, Err(Failure::Timeout));
    }

    #[tokio::test]
    async fn bounded_passes_the_result_through() {
        let out = bounded(Duration::from_secs(5), async { Ok::<_, Failure>(7) }).await;
        assert_eq!(out, Ok(7));
    }

    #[test]
    fn io_kinds_have_fixed_names() {
        assert_eq!(
            io_kind_name(std::io::ErrorKind::ConnectionRefused),
            "ConnectionRefused"
        );
        assert_eq!(io_kind_name(std::io::ErrorKind::Other), "NetworkError");
    }

    #[test]
    fn a_failed_name_lookup_is_host_not_found() {
        let lookup = std::io::Error::other(
            "failed to lookup address information: Name or service not known",
        );
        assert_eq!(io_error_name(&lookup), "HostNotFound");
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert_eq!(io_error_name(&refused), "ConnectionRefused");
    }

    #[test]
    fn mysql_login_states_are_stable_classes() {
        let e = err(Failure::AccountUnusable, Phase::BeforeWrite, Role::Admin);
        assert_eq!(e.detail.as_str(), "error kind: AdminAccountLockedOrExpired");
        assert_eq!(e.effect, TargetEffect::NotApplied);
        let e = err(Failure::HostNotAllowed, Phase::AfterWrite, Role::Rotated);
        assert_eq!(e.code, RotationFailureCode::VerificationFailed);
        assert_eq!(e.effect, TargetEffect::Applied);
        let e = err(Failure::HostBlocked, Phase::BeforeWrite, Role::Admin);
        assert_eq!(e.detail.as_str(), "error kind: ClientHostBlocked");
        assert_eq!(e.effect, TargetEffect::NotApplied);
        let e = err(Failure::Interrupted, Phase::Write, Role::Admin);
        assert_eq!(e.retry, Retry::Transient);
        assert_eq!(e.effect, TargetEffect::Unknown);
        let e = err(
            Failure::AccountNotReachable,
            Phase::AfterWrite,
            Role::Rotated,
        );
        assert_eq!(e.detail.as_str(), "error kind: LoginAccountNotReachable");
        assert_eq!(e.effect, TargetEffect::Applied);
    }
}
