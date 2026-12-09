//! Turns how an `ssh` run ended into an [`IntegrationError`].
//!
//! The `ssh` client exits with the remote command's status, or 255 when it failed itself, so a
//! status other than 255 proves the session was established and authenticated. Everything the
//! client or the remote command printed is matched against fixed phrases and then dropped: it can
//! name accounts and addresses, so none of it reaches the failure report.

use std::time::Duration;

use bitwarden_pam::RotationFailureCode;

use super::ssh::{SshExit, SshInvokeError, SshOutput};
use crate::{
    error::{Retry, SafeDetail},
    integrations::{IntegrationError, TargetEffect},
};

/// What a run was for, which decides what a failure says about the account's password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    /// Resets the password.
    Rotate,
    /// Logs in with the new password, so only runs after a successful rotate.
    Verify,
    /// Ends the account's sessions.
    Terminate,
}

impl Operation {
    /// The effect of a failure known to have happened before the command could run.
    fn effect_if_not_started(self) -> TargetEffect {
        match self {
            Self::Rotate | Self::Terminate => TargetEffect::NotApplied,
            Self::Verify => TargetEffect::Applied,
        }
    }

    /// The effect of a failure after which the command may or may not have run.
    fn effect_if_interrupted(self) -> TargetEffect {
        match self {
            Self::Rotate => TargetEffect::Unknown,
            Self::Verify => TargetEffect::Applied,
            Self::Terminate => TargetEffect::NotApplied,
        }
    }
}

fn failure(
    retry: Retry,
    effect: TargetEffect,
    code: RotationFailureCode,
    kind: &'static str,
) -> IntegrationError {
    IntegrationError::new(retry, effect, code, SafeDetail::from_kind(kind))
}

/// A failure to run the client at all.
pub(super) fn classify_invoke_error(
    op: Operation,
    err: SshInvokeError,
    timeout: Duration,
) -> IntegrationError {
    let not_started = op.effect_if_not_started();
    let error = match &err {
        SshInvokeError::Unavailable(_) => failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::Internal,
            "SshClientUnavailable",
        ),
        #[cfg(unix)]
        SshInvokeError::AskpassNotExecutable(_) => failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::Internal,
            "SshAskpassNotExecutable",
        ),
        #[cfg(not(unix))]
        SshInvokeError::UnsupportedPlatform => failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::UnsupportedKind,
            "SshPasswordLoginUnsupportedPlatform",
        ),
        SshInvokeError::Wait(_) => failure(
            Retry::Transient,
            op.effect_if_interrupted(),
            RotationFailureCode::TargetUnreachable,
            "SshWaitFailed",
        ),
        SshInvokeError::Timeout => IntegrationError::new(
            Retry::Transient,
            op.effect_if_interrupted(),
            RotationFailureCode::TargetUnreachable,
            SafeDetail::timed_out(timeout.as_secs()),
        ),
    };
    error.with_source(err)
}

/// The outcome of a finished run.
pub(super) fn classify_output(op: Operation, out: &SshOutput) -> Result<(), IntegrationError> {
    let stderr = out.stderr.to_ascii_lowercase();
    match out.exit {
        SshExit::Code(0) => Ok(()),
        // Any remote status means the login succeeded, whatever the shell then did.
        SshExit::Code(status) if op == Operation::Verify && status != 255 => Ok(()),
        SshExit::Code(255) | SshExit::Signal => Err(classify_client_failure(op, &stderr)),
        SshExit::Code(status) => classify_remote_failure(op, status, &stderr),
    }
}

fn classify_client_failure(op: Operation, stderr: &str) -> IntegrationError {
    let not_started = op.effect_if_not_started();

    if contains_any(
        stderr,
        &[
            "remote host identification has changed",
            "host key verification failed",
            "no matching host key type found",
            "offending ",
        ],
    ) {
        return failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::TargetRejected,
            "HostKeyMismatch",
        );
    }

    if stderr.contains("permission denied") || stderr.contains("too many authentication failures") {
        return match op {
            Operation::Verify => failure(
                Retry::Permanent,
                TargetEffect::Applied,
                RotationFailureCode::VerificationFailed,
                if offers_password_login(stderr) {
                    "PasswordRejected"
                } else {
                    "PasswordLoginNotOffered"
                },
            ),
            Operation::Rotate | Operation::Terminate => failure(
                Retry::Permanent,
                not_started,
                RotationFailureCode::TargetRejected,
                "AdminAuthFailed",
            ),
        };
    }

    if is_connection_failure(stderr) {
        return failure(
            Retry::Transient,
            not_started,
            RotationFailureCode::TargetUnreachable,
            "HostUnreachable",
        );
    }

    // The failure isn't one that only happens before the command runs, such as a dropped
    // connection or a server that stopped answering.
    failure(
        Retry::Transient,
        op.effect_if_interrupted(),
        RotationFailureCode::TargetUnreachable,
        "SshConnectionLost",
    )
}

/// Failures that `ssh` reports before it has a session to run a command in.
///
/// Only the forms printed while connecting count. A bare `Connection timed out` or `No route to
/// host` also ends a session that was already running, such as `Read from remote host web01:
/// Connection timed out`, after the command may have run.
fn is_connection_failure(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.starts_with("ssh: connect to host ")
            || line.starts_with("ssh: could not resolve hostname ")
            || line.starts_with("kex_exchange_identification")
            || line.contains("timed out during banner exchange")
            || ((line.starts_with("connection closed by ")
                || line.starts_with("connection reset by "))
                && line.contains(" port "))
    })
}

/// Whether the `Permission denied (...)` list names the `password` method. The client disables
/// keyboard-interactive, so a host that offers only that method never receives the password.
fn offers_password_login(stderr: &str) -> bool {
    let Some(start) = stderr.find("permission denied (") else {
        return true;
    };
    let methods = stderr.get(start..).unwrap_or_default();
    let methods = methods.split(')').next().unwrap_or_default();
    methods.contains("password")
}

fn classify_remote_failure(
    op: Operation,
    status: i32,
    stderr: &str,
) -> Result<(), IntegrationError> {
    let not_started = op.effect_if_not_started();

    if contains_any(
        stderr,
        &[
            "a password is required",
            "a terminal is required",
            "is not in the sudoers",
            "may not run sudo",
            "is not allowed to execute",
            "is not allowed to run sudo",
            "no tty present",
            "sorry, user",
        ],
    ) {
        return Err(failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::TargetRejected,
            "SudoDenied",
        ));
    }

    if status == 127 || stderr.contains("command not found") {
        return Err(failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::TargetRejected,
            "RemoteCommandNotFound",
        ));
    }

    // `pkill` exits 1 and prints nothing when no process matched, which is the goal. Anything
    // `sudo` refuses, in any language, comes with a message.
    if op == Operation::Terminate && status == 1 && stderr.trim().is_empty() {
        return Ok(());
    }

    if contains_any(
        stderr,
        &[
            "bad password",
            "pam_chauthtok",
            "authentication token manipulation error",
            "too short",
            "too simple",
            "too similar",
            "dictionary",
            "password quality",
            "password fails",
        ],
    ) {
        return Err(failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::TargetRejected,
            "PasswordPolicyRejected",
        ));
    }

    if stderr.contains("session termination refused") {
        return Err(failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::TargetRejected,
            "SessionTerminationRefused",
        ));
    }

    if stderr.contains("does not exist") {
        return Err(failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::TargetRejected,
            "AccountNotFound",
        ));
    }

    // `chpasswd` exits 1 for a bad line and 10 when it cannot write the password files, and in
    // both it has changed nothing. Any other status leaves the outcome open.
    let effect = match (op, status) {
        (Operation::Rotate, 1 | 10) | (Operation::Terminate, _) => TargetEffect::NotApplied,
        (Operation::Rotate, _) => TargetEffect::Unknown,
        (Operation::Verify, _) => TargetEffect::Applied,
    };
    Err(IntegrationError::new(
        Retry::Permanent,
        effect,
        RotationFailureCode::TargetRejected,
        SafeDetail::from_exit_code(status),
    ))
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(code: i32, stderr: &str) -> SshOutput {
        SshOutput {
            exit: SshExit::Code(code),
            stderr: stderr.to_string(),
        }
    }

    fn rotate_err(code: i32, stderr: &str) -> IntegrationError {
        classify_output(Operation::Rotate, &out(code, stderr)).unwrap_err()
    }

    #[test]
    fn success_is_ok() {
        assert!(classify_output(Operation::Rotate, &out(0, "")).is_ok());
        assert!(classify_output(Operation::Terminate, &out(0, "")).is_ok());
    }

    #[test]
    fn host_key_mismatch_is_permanent_and_leaves_the_target_alone() {
        for text in [
            "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nOffending ED25519 key",
            "Host key verification failed.",
            "Unable to negotiate with 10.0.0.1 port 22: no matching host key type found.",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.retry, Retry::Permanent, "{text}");
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
            assert_eq!(err.code, RotationFailureCode::TargetRejected, "{text}");
            assert_eq!(err.detail.as_str(), "error kind: HostKeyMismatch");
        }
    }

    #[test]
    fn admin_login_failure_is_permanent() {
        let err = rotate_err(255, "svc@web01: Permission denied (publickey).");
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.detail.as_str(), "error kind: AdminAuthFailed");
    }

    #[test]
    fn unreachable_hosts_are_transient_and_untouched() {
        for text in [
            "ssh: connect to host web01 port 22: Connection refused",
            "ssh: connect to host web01 port 22: No route to host",
            "ssh: Could not resolve hostname web01: Name or service not known",
            "ssh: connect to host web01 port 22: Operation timed out",
            "Connection timed out during banner exchange",
            "Connection closed by 10.0.0.1 port 22",
            "kex_exchange_identification: read: Connection reset by peer",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.retry, Retry::Transient, "{text}");
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
            assert_eq!(err.code, RotationFailureCode::TargetUnreachable, "{text}");
        }
    }

    #[test]
    fn a_connection_lost_after_the_session_started_is_unknown() {
        for text in [
            "client_loop: send disconnect: Broken pipe",
            "Timeout, server web01 not responding.",
            "Connection to web01 closed by remote host.",
            "",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.effect, TargetEffect::Unknown, "{text:?}");
            assert_eq!(err.retry, Retry::Transient, "{text:?}");
        }
    }

    #[test]
    fn a_killed_client_is_unknown_for_a_rotate() {
        let signalled = SshOutput {
            exit: SshExit::Signal,
            stderr: String::new(),
        };
        let err = classify_output(Operation::Rotate, &signalled).unwrap_err();
        assert_eq!(err.effect, TargetEffect::Unknown);
    }

    #[test]
    fn sudo_refusals_are_permanent_and_untouched() {
        for text in [
            "sudo: a password is required",
            "svc is not in the sudoers file.",
            "Sorry, user svc is not allowed to execute '/usr/sbin/chpasswd' as root on web01.",
            "sudo: a terminal is required to read the password",
        ] {
            let err = rotate_err(1, text);
            assert_eq!(err.retry, Retry::Permanent, "{text}");
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
            assert_eq!(err.detail.as_str(), "error kind: SudoDenied", "{text}");
        }
    }

    #[test]
    fn policy_rejections_are_permanent_and_untouched() {
        for text in [
            "chpasswd: (user jane) pam_chauthtok() failed, error:\nAuthentication token manipulation error",
            "BAD PASSWORD: The password is too simple",
            "BAD PASSWORD: it is based on a dictionary word",
        ] {
            let err = rotate_err(1, text);
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
            assert_eq!(
                err.detail.as_str(),
                "error kind: PasswordPolicyRejected",
                "{text}"
            );
        }
    }

    #[test]
    fn a_missing_account_or_command_is_reported_as_such() {
        let missing_user = rotate_err(1, "chpasswd: line 1: user 'jane' does not exist");
        assert_eq!(missing_user.detail.as_str(), "error kind: AccountNotFound");
        let missing_command = rotate_err(127, "sh: chpasswd: command not found");
        assert_eq!(
            missing_command.detail.as_str(),
            "error kind: RemoteCommandNotFound"
        );
        assert_eq!(missing_command.effect, TargetEffect::NotApplied);
    }

    #[test]
    fn a_host_side_termination_refusal_is_reported_as_such() {
        let err = classify_output(
            Operation::Terminate,
            &out(1, "session termination refused\n"),
        )
        .unwrap_err();
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.detail.as_str(), "error kind: SessionTerminationRefused");
    }

    #[test]
    fn the_account_lookup_message_is_an_unknown_account_not_a_policy_rejection() {
        let err = rotate_err(1, "account does not exist\n");
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.detail.as_str(), "error kind: AccountNotFound");
    }

    #[test]
    fn an_unexplained_chpasswd_status_depends_on_the_code() {
        assert_eq!(rotate_err(1, "").effect, TargetEffect::NotApplied);
        assert_eq!(rotate_err(10, "").effect, TargetEffect::NotApplied);
        let other = rotate_err(2, "");
        assert_eq!(other.effect, TargetEffect::Unknown);
        assert_eq!(other.detail.as_str(), "exit code 2");
    }

    #[test]
    fn a_verify_that_authenticates_succeeds_whatever_the_shell_says() {
        assert!(
            classify_output(Operation::Verify, &out(1, "This account is not available")).is_ok()
        );
    }

    #[test]
    fn a_rejected_password_fails_verification_with_the_password_applied() {
        let err = classify_output(
            Operation::Verify,
            &out(255, "jane@web01: Permission denied (publickey,password)."),
        )
        .unwrap_err();
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
        assert_eq!(err.detail.as_str(), "error kind: PasswordRejected");
    }

    #[test]
    fn password_login_being_disabled_is_called_out() {
        let err = classify_output(
            Operation::Verify,
            &out(255, "jane@web01: Permission denied (publickey)."),
        )
        .unwrap_err();
        assert_eq!(err.detail.as_str(), "error kind: PasswordLoginNotOffered");
    }

    #[test]
    fn a_host_offering_only_keyboard_interactive_is_called_out() {
        let err = classify_output(
            Operation::Verify,
            &out(
                255,
                "jane@web01: Permission denied (publickey,keyboard-interactive).",
            ),
        )
        .unwrap_err();
        assert_eq!(err.detail.as_str(), "error kind: PasswordLoginNotOffered");
    }

    #[test]
    fn verify_failures_never_claim_the_target_is_unchanged() {
        for text in [
            "Connection refused",
            "client_loop: send disconnect: Broken pipe",
            "Host key verification failed.",
        ] {
            let err = classify_output(Operation::Verify, &out(255, text)).unwrap_err();
            assert_eq!(err.effect, TargetEffect::Applied, "{text}");
        }
    }

    #[test]
    fn pkill_matching_nothing_is_success() {
        assert!(classify_output(Operation::Terminate, &out(1, "")).is_ok());
        let denied = classify_output(
            Operation::Terminate,
            &out(1, "sudo: a password is required"),
        );
        assert_eq!(
            denied.unwrap_err().detail.as_str(),
            "error kind: SudoDenied"
        );
    }

    #[test]
    fn a_missing_pkill_or_an_unrecognised_sudo_refusal_is_not_success() {
        for text in [
            "sudo: pkill: command not found",
            "sudo : Passwort erforderlich",
            "sudo: unexpected refusal",
        ] {
            let err = classify_output(Operation::Terminate, &out(1, text)).unwrap_err();
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
        }
        let missing = classify_output(
            Operation::Terminate,
            &out(1, "sudo: pkill: command not found"),
        )
        .unwrap_err();
        assert_eq!(missing.detail.as_str(), "error kind: RemoteCommandNotFound");
    }

    #[test]
    fn a_read_error_after_the_session_started_is_unknown_for_a_rotate() {
        for text in [
            "Read from remote host web01: Connection timed out",
            "client_loop: send disconnect: No route to host",
            "packet_write_wait: Connection to 10.0.0.1 port 22: Operation timed out",
            "Read from remote host web01: Connection reset by peer",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.effect, TargetEffect::Unknown, "{text}");
        }
    }

    #[test]
    fn invoke_errors_map_by_operation() {
        let timeout = Duration::from_secs(60);
        let rotate = classify_invoke_error(Operation::Rotate, SshInvokeError::Timeout, timeout);
        assert_eq!(rotate.effect, TargetEffect::Unknown);
        assert_eq!(rotate.detail.as_str(), "timed out after 60s");
        let verify = classify_invoke_error(Operation::Verify, SshInvokeError::Timeout, timeout);
        assert_eq!(verify.effect, TargetEffect::Applied);
        let terminate =
            classify_invoke_error(Operation::Terminate, SshInvokeError::Timeout, timeout);
        assert_eq!(terminate.effect, TargetEffect::NotApplied);

        let unavailable = classify_invoke_error(
            Operation::Rotate,
            SshInvokeError::Unavailable(std::io::Error::other("no ssh")),
            timeout,
        );
        assert_eq!(unavailable.effect, TargetEffect::NotApplied);
        assert_eq!(unavailable.retry, Retry::Permanent);

        #[cfg(unix)]
        for op in [Operation::Rotate, Operation::Terminate] {
            let noexec = classify_invoke_error(
                op,
                SshInvokeError::AskpassNotExecutable(std::io::Error::other("/tmp/x: denied")),
                timeout,
            );
            assert_eq!(noexec.effect, TargetEffect::NotApplied);
            assert_eq!(noexec.code, RotationFailureCode::Internal);
            assert_eq!(
                noexec.detail.as_str(),
                "error kind: SshAskpassNotExecutable"
            );
            assert!(!noexec.to_string().contains("/tmp/x"));
        }
    }

    #[test]
    fn nothing_the_host_printed_reaches_the_report() {
        let err = rotate_err(
            1,
            "chpasswd: user 'jane.doe' does not exist at 10.1.2.3 password hunter2",
        );
        let rendered = format!("{err} {err:?}");
        for leaked in ["jane.doe", "10.1.2.3", "hunter2"] {
            assert!(!rendered.contains(leaked), "{leaked} leaked: {rendered}");
        }
    }
}
