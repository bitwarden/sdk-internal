//! Turns how an `ssh` run ended into an [`IntegrationError`].
//!
//! The exit status decides first. `ssh` exits with the remote command's status, or 255 when it
//! failed itself, so a status other than 255 proves the session was established and authenticated,
//! and says whether the command can have written anything. Text only names the reason within what
//! the status already settled, and only lines in the shape `ssh`, `sudo` or `chpasswd` print them
//! count: the host's banner and the login shell's rc files can print anything, on any line.
//! Nothing printed reaches the failure report, since it can name accounts and addresses.

use std::time::Duration;

use bitwarden_pam::RotationFailureCode;

use super::ssh::{SshExit, SshInvokeError, SshOutput};
use crate::{
    error::{Retry, SafeDetail},
    integrations::{IntegrationError, TargetEffect},
    resolver::env::SSH_PRIVATE_KEY_FILE_SUFFIX,
};

/// Printed by the account lookup in front of `chpasswd` and the session-termination script.
const ACCOUNT_MISSING: &str = "account does not exist";
/// The lines the checks in front of `chpasswd` print when they refuse the account, each with the
/// error kind it is reported as.
const ACCOUNT_REFUSALS: &[(&str, &str)] = &[
    ("account is not local", "AccountNotLocal"),
    ("account is root", "RootAccountNotRotatable"),
    ("account is the administrator", "AdminAccountNotRotatable"),
];
/// Refusals that need the account's `/etc/shadow` entry, read through `sudo`.
const ACCOUNT_STATE_REFUSALS: &[(&str, &str)] = &[
    ("account is locked", "AccountLocked"),
    ("account has no password", "AccountHasNoPassword"),
    ("account has expired", "AccountExpired"),
    ("account state unknown", "AccountStateUnknown"),
];
/// The status the check after `chpasswd` exits with, once the password has changed.
const HASH_CHECK_STATUS: i32 = 3;
const HASH_REFUSALS: &[(&str, &str)] = &[
    ("password hash is weak", "WeakPasswordHash"),
    ("password hash unreadable", "PasswordHashUnreadable"),
];
/// Printed by the session-termination script when the account resolves to root or the
/// administrator.
const TERMINATION_REFUSED: &str = "session termination refused";

/// What a run was for, which decides what a failure says about the account's password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Rotate,
    /// Logs in with the new password, so only runs after a successful rotate.
    Verify,
    Terminate,
}

impl Operation {
    fn effect_if_not_started(self) -> TargetEffect {
        match self {
            Self::Rotate | Self::Terminate => TargetEffect::NotApplied,
            Self::Verify => TargetEffect::Applied,
        }
    }

    fn effect_if_interrupted(self) -> TargetEffect {
        match self {
            Self::Rotate => TargetEffect::Unknown,
            Self::Verify => TargetEffect::Applied,
            Self::Terminate => TargetEffect::NotApplied,
        }
    }

    /// Whether a try that may have sent its login can run again. A verify login sends the new
    /// password, and failed logins count towards lockouts such as `pam_faillock`, so a verify that
    /// may have reached authentication is never repeated.
    fn retry_if_interrupted(self) -> Retry {
        match self {
            Self::Rotate | Self::Terminate => Retry::Transient,
            Self::Verify => Retry::Permanent,
        }
    }

    fn login_failed_code(self) -> RotationFailureCode {
        match self {
            Self::Rotate | Self::Terminate => RotationFailureCode::TargetRejected,
            Self::Verify => RotationFailureCode::VerificationFailed,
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

fn interrupted(op: Operation) -> IntegrationError {
    failure(
        op.retry_if_interrupted(),
        op.effect_if_interrupted(),
        RotationFailureCode::TargetUnreachable,
        "SshConnectionLost",
    )
}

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
        SshInvokeError::UnsupportedClient => failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::Internal,
            "SshClientTooOld",
        ),
        #[cfg(unix)]
        SshInvokeError::UnsafeTempDir => failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::Internal,
            "SshTempDirUnsafe",
        ),
        SshInvokeError::UnusablePassword => failure(
            Retry::Permanent,
            not_started,
            RotationFailureCode::CredentialsUnresolved,
            "SshPasswordUnusable",
        ),
        SshInvokeError::Wait(_) => failure(
            op.retry_if_interrupted(),
            op.effect_if_interrupted(),
            RotationFailureCode::TargetUnreachable,
            "SshWaitFailed",
        ),
        SshInvokeError::Timeout => IntegrationError::new(
            op.retry_if_interrupted(),
            op.effect_if_interrupted(),
            RotationFailureCode::TargetUnreachable,
            SafeDetail::timed_out(timeout.as_secs()),
        ),
    };
    error.with_source(err)
}

pub(super) fn classify_output(op: Operation, out: &SshOutput) -> Result<(), IntegrationError> {
    let lines = Lines::new(&out.stderr);
    match out.exit {
        SshExit::Code(0) => Ok(()),
        // Any remote status means the login succeeded, whatever the shell then did.
        SshExit::Code(status) if op == Operation::Verify && status != 255 => Ok(()),
        SshExit::Code(255) => Err(classify_client_failure(op, &lines)),
        SshExit::Signal => Err(interrupted(op)),
        SshExit::Code(status) => classify_remote_failure(op, status, &lines),
    }
}

/// The non-empty lines of the output, trimmed and lowercased. A bare carriage return also ends a
/// line, since the client sometimes starts a message with one.
struct Lines(Vec<String>);

impl Lines {
    fn new(stderr: &str) -> Self {
        Self(
            stderr
                .split(['\n', '\r'])
                .map(|line| line.trim().to_ascii_lowercase())
                .filter(|line| !line.is_empty())
                .collect(),
        )
    }

    fn any(&self, matches: impl Fn(&str) -> bool) -> bool {
        self.0.iter().any(|line| matches(line))
    }

    fn find(&self, matches: impl Fn(&str) -> bool) -> Option<&str> {
        self.0.iter().map(String::as_str).find(|line| matches(line))
    }
}

/// A 255 from `ssh` itself. The checks run from the earliest stage a message can come from to
/// the latest, and each stage settles whether the login or the command can have started.
fn classify_client_failure(op: Operation, lines: &Lines) -> IntegrationError {
    let not_started = op.effect_if_not_started();
    let refused = |code, kind| failure(Retry::Permanent, not_started, code, kind);

    if lines.any(is_local_client_failure) {
        return refused(RotationFailureCode::Internal, "SshClientMisconfigured");
    }
    if lines.any(is_key_file_failure) {
        return refused(
            RotationFailureCode::CredentialsUnresolved,
            SSH_PRIVATE_KEY_FILE_SUFFIX,
        );
    }
    if lines.any(is_host_key_change) {
        return refused(RotationFailureCode::TargetRejected, "HostKeyMismatch");
    }
    if let Some(line) = lines.find(|line| line.starts_with("unable to negotiate with ")) {
        // The client offers only the pinned key types, so a host without one of them fails the
        // handshake before it ever shows a key.
        let kind = if line.contains("no matching host key type found") {
            "HostKeyTypeNotOffered"
        } else {
            "SshNegotiationFailed"
        };
        return refused(RotationFailureCode::TargetRejected, kind);
    }
    if lines.any(is_unreachable) {
        return failure(
            Retry::Transient,
            not_started,
            RotationFailureCode::TargetUnreachable,
            "HostUnreachable",
        );
    }
    if let Some(line) = lines.find(is_login_refusal) {
        return match op {
            // `sshd` answers a denied account (`DenyUsers`, `AllowGroups`, PAM) exactly as it
            // answers a wrong password, so the report can't say which it was.
            Operation::Verify => refused(
                RotationFailureCode::VerificationFailed,
                if offers_password_login(line) {
                    "PasswordLoginRefused"
                } else {
                    "PasswordLoginNotOffered"
                },
            ),
            Operation::Rotate | Operation::Terminate => {
                refused(RotationFailureCode::TargetRejected, "AdminAuthFailed")
            }
        };
    }
    if lines.any(is_session_loss) {
        return interrupted(op);
    }
    if lines.any(is_login_closed) {
        // The host ended the connection during the handshake or the login, as `sshd` does when
        // PAM's account stage refuses an expired or `pam_access`-denied account after accepting
        // the credentials. The command never started, but the credentials may have been sent.
        return refused(op.login_failed_code(), "LoginConnectionClosed");
    }

    // Nothing says how far the run got, so the command may have started.
    interrupted(op)
}

/// Failures of the local client before it connects.
fn is_local_client_failure(line: &str) -> bool {
    line.starts_with("no user exists for uid")
        || line.starts_with("bad owner or permissions on ")
        || line.starts_with("command-line")
        || line.contains("bad configuration option")
        || line
            .split(':')
            .next()
            .is_some_and(|tag| tag.ends_with("percent_expand"))
}

/// The private key could not be used: unreadable, too open or not a key.
fn is_key_file_failure(line: &str) -> bool {
    line.starts_with("load key ") || line.contains("unprotected private key file")
}

fn is_host_key_change(line: &str) -> bool {
    (line.starts_with('@') && line.contains("remote host identification has changed"))
        || line.starts_with("host key verification failed")
        || line.starts_with("offending ")
        || (line.starts_with("host key for ") && line.contains("has changed"))
}

/// Failures that `ssh` reports before the host has seen any credentials.
///
/// Only the forms printed while connecting count. A bare `Connection timed out` or `No route to
/// host` also ends a session that was already running, such as `Read from remote host web01:
/// Connection timed out`, after the command may have run.
fn is_unreachable(line: &str) -> bool {
    line.starts_with("ssh: connect to host ")
        || line.starts_with("ssh: could not resolve hostname ")
        || line.starts_with("kex_exchange_identification")
        || line.starts_with("banner exchange")
        || line.contains("timed out during banner exchange")
}

fn is_login_refusal(line: &str) -> bool {
    line.contains(": permission denied (")
        || (line.starts_with("received disconnect from ")
            && line.contains("too many authentication failures"))
}

/// Whether the `Permission denied (...)` list names the `password` method. The client disables
/// keyboard-interactive, so a host that offers only that method never receives the password.
fn offers_password_login(line: &str) -> bool {
    let Some(start) = line.find("permission denied (") else {
        return true;
    };
    let methods = line.get(start..).unwrap_or_default();
    let methods = methods.split(')').next().unwrap_or_default();
    methods.contains("password")
}

/// Messages from the client's session loop, which only runs once the login succeeded.
fn is_session_loss(line: &str) -> bool {
    line.starts_with("client_loop:")
        || line.starts_with("read from remote host ")
        || line.starts_with("packet_write_wait:")
        || line.starts_with("timeout, server ")
        || (line.starts_with("connection to ") && line.contains("closed by remote host"))
}

/// The form the client prints when the host drops the connection during the handshake or login.
fn is_login_closed(line: &str) -> bool {
    (line.starts_with("connection closed by ") || line.starts_with("connection reset by "))
        && line.contains(" port ")
}

fn classify_remote_failure(
    op: Operation,
    status: i32,
    lines: &Lines,
) -> Result<(), IntegrationError> {
    if status == 127 {
        return Err(failure(
            Retry::Permanent,
            op.effect_if_not_started(),
            RotationFailureCode::TargetRejected,
            "RemoteCommandNotFound",
        ));
    }
    match op {
        Operation::Rotate => Err(classify_reset_failure(status, lines)),
        Operation::Terminate => classify_terminate_failure(status, lines),
        Operation::Verify => Ok(()),
    }
}

fn classify_reset_failure(status: i32, lines: &Lines) -> IntegrationError {
    if status == HASH_CHECK_STATUS
        && let Some(kind) = find_refusal(lines, HASH_REFUSALS)
    {
        return failure(
            Retry::Permanent,
            TargetEffect::Applied,
            RotationFailureCode::TargetRejected,
            kind,
        );
    }
    // `chpasswd` exits 1 for a bad line, a failed PAM change or a lock it couldn't take, and 10
    // when it cannot write the password files; `sudo` and the account lookup exit 1 when they
    // refuse. None of these has written anything. Any other status can come from anywhere and
    // leaves the outcome open, whatever was printed alongside it.
    if !matches!(status, 1 | 10) {
        return IntegrationError::new(
            Retry::Permanent,
            TargetEffect::Unknown,
            RotationFailureCode::TargetRejected,
            SafeDetail::from_exit_code(status),
        );
    }
    let rejected = |kind| {
        failure(
            Retry::Permanent,
            TargetEffect::NotApplied,
            RotationFailureCode::TargetRejected,
            kind,
        )
    };

    if lines.any(|line| {
        line == ACCOUNT_MISSING
            || (line.starts_with("chpasswd:") && line.contains("does not exist"))
    }) {
        return rejected("AccountNotFound");
    }
    if let Some(kind) = find_refusal(lines, ACCOUNT_REFUSALS) {
        return rejected(kind);
    }
    if lines.any(is_missing_privileged_command) {
        return rejected("RemoteCommandNotFound");
    }
    if lines.any(is_sudo_refusal) {
        return rejected("SudoDenied");
    }
    if let Some(kind) = find_refusal(lines, ACCOUNT_STATE_REFUSALS) {
        return rejected(kind);
    }
    if lines.any(is_lock_contention) {
        return failure(
            Retry::Transient,
            TargetEffect::NotApplied,
            RotationFailureCode::TargetRejected,
            "PasswordFileLocked",
        );
    }
    if lines.any(is_policy_rejection) {
        return rejected("PasswordPolicyRejected");
    }
    // PAM reports a read-only, immutable or full password store, and an account that isn't in
    // the local files, with the same generic failure, and without a policy message before it.
    if lines.any(is_password_change_failure) {
        return rejected("PasswordChangeFailed");
    }
    IntegrationError::new(
        Retry::Permanent,
        TargetEffect::NotApplied,
        RotationFailureCode::TargetRejected,
        SafeDetail::from_exit_code(status),
    )
}

fn find_refusal(lines: &Lines, refusals: &[(&str, &'static str)]) -> Option<&'static str> {
    refusals
        .iter()
        .find(|(line, _)| lines.any(|l| l == *line))
        .map(|(_, kind)| *kind)
}

fn classify_terminate_failure(status: i32, lines: &Lines) -> Result<(), IntegrationError> {
    let refused = |kind| {
        Err(failure(
            Retry::Permanent,
            TargetEffect::NotApplied,
            RotationFailureCode::TargetRejected,
            kind,
        ))
    };
    if status == 1 {
        if lines.any(|line| line == ACCOUNT_MISSING) {
            return refused("AccountNotFound");
        }
        if lines.any(|line| line == TERMINATION_REFUSED) {
            return refused("SessionTerminationRefused");
        }
        if lines.any(is_missing_privileged_command) {
            return refused("RemoteCommandNotFound");
        }
        if lines.any(is_sudo_refusal) {
            return refused("SudoDenied");
        }
        // `pkill` exits 1 when no process matched, which is the goal. `sudo` also exits 1 when it
        // refuses, and then says so on a line of its own, in any language.
        if !lines.any(|line| is_privilege_tool_line(line) && !is_harmless_sudo_warning(line)) {
            return Ok(());
        }
    }
    Err(IntegrationError::new(
        Retry::Permanent,
        TargetEffect::NotApplied,
        RotationFailureCode::TargetRejected,
        SafeDetail::from_exit_code(status),
    ))
}

fn is_privilege_tool_line(line: &str) -> bool {
    line.starts_with("sudo") || line.starts_with("doas")
}

fn is_harmless_sudo_warning(line: &str) -> bool {
    line.contains("unable to resolve host")
}

fn is_missing_privileged_command(line: &str) -> bool {
    is_privilege_tool_line(line) && line.ends_with("command not found")
}

/// Refusals by `sudo`, `sudo-rs` and `doas`. Classic `sudo` prints some without its name.
fn is_sudo_refusal(line: &str) -> bool {
    (line.starts_with("sorry, user ")
        && (line.contains(" is not allowed to ") || line.contains(" may not run sudo")))
        || line.contains("is not in the sudoers file")
        || (line.starts_with("doas:") && !line.ends_with("command not found"))
        || (line.starts_with("sudo")
            && contains_any(
                line,
                &[
                    "a password is required",
                    "a terminal is required",
                    "is not in the sudoers",
                    "may not run sudo",
                    "is not allowed to",
                    "no tty present",
                    "must have a tty",
                    "interactive authentication is required",
                    "i'm afraid i can't do that",
                    "authentication failed",
                    "not permitted",
                ],
            ))
}

fn is_lock_contention(line: &str) -> bool {
    line.contains("authentication token lock busy")
        || (line.starts_with("chpasswd:") && line.contains("cannot lock"))
}

/// The messages password-quality modules (`pam_pwquality`, `pam_cracklib`, `pam_passwdqc`,
/// `pam_unix`) print before PAM fails the change.
fn is_policy_rejection(line: &str) -> bool {
    [
        "bad password:",
        "bad: ",
        "you must choose a",
        "weak password",
        "password quality check failed",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
}

fn is_password_change_failure(line: &str) -> bool {
    line.contains("pam_chauthtok")
        || line == "authentication token manipulation error"
        || (line.starts_with("chpasswd:") && line.ends_with("password not changed"))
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
            "kex_exchange_identification: read: Connection reset by peer",
            "kex_exchange_identification: Connection closed by remote host",
            "banner exchange: Connection to h port 22: invalid format",
            "banner exchange: Connection to h port 22: message too long",
            "\rssh: connect to host h port 22: Connection refused",
            " ssh: connect to host h port 22: Connection refused",
            "ssh: connect to host h port 22: Connection refused\r\n",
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
            "BAD PASSWORD: The password is too simple\nchpasswd: (user jane) pam_chauthtok() failed, error:\nAuthentication token manipulation error",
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
    fn a_sudo_refusal_of_the_shadow_read_is_sudo_denied() {
        let err = rotate_err(1, "sudo: a password is required\naccount state unknown\n");
        assert_eq!(err.detail.as_str(), "error kind: SudoDenied");
        assert_eq!(err.effect, TargetEffect::NotApplied);

        let err = rotate_err(
            1,
            "sudo: getent: command not found\naccount state unknown\n",
        );
        assert_eq!(err.detail.as_str(), "error kind: RemoteCommandNotFound");
    }

    #[test]
    fn only_the_hash_check_status_reports_the_password_as_changed() {
        let err = rotate_err(3, "password hash unreadable\n");
        assert_eq!(err.detail.as_str(), "error kind: PasswordHashUnreadable");
        assert_eq!(err.effect, TargetEffect::Applied);

        for (status, stderr) in [(3, ""), (2, "password hash is weak\n")] {
            let err = rotate_err(status, stderr);
            assert_eq!(err.effect, TargetEffect::Unknown, "{status} {stderr:?}");
        }
        let err = rotate_err(1, "password hash is weak\n");
        assert_eq!(err.effect, TargetEffect::NotApplied);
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
        assert_eq!(err.detail.as_str(), "error kind: PasswordLoginRefused");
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

    fn clone_invoke(err: &SshInvokeError) -> SshInvokeError {
        match err {
            SshInvokeError::UnsupportedClient => SshInvokeError::UnsupportedClient,
            _ => SshInvokeError::UnusablePassword,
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

        for (err, kind) in [
            (SshInvokeError::UnsupportedClient, "SshClientTooOld"),
            (SshInvokeError::UnusablePassword, "SshPasswordUnusable"),
        ] {
            for op in [Operation::Rotate, Operation::Verify, Operation::Terminate] {
                let mapped = classify_invoke_error(op, clone_invoke(&err), timeout);
                assert_eq!(mapped.effect, op.effect_if_not_started());
                assert_eq!(mapped.retry, Retry::Permanent);
                assert_eq!(mapped.detail.as_str(), format!("error kind: {kind}"));
            }
        }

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

    fn verify_err(out: SshOutput) -> IntegrationError {
        classify_output(Operation::Verify, &out).unwrap_err()
    }

    #[test]
    fn the_exit_status_decides_before_anything_printed() {
        for (status, text) in [
            (137, "bash: fortune: command not found"),
            (3, "bash: fortune: command not found\n"),
            (143, "something does not exist"),
            (
                2,
                "/home/svc/.bashrc: line 3: dictionary: command not found",
            ),
            (2, "Sorry, user dictionary"),
            (130, "BAD PASSWORD"),
            (139, "too short"),
        ] {
            let err = rotate_err(status, text);
            assert_eq!(err.effect, TargetEffect::Unknown, "{status} {text:?}");
            assert_eq!(err.detail.as_str(), format!("exit code {status}"));
        }
    }

    #[test]
    fn login_shell_noise_does_not_hide_the_real_failure() {
        for (text, kind) in [
            (
                "bash: kubectl: command not found\nBAD PASSWORD: The password is too simple",
                "PasswordPolicyRejected",
            ),
            (
                "bash: kubectl: command not found\nSorry, user svc may not run sudo on web01.",
                "SudoDenied",
            ),
            (
                "Sorry, user dictionary: command not found\nsudo: a password is required",
                "SudoDenied",
            ),
            (
                "/etc/profile.d/x.sh: line 3: dictionary: command not found\n\
                 chpasswd: (user jane) pam_chauthtok() failed, error:\n\
                 Authentication token manipulation error",
                "PasswordChangeFailed",
            ),
            (
                "motd: too short a banner\nwelcome to the dictionary",
                "exit code 1",
            ),
        ] {
            let err = rotate_err(1, text);
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text:?}");
            assert!(
                err.detail.as_str().ends_with(kind),
                "{text:?}: {}",
                err.detail.as_str()
            );
        }
    }

    #[test]
    fn a_failed_password_store_is_not_a_policy_rejection() {
        let err = rotate_err(
            1,
            "chpasswd: (user jane) pam_chauthtok() failed, error:\n\
             Authentication token manipulation error\n\
             chpasswd: (line 1, user jane) password not changed",
        );
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.detail.as_str(), "error kind: PasswordChangeFailed");
    }

    #[test]
    fn lock_contention_is_transient_and_untouched() {
        for text in [
            "chpasswd: cannot lock /etc/passwd; try again later.",
            "chpasswd: cannot lock /etc/shadow; try again later.",
            "chpasswd: (user jane) pam_chauthtok() failed, error:\n\
             Authentication token lock busy\n\
             chpasswd: (line 1, user jane) password not changed",
        ] {
            let err = rotate_err(1, text);
            assert_eq!(err.retry, Retry::Transient, "{text:?}");
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text:?}");
            assert_eq!(err.detail.as_str(), "error kind: PasswordFileLocked");
        }
    }

    #[test]
    fn sudo_rs_doas_and_requiretty_refusals_are_sudo_denied() {
        for text in [
            "sudo: interactive authentication is required",
            "sudo-rs: interactive authentication is required",
            "sudo: sorry, you must have a tty to run sudo",
            "sudo-rs: I'm sorry svc-rotate. I'm afraid I can't do that",
            "doas: Operation not permitted",
            "doas: Authentication failed",
        ] {
            for op in [Operation::Rotate, Operation::Terminate] {
                let err = classify_output(op, &out(1, text)).unwrap_err();
                assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
                assert_eq!(err.detail.as_str(), "error kind: SudoDenied", "{text}");
            }
        }
    }

    #[test]
    fn a_harmless_sudo_warning_does_not_fail_a_pkill_that_matched_nothing() {
        for text in [
            "sudo: unable to resolve host web01: Name or service not known",
            "bash: kubectl: command not found",
            "Authorized use only\nSorry, user dictionary: command not found",
        ] {
            assert!(
                classify_output(Operation::Terminate, &out(1, text)).is_ok(),
                "{text}"
            );
        }
    }

    #[test]
    fn a_host_key_type_the_host_does_not_offer_is_its_own_error() {
        let text = "Unable to negotiate with 10.0.0.5 port 22: no matching host key type found. \
                    Their offer: ssh-rsa";
        let err = rotate_err(255, text);
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.code, RotationFailureCode::TargetRejected);
        assert_eq!(err.detail.as_str(), "error kind: HostKeyTypeNotOffered");
        let verify = verify_err(out(255, text));
        assert_eq!(verify.retry, Retry::Permanent);
        assert_eq!(verify.effect, TargetEffect::Applied);
    }

    #[test]
    fn negotiation_failures_are_permanent_and_untouched() {
        for text in [
            "Unable to negotiate with 10.0.0.1 port 22: no matching key exchange method found. \
             Their offer: diffie-hellman-group1-sha1",
            "Unable to negotiate with 10.0.0.1 port 22: no matching cipher found. Their offer: 3des-cbc",
            "Unable to negotiate with 10.0.0.1 port 22: no matching MAC found. Their offer: hmac-md5",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.retry, Retry::Permanent, "{text}");
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
            assert_eq!(err.detail.as_str(), "error kind: SshNegotiationFailed");
        }
    }

    #[test]
    fn local_client_failures_are_internal_and_untouched() {
        for text in [
            "No user exists for uid 12345",
            "Bad owner or permissions on /dev/null",
            "command-line line 0: Bad configuration option: foo",
            "vdollar_percent_expand: unknown key %z\npercent_dollar_expand: failed",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.retry, Retry::Permanent, "{text}");
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
            assert_eq!(err.code, RotationFailureCode::Internal, "{text}");
        }
    }

    #[test]
    fn an_unusable_key_file_is_a_credential_problem_not_a_rejected_login() {
        for text in [
            "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n\
             @         WARNING: UNPROTECTED PRIVATE KEY FILE!          @\n\
             Permissions 0644 for '/keys/id' are too open.\n\
             Load key \"/keys/id\": bad permissions\n\
             svc@web01: Permission denied (publickey).",
            "Load key \"/keys/id\": Permission denied\nsvc@web01: Permission denied (publickey).",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
            assert_eq!(err.effect, TargetEffect::NotApplied);
            assert_eq!(err.detail.as_str(), "error kind: SSH_PRIVATE_KEY_FILE");
        }
    }

    #[test]
    fn a_connection_the_host_closes_during_login_changed_nothing_and_is_not_repeated() {
        for text in [
            "Connection closed by 10.0.0.1 port 22",
            "Connection reset by 10.0.0.1 port 22",
            "Your account has expired; please contact your system administrator.\n\
             Connection closed by 127.0.0.1 port 22",
        ] {
            let err = rotate_err(255, text);
            assert_eq!(err.retry, Retry::Permanent, "{text}");
            assert_eq!(err.effect, TargetEffect::NotApplied, "{text}");
            assert_eq!(err.detail.as_str(), "error kind: LoginConnectionClosed");

            let verify = verify_err(out(255, text));
            assert_eq!(verify.retry, Retry::Permanent, "{text}");
            assert_eq!(verify.effect, TargetEffect::Applied, "{text}");
            assert_eq!(verify.code, RotationFailureCode::VerificationFailed);
        }
    }

    #[test]
    fn verify_never_repeats_a_login_that_may_have_sent_the_password() {
        let timeout = Duration::from_secs(60);
        let mut errors = vec![
            classify_invoke_error(Operation::Verify, SshInvokeError::Timeout, timeout),
            classify_invoke_error(
                Operation::Verify,
                SshInvokeError::Wait(std::io::Error::other("wait")),
                timeout,
            ),
            verify_err(SshOutput {
                exit: SshExit::Signal,
                stderr: String::new(),
            }),
        ];
        for text in [
            "",
            "client_loop: send disconnect: Broken pipe",
            "Connection to web01 closed by remote host.",
            "Timeout, server web01 not responding.",
            "ssh_dispatch_run_fatal: Connection to h port 22: incorrect signature",
        ] {
            errors.push(verify_err(out(255, text)));
        }
        for err in errors {
            assert_eq!(err.retry, Retry::Permanent, "{err:?}");
            assert_eq!(err.effect, TargetEffect::Applied, "{err:?}");
        }

        for text in [
            "ssh: connect to host h port 22: Connection refused",
            "kex_exchange_identification: read: Connection reset by peer\n\
             Connection reset by 10.0.0.1 port 22",
        ] {
            assert_eq!(verify_err(out(255, text)).retry, Retry::Transient, "{text}");
        }
    }

    #[test]
    fn a_banner_line_is_not_taken_for_a_client_message() {
        let err = rotate_err(
            255,
            "Authorized use only. If host key verification failed, call the help desk.\n\
             Permission denied (publickey) is logged\n\
             Logged: ssh: connect to host, permission denied (publickey), connection closed by x port 1\n\
             Connection to web01 closed by remote host.",
        );
        assert_eq!(err.effect, TargetEffect::Unknown);
        assert_eq!(err.detail.as_str(), "error kind: SshConnectionLost");
    }
}
