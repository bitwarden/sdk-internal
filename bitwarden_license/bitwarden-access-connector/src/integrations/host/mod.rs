//! Local administrator accounts on a host, rotated by an administrative reset over SSH.
//!
//! `rotate` logs in as a privileged account (`SSH_USER`, with a key file or a password) and runs
//! `chpasswd` (or the configured wrapper command), through `sudo -n` unless that account is
//! `root`. The new password travels only on the command's stdin, as the `account:password` line
//! `chpasswd` reads, never in a command line. The account name is also in the remote command
//! line, as the one positional parameter of the checks around the reset, because `ps` on the host
//! shows it. A reset doesn't need the current password, so a retry can resend the same one. It
//! refuses root, the administrator and their uid aliases, accounts outside `/etc/passwd`, and
//! locked, password-less or expired accounts, all before the reset, and reports a weak stored
//! hash after it (see [`reset_command`]).
//! `verify` opens a new connection as the rotated account and authenticates with the new
//! password. A password login, the administrator's or this one, hands the password to the local
//! `ssh` through a temporary askpass helper and the environment of that `ssh` process, so it is
//! visible to the connector's own user, and to root, for the length of the connection.
//! `terminate_sessions` ends the account's login sessions, never its services, user
//! units or cron jobs (see [`terminate_command`]).
//!
//! The connection goes through the system `ssh` client rather than an SSH implementation linked
//! into the connector, so the connector adds no SSH or cryptography code of its own to vet. See
//! [`ssh`] for the options every connection is built from. The host is never trusted on first
//! use: `SSH_HOST_KEY` pins its public key, and a different key fails the connection.
//!
//! What a failure says about the account depends on how far the run got. A refusal before the
//! command could run (an unreachable host, a rejected login, a mismatched host key, a `sudo`
//! refusal, a policy rejection) leaves the password unchanged. A connection that is lost or times
//! out once the command may have started reports [`TargetEffect::Unknown`], and so does a retry of
//! the same attempt that fails after such a run. See [`classify`].
//!
//! Only Unix-like hosts are supported. A target marked `HOST_OS=windows` fails before connecting
//! with `unsupported_kind`. Operator-facing behaviour is in the crate README.

mod classify;
mod ssh;
mod target;

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use bitwarden_pam::RotationFailureCode;

use self::{
    classify::{Operation, classify_invoke_error, classify_output},
    ssh::{ProcessSshRunner, SshRequest, SshRunner},
    target::{Endpoint, HostCredentials, HostOs, Login, is_account_name, is_line_safe},
};
use super::{
    Integration, IntegrationError, RotateContext, TargetEffect, unsettled::UnsettledWrites,
};
use crate::error::{Retry, SafeDetail};

/// How long one connection may take in all, including the command. `ssh` bounds the connect and
/// handshake itself.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

pub(crate) struct HostIntegration {
    runner: Arc<dyn SshRunner>,
    timeout: Duration,
    unsettled_writes: UnsettledWrites,
}

impl HostIntegration {
    pub(crate) fn new() -> Self {
        Self::with_runner(Arc::new(ProcessSshRunner::new()))
    }

    fn with_runner(runner: Arc<dyn SshRunner>) -> Self {
        Self {
            runner,
            timeout: OPERATION_TIMEOUT,
            unsettled_writes: UnsettledWrites::default(),
        }
    }

    async fn run(
        &self,
        op: Operation,
        endpoint: &Endpoint,
        user: &str,
        login: Login<'_>,
        command: &str,
        stdin: &[u8],
    ) -> Result<(), IntegrationError> {
        let output = self
            .runner
            .run(SshRequest {
                endpoint,
                user,
                login,
                command,
                stdin,
                timeout: self.timeout,
            })
            .await
            .map_err(|e| classify_invoke_error(op, e, self.timeout))?;
        classify_output(op, &output)
    }

    async fn try_rotate(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        let creds = HostCredentials::resolve(&ctx.creds)?;
        let account = ctx.account_identity.as_str();
        if !is_account_name(account) {
            return Err(rejected("InvalidAccountName"));
        }
        // Resetting the login the connector uses would cut off every later rotation, and root is
        // out of scope. The host repeats both checks by uid, which also catches aliases.
        if account == creds.admin_user {
            return Err(rejected("AdminAccountNotRotatable"));
        }
        if account == "root" {
            return Err(rejected("RootAccountNotRotatable"));
        }
        if !is_line_safe(&ctx.new_password) {
            return Err(rejected("UnsupportedPasswordCharacters"));
        }
        // `verify` logs in with the new password through askpass, which can't return a longer one,
        // so the reset would leave a password nothing can check.
        if !ssh::askpass_safe(&ctx.new_password) {
            return Err(rejected("PasswordTooLong"));
        }

        // `chpasswd` takes `name:password` lines, and the password may itself hold colons.
        let stdin = format!("{account}:{}\n", ctx.new_password);
        self.run(
            Operation::Rotate,
            &creds.endpoint,
            creds.admin_user,
            creds.admin_login,
            &reset_command(creds.admin_user, account, creds.password_command),
            stdin.as_bytes(),
        )
        .await
    }
}

/// Reads an `/etc/shadow` line and prints `none`, `locked`, `expired` or `usable`, given today's
/// day number as `t`.
///
/// An expiry day of 0 (`chage -E 0`, `usermod -e 1970-01-01`) is a date, not "never": `pam_unix`
/// only treats an empty field or -1 as no expiry, and refuses every login from day 0 on.
const SHADOW_STATE_AWK: &str = "{ \
    if ($2 == \"\") s = \"none\"; else if ($2 ~ /^[!*]/) s = \"locked\"; \
    else if ($8 != \"\" && $8 >= 0 && t >= $8) s = \"expired\"; else s = \"usable\" } \
    END { print s }";

/// The reset, wrapped in checks that each refuse with a line [`classify`] knows.
///
/// Before the reset, the account must be in the local `/etc/passwd`, since a PAM `chpasswd` would
/// otherwise change a directory (LDAP, SSSD) password or report an unknown account like a rejected
/// password. Its uid must be neither 0 nor the administrator's. Its `/etc/shadow` entry must hold
/// a usable password: a reset would unlock an account locked with `!` or `*`, give one without a
/// password a password, and can't make an expired account log in. After the reset, the stored
/// hash must not be DES, which keeps only 8 characters, or MD5; `chpasswd` hashes as the host's
/// PAM or `login.defs` says, and setting a method with `-c` would bypass PAM and its policy.
///
/// With `password_command`, that command runs in place of `chpasswd`, quoted as one word and given
/// the account name as its only argument. It reads the same `account:password` line on stdin and
/// must refuse any other account than the one it is given, since sudoers can't see stdin.
///
/// Only the state word computed from the shadow entry leaves `awk`, never the hash. The account
/// name is the script's first positional parameter, never part of its text.
fn reset_command(admin_user: &str, account: &str, password_command: Option<&str>) -> String {
    let change = match password_command {
        Some(path) => format!("{} \"$1\"", shell_quote(path)),
        None => "chpasswd".to_string(),
    };
    let shadow = privileged(admin_user, "getent -s files shadow \"$1\"");
    sh_c(
        &format!(
            "uid=$(awk -F: -v n=\"$1\" '$1 == n {{ print $3; exit }}' /etc/passwd); \
         if [ -z \"$uid\" ]; then \
         if id -u \"$1\" >/dev/null 2>&1; then echo 'account is not local' >&2; \
         else echo 'account does not exist' >&2; fi; exit 1; fi; \
         if [ \"$uid\" = 0 ]; then echo 'account is root' >&2; exit 1; fi; \
         if [ \"$uid\" = \"$(id -u)\" ]; then echo 'account is the administrator' >&2; exit 1; fi; \
         today=$(( $(date +%s) / 86400 )); \
         state=$({shadow} | awk -F: -v t=\"$today\" '{SHADOW_STATE_AWK}'); \
         case \"$state\" in usable) ;; \
         locked) echo 'account is locked' >&2; exit 1;; \
         none) echo 'account has no password' >&2; exit 1;; \
         expired) echo 'account has expired' >&2; exit 1;; \
         *) echo 'account state unknown' >&2; exit 1;; esac; \
         {} || exit; \
         hash=$({shadow} | awk -F: '{{ \
         if ($2 !~ /^[$]/ || $2 ~ /^[$](1|3|md5)[$,]/) print \"weak\"; else print \"strong\" }}'); \
         case \"$hash\" in strong) ;; \
         weak) echo 'password hash is weak' >&2; exit 3;; \
         *) echo 'password hash unreadable' >&2; exit 3;; esac",
            privileged(admin_user, &change),
            SHADOW_STATE_AWK = SHADOW_STATE_AWK,
        ),
        account,
    )
}

/// Ends the account's login sessions and nothing else.
///
/// The names are no proof of a different account: `toor` and other aliases share a uid, so the
/// host resolves it, and refuses root, the administrator and system accounts below `UID_MIN`.
/// `loginctl terminate-user` and `pkill -u` would also kill the account's system services, its
/// lingering user units and cron jobs, so only `logind` sessions of a user class that are remote
/// or on a terminal or seat are ended. Then, for hosts without `logind`, the account's processes
/// in the Unix sessions its `sshd` processes started are killed, and those `sshd` processes
/// themselves. Every step may find nothing.
fn terminate_command(admin_user: &str, account: &str) -> String {
    let sshd = "-x 'sshd|sshd-session'";
    sh_c(
        &format!(
            "uid=$(id -u \"$1\" 2>/dev/null) || {{ echo 'account does not exist' >&2; exit 1; }}; \
         if [ \"$uid\" = 0 ] || [ \"$uid\" = \"$(id -u)\" ]; then \
         echo 'session termination refused' >&2; exit 1; fi; \
         uid_min=$(awk '$1 == \"UID_MIN\" {{ print $2 }}' /etc/login.defs 2>/dev/null); \
         case \"$uid_min\" in ''|*[!0-9]*) uid_min=1000;; esac; \
         if [ \"$uid\" -lt \"$uid_min\" ]; then echo 'session termination refused' >&2; exit 1; fi; \
         for s in $(loginctl list-sessions --no-legend 2>/dev/null | awk -v u=\"$uid\" '$2 == u {{ print $1 }}'); do \
         p=$(loginctl show-session \"$s\" -p Class -p Remote -p TTY -p Seat 2>/dev/null); \
         if printf '%s\\n' \"$p\" | grep -q '^Class=user' && \
         printf '%s\\n' \"$p\" | grep -q -e '^Remote=yes$' -e '^TTY=.' -e '^Seat=.'; then \
         {} >/dev/null 2>&1; fi; done; \
         for d in $(pgrep -u \"$1\" {sshd}); do for c in $(pgrep -P \"$d\"); do \
         {}; done; done; \
         {}",
            privileged(admin_user, "loginctl terminate-session \"$s\""),
            privileged(admin_user, "pkill -KILL -u \"$1\" -s \"$c\""),
            privileged(admin_user, &format!("pkill -KILL -u \"$1\" {sshd}")),
        ),
        account,
    )
}

/// Quotes `value` as one word for a POSIX shell.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Wraps `script` in `sh -c`, so POSIX syntax runs whatever login shell the administrator has.
/// `account` is the script's `$1`, so the script never has the name spliced into its text.
fn sh_c(script: &str, account: &str) -> String {
    format!(
        "sh -c '{}' sh {}",
        script.replace('\'', r"'\''"),
        shell_quote(account)
    )
}

/// Runs `command` as root, through `sudo -n` so a missing sudoers entry fails instead of prompting.
/// `LC_ALL=C` keeps `sudo`'s own messages in the English the classifier matches.
fn privileged(admin_user: &str, command: &str) -> String {
    if admin_user == "root" {
        command.to_string()
    } else {
        format!("LC_ALL=C sudo -n {command}")
    }
}

fn rejected(kind: &'static str) -> IntegrationError {
    IntegrationError::new(
        Retry::Permanent,
        TargetEffect::NotApplied,
        RotationFailureCode::TargetRejected,
        SafeDetail::from_kind(kind),
    )
}

fn as_applied(mut err: IntegrationError) -> IntegrationError {
    err.effect = TargetEffect::Applied;
    err
}

fn require_unix(creds: &crate::resolver::ResolvedCredentials) -> Result<(), IntegrationError> {
    match HostOs::resolve(creds)? {
        HostOs::Unix => Ok(()),
        HostOs::Windows => Err(IntegrationError::new(
            Retry::Permanent,
            TargetEffect::NotApplied,
            RotationFailureCode::UnsupportedKind,
            SafeDetail::from_kind("WindowsHostUnsupported"),
        )),
    }
}

#[async_trait]
impl Integration for HostIntegration {
    async fn rotate(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        require_unix(&ctx.creds)?;
        let earlier_write_unsettled = self.unsettled_writes.contains(ctx);
        let outcome = self.try_rotate(ctx).await.map_err(|mut err| {
            // This try changed nothing it knows of, but an earlier one may have.
            if earlier_write_unsettled && err.effect == TargetEffect::NotApplied {
                err.effect = TargetEffect::Unknown;
            }
            err
        });
        self.unsettled_writes.record(ctx, &outcome);
        outcome
    }

    async fn verify(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        require_unix(&ctx.creds).map_err(as_applied)?;
        let endpoint = Endpoint::resolve(&ctx.creds).map_err(as_applied)?;
        if !is_account_name(&ctx.account_identity) {
            return Err(as_applied(rejected("InvalidAccountName")));
        }

        // A login with the new password can't be stale, unlike reading an account's state.
        self.run(
            Operation::Verify,
            &endpoint,
            &ctx.account_identity,
            Login::Password(&ctx.new_password),
            "true",
            &[],
        )
        .await
    }

    async fn terminate_sessions(&self, ctx: &RotateContext) -> Result<(), IntegrationError> {
        require_unix(&ctx.creds)?;
        let creds = HostCredentials::resolve(&ctx.creds)?;
        let account = ctx.account_identity.as_str();
        if !is_account_name(account) {
            return Err(rejected("InvalidAccountName"));
        }
        // Ending root's processes takes the host down, and ending the administrator's own would
        // cut the connection that is doing it.
        if account == "root" || account == creds.admin_user {
            return Err(rejected("SessionTerminationRefused"));
        }
        let command = terminate_command(creds.admin_user, account);
        self.run(
            Operation::Terminate,
            &creds.endpoint,
            creds.admin_user,
            creds.admin_login,
            &command,
            &[],
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Mutex};

    use chrono::Utc;
    use uuid::Uuid;

    use super::{target::test_support::ED25519_BLOB, *};
    use crate::{
        integrations::host::ssh::{SshExit, SshInvokeError, SshOutput},
        resolver::{
            ResolvedCredentials,
            env::{
                HOST_OS_SUFFIX, SSH_HOST_KEY_SUFFIX, SSH_HOST_SUFFIX, SSH_PASSWORD_COMMAND_SUFFIX,
                SSH_PASSWORD_SUFFIX, SSH_USER_SUFFIX,
            },
        },
    };

    const NEW_PASSWORD: &str = "Sentinel:New-Pw!9";
    const ADMIN_PASSWORD: &str = "sentinel-admin-pw";

    #[derive(Debug, PartialEq, Eq)]
    struct Call {
        host: String,
        port: u16,
        user: String,
        password_login: Option<String>,
        command: String,
        stdin: Vec<u8>,
    }

    #[derive(Default)]
    struct FakeRunner {
        calls: Mutex<Vec<Call>>,
        replies: Mutex<VecDeque<Result<SshOutput, SshInvokeError>>>,
    }

    impl FakeRunner {
        fn replying(replies: Vec<Result<SshOutput, SshInvokeError>>) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::default(),
                replies: Mutex::new(replies.into()),
            })
        }

        fn calls(&self) -> std::sync::MutexGuard<'_, Vec<Call>> {
            self.calls.lock().unwrap()
        }
    }

    #[async_trait]
    impl SshRunner for FakeRunner {
        async fn run(&self, request: SshRequest<'_>) -> Result<SshOutput, SshInvokeError> {
            self.calls.lock().unwrap().push(Call {
                host: request.endpoint.host.clone(),
                port: request.endpoint.port,
                user: request.user.to_string(),
                password_login: match request.login {
                    Login::Password(p) => Some(p.to_string()),
                    Login::KeyFile(_) => None,
                },
                command: request.command.to_string(),
                stdin: request.stdin.to_vec(),
            });
            self.replies.lock().unwrap().pop_front().unwrap_or_else(ok)
        }
    }

    fn ok() -> Result<SshOutput, SshInvokeError> {
        exit(0, "")
    }

    fn exit(code: i32, stderr: &str) -> Result<SshOutput, SshInvokeError> {
        Ok(SshOutput {
            exit: SshExit::Code(code),
            stderr: stderr.to_string(),
        })
    }

    fn creds(admin_user: &str) -> ResolvedCredentials {
        let mut creds = ResolvedCredentials::new();
        for (key, value) in [
            (SSH_HOST_SUFFIX, "web01.example:2222".to_string()),
            (SSH_USER_SUFFIX, admin_user.to_string()),
            (SSH_HOST_KEY_SUFFIX, format!("ssh-ed25519 {ED25519_BLOB}")),
            (SSH_PASSWORD_SUFFIX, ADMIN_PASSWORD.to_string()),
        ] {
            creds.insert(key.to_string(), value);
        }
        creds
    }

    fn ctx_with(creds: ResolvedCredentials, account: &str, password: &str) -> RotateContext {
        RotateContext::new(
            Uuid::nil(),
            account.to_string(),
            password.to_string(),
            creds,
            Utc::now(),
        )
    }

    fn ctx() -> RotateContext {
        ctx_with(creds("svc-rotate"), "jane", NEW_PASSWORD)
    }

    #[tokio::test]
    async fn rotate_sends_the_reset_on_stdin_through_sudo() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.rotate(&ctx()).await.unwrap();

        let calls = runner.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].host, "web01.example");
        assert_eq!(calls[0].port, 2222);
        assert_eq!(calls[0].user, "svc-rotate");
        assert_eq!(calls[0].password_login.as_deref(), Some(ADMIN_PASSWORD));
        assert_eq!(calls[0].command, reset_command("svc-rotate", "jane", None));
        assert!(calls[0].command.starts_with("sh -c '"));
        assert!(
            calls[0]
                .command
                .contains("; LC_ALL=C sudo -n chpasswd || exit;")
        );
        assert_eq!(calls[0].stdin, format!("jane:{NEW_PASSWORD}\n").as_bytes());
        assert!(!calls[0].command.contains(NEW_PASSWORD));
    }

    #[tokio::test]
    async fn a_configured_wrapper_replaces_chpasswd_and_gets_the_account() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());
        let mut creds = creds("svc-rotate");
        creds.insert(
            SSH_PASSWORD_COMMAND_SUFFIX.to_string(),
            "/usr/local/sbin/bwac chpasswd".to_string(),
        );

        host.rotate(&ctx_with(creds, "jane", NEW_PASSWORD))
            .await
            .unwrap();

        let calls = runner.calls();
        assert_eq!(
            calls[0].command,
            reset_command("svc-rotate", "jane", Some("/usr/local/sbin/bwac chpasswd"))
        );
        assert!(
            calls[0].command.contains(
                r#"LC_ALL=C sudo -n '\''/usr/local/sbin/bwac chpasswd'\'' "$1" || exit;"#
            )
        );
        assert!(!calls[0].command.contains("sudo -n chpasswd"));
        assert_eq!(calls[0].stdin, format!("jane:{NEW_PASSWORD}\n").as_bytes());
    }

    #[test]
    fn a_wrapper_path_with_a_quote_stays_one_word() {
        for path in ["/opt/it's;rm -rf /", "/opt/$(id)`id`\\n", "/opt/a  b"] {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("printf %s {}", shell_quote(path)))
                .output()
                .unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), path);
        }
    }

    #[tokio::test]
    async fn a_wrapper_that_is_not_an_absolute_path_never_connects() {
        for bad in ["chpasswd", "./bwac", "/opt/bwac\nrm", "/opt/a\0b"] {
            let runner = FakeRunner::replying(vec![]);
            let host = HostIntegration::with_runner(runner.clone());
            let mut creds = creds("svc-rotate");
            creds.insert(SSH_PASSWORD_COMMAND_SUFFIX.to_string(), bad.to_string());

            let err = host
                .rotate(&ctx_with(creds, "jane", NEW_PASSWORD))
                .await
                .unwrap_err();

            assert_eq!(err.effect, TargetEffect::NotApplied, "{bad:?}");
            assert!(runner.calls().is_empty(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn a_blank_wrapper_means_chpasswd() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());
        let mut creds = creds("svc-rotate");
        creds.insert(SSH_PASSWORD_COMMAND_SUFFIX.to_string(), "  ".to_string());

        host.rotate(&ctx_with(creds, "jane", NEW_PASSWORD))
            .await
            .unwrap();

        assert_eq!(
            runner.calls()[0].command,
            reset_command("svc-rotate", "jane", None)
        );
    }

    #[tokio::test]
    async fn rotate_as_root_skips_sudo() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.rotate(&ctx_with(creds("root"), "jane", NEW_PASSWORD))
            .await
            .unwrap();

        let command = runner.calls()[0].command.clone();
        assert!(command.contains("; chpasswd || exit;"));
        assert!(command.contains(r#"$(getent -s files shadow "$1" |"#));
        assert!(!command.contains("sudo"));
    }

    #[tokio::test]
    async fn a_password_that_cannot_be_one_line_never_reaches_the_host() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        let err = host
            .rotate(&ctx_with(creds("svc"), "jane", "a\nroot:b"))
            .await
            .unwrap_err();

        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(
            err.detail.as_str(),
            "error kind: UnsupportedPasswordCharacters"
        );
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn a_password_askpass_cannot_return_never_reaches_the_host() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());
        let long = "a".repeat(ssh::MAX_ASKPASS_BYTES + 1);

        let err = host
            .rotate(&ctx_with(creds("svc"), "jane", &long))
            .await
            .unwrap_err();

        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.retry, Retry::Permanent);
        assert_eq!(err.detail.as_str(), "error kind: PasswordTooLong");
        assert!(runner.calls().is_empty());

        let longest = "a".repeat(ssh::MAX_ASKPASS_BYTES);
        let host = HostIntegration::with_runner(FakeRunner::replying(vec![]));
        host.rotate(&ctx_with(creds("svc"), "jane", &longest))
            .await
            .unwrap();
    }

    #[test]
    fn shadow_state_counts_expiry_day_zero_as_expired() {
        let today = "20000";
        for (line, expected) in [
            ("jane:$y$j9T$h:19000:0:99999:7:::", "usable"),
            ("jane:$y$j9T$h:19000:0:99999:7::-1:", "usable"),
            ("jane:$y$j9T$h:19000:0:99999:7::0:", "expired"),
            ("jane:$y$j9T$h:19000:0:99999:7::1:", "expired"),
            ("jane:$y$j9T$h:19000:0:99999:7::20000:", "expired"),
            ("jane:$y$j9T$h:19000:0:99999:7::20001:", "usable"),
            ("jane:!$y$j9T$h:19000:0:99999:7:::", "locked"),
            ("jane:*:19000:0:99999:7:::", "locked"),
            ("jane::19000:0:99999:7:::", "none"),
        ] {
            let mut child = std::process::Command::new("awk")
                .args(["-F:", "-v", &format!("t={today}"), SHADOW_STATE_AWK])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::io::Write::write_all(
                child.stdin.as_mut().unwrap(),
                format!("{line}\n").as_bytes(),
            )
            .unwrap();
            let out = child.wait_with_output().unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                expected,
                "{line}"
            );
        }
    }

    #[tokio::test]
    async fn an_account_name_that_is_not_a_name_never_reaches_the_host() {
        for bad in ["root;reboot", "-x", "a:b", "", "a b"] {
            let runner = FakeRunner::replying(vec![]);
            let host = HostIntegration::with_runner(runner.clone());

            for result in [
                host.rotate(&ctx_with(creds("svc"), bad, NEW_PASSWORD))
                    .await,
                host.verify(&ctx_with(creds("svc"), bad, NEW_PASSWORD))
                    .await,
                host.terminate_sessions(&ctx_with(creds("svc"), bad, NEW_PASSWORD))
                    .await,
            ] {
                let err = result.unwrap_err();
                assert_eq!(err.detail.as_str(), "error kind: InvalidAccountName");
            }
            assert!(runner.calls().is_empty(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn rotate_refuses_the_administrator_and_root_before_connecting() {
        for (admin, account, kind) in [
            ("svc-rotate", "svc-rotate", "AdminAccountNotRotatable"),
            ("root", "root", "AdminAccountNotRotatable"),
            ("svc-rotate", "root", "RootAccountNotRotatable"),
        ] {
            let runner = FakeRunner::replying(vec![]);
            let host = HostIntegration::with_runner(runner.clone());

            let err = host
                .rotate(&ctx_with(creds(admin), account, NEW_PASSWORD))
                .await
                .unwrap_err();

            assert_eq!(err.detail.as_str(), format!("error kind: {kind}"));
            assert_eq!(err.effect, TargetEffect::NotApplied);
            assert_eq!(err.retry, Retry::Permanent);
            assert!(runner.calls().is_empty(), "{admin} rotating {account}");
        }
    }

    #[tokio::test]
    async fn all_digit_account_names_never_reach_the_host() {
        for digits in ["0", "1000", "007"] {
            let runner = FakeRunner::replying(vec![]);
            let host = HostIntegration::with_runner(runner.clone());
            let ctx = ctx_with(creds("svc-rotate"), digits, NEW_PASSWORD);

            for err in [
                host.rotate(&ctx).await.unwrap_err(),
                host.verify(&ctx).await.unwrap_err(),
                host.terminate_sessions(&ctx).await.unwrap_err(),
            ] {
                assert_eq!(err.detail.as_str(), "error kind: InvalidAccountName");
            }
            assert!(runner.calls().is_empty(), "{digits}");
        }
    }

    #[tokio::test]
    async fn rotate_checks_the_account_on_the_host_before_the_reset() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.rotate(&ctx()).await.unwrap();

        let command = runner.calls()[0].command.clone();
        let reset = command.find("sudo -n chpasswd").unwrap();
        for check in [
            "/etc/passwd",
            "account is not local",
            "\"$uid\" = 0",
            "\"$uid\" = \"$(id -u)\"",
            "LC_ALL=C sudo -n getent -s files shadow \"$1\"",
            "account is locked",
            "account has no password",
            "account has expired",
            "account state unknown",
        ] {
            let at = command.find(check).unwrap_or_else(|| panic!("{check}"));
            assert!(at < reset, "{check} runs after the reset");
        }
        let hash_check = command.rfind("getent -s files shadow \"$1\"").unwrap();
        assert!(
            hash_check > reset,
            "the stored hash is checked after the reset"
        );
        assert!(command.contains("password hash is weak"));
    }

    #[tokio::test]
    async fn an_account_the_host_refuses_is_left_unchanged() {
        for (stderr, kind) in [
            ("account is not local\n", "AccountNotLocal"),
            ("account is root\n", "RootAccountNotRotatable"),
            ("account is the administrator\n", "AdminAccountNotRotatable"),
            ("account is locked\n", "AccountLocked"),
            ("account has no password\n", "AccountHasNoPassword"),
            ("account has expired\n", "AccountExpired"),
            ("account state unknown\n", "AccountStateUnknown"),
        ] {
            let runner = FakeRunner::replying(vec![exit(1, stderr)]);
            let host = HostIntegration::with_runner(runner);

            let err = host
                .rotate(&ctx_with(creds("svc-rotate"), "toor", NEW_PASSWORD))
                .await
                .unwrap_err();

            assert_eq!(err.detail.as_str(), format!("error kind: {kind}"));
            assert_eq!(err.effect, TargetEffect::NotApplied, "{kind}");
            assert_eq!(err.retry, Retry::Permanent, "{kind}");
            assert_eq!(err.code, RotationFailureCode::TargetRejected, "{kind}");
        }
    }

    #[tokio::test]
    async fn a_weakly_hashed_new_password_fails_as_applied() {
        let runner = FakeRunner::replying(vec![exit(3, "password hash is weak\n")]);
        let host = HostIntegration::with_runner(runner);

        let err = host.rotate(&ctx()).await.unwrap_err();

        assert_eq!(err.detail.as_str(), "error kind: WeakPasswordHash");
        assert_eq!(err.effect, TargetEffect::Applied);
        assert_eq!(err.retry, Retry::Permanent);
    }

    #[tokio::test]
    async fn missing_login_fails_before_connecting() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());
        let mut creds = creds("svc");
        creds = {
            let mut without = ResolvedCredentials::new();
            for (k, v) in creds.iter() {
                if k != SSH_PASSWORD_SUFFIX {
                    use bitwarden_sensitive_value::ExposeSensitive as _;
                    without.insert(k.clone(), v.expose().to_string());
                }
            }
            without
        };

        let err = host
            .rotate(&ctx_with(creds, "jane", NEW_PASSWORD))
            .await
            .unwrap_err();

        assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn windows_hosts_are_unsupported_for_every_operation() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());
        let mut creds = creds("svc");
        creds.insert(HOST_OS_SUFFIX.to_string(), "windows".to_string());
        let ctx = ctx_with(creds, "jane", NEW_PASSWORD);

        for err in [
            host.rotate(&ctx).await.unwrap_err(),
            host.verify(&ctx).await.unwrap_err(),
            host.terminate_sessions(&ctx).await.unwrap_err(),
        ] {
            assert_eq!(err.code, RotationFailureCode::UnsupportedKind);
            assert_eq!(err.retry, Retry::Permanent);
            assert_eq!(err.detail.as_str(), "error kind: WindowsHostUnsupported");
        }
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn verify_logs_in_as_the_account_with_the_new_password() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.verify(&ctx()).await.unwrap();

        let calls = runner.calls();
        assert_eq!(calls[0].user, "jane");
        assert_eq!(calls[0].password_login.as_deref(), Some(NEW_PASSWORD));
        assert_eq!(calls[0].command, "true");
        assert!(calls[0].stdin.is_empty());
    }

    #[tokio::test]
    async fn verify_needs_no_administrator_login() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());
        let mut creds = ResolvedCredentials::new();
        creds.insert(SSH_HOST_SUFFIX.to_string(), "web01.example".to_string());
        creds.insert(
            SSH_HOST_KEY_SUFFIX.to_string(),
            format!("ssh-ed25519 {ED25519_BLOB}"),
        );

        host.verify(&ctx_with(creds, "jane", NEW_PASSWORD))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_rejected_new_password_fails_verification_as_applied() {
        let runner = FakeRunner::replying(vec![exit(
            255,
            "jane@web01.example: Permission denied (publickey,password).",
        )]);
        let host = HostIntegration::with_runner(runner);

        let err = host.verify(&ctx()).await.unwrap_err();

        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
        assert_eq!(err.effect, TargetEffect::Applied);
    }

    #[tokio::test]
    async fn terminate_checks_the_uid_before_ending_anything() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.terminate_sessions(&ctx()).await.unwrap();

        let command = runner.calls()[0].command.clone();
        assert!(command.starts_with("sh -c '"));
        assert!(command.contains("uid=$(id -u \"$1\" 2>/dev/null)"));
        assert!(command.contains("\"$uid\" = 0"));
        assert!(command.contains("\"$uid\" = \"$(id -u)\""));
        let check = command.find("session termination refused").unwrap();
        assert!(check < command.find("loginctl").unwrap());
        assert!(check < command.find("pkill").unwrap());
        assert_eq!(runner.calls()[0].user, "svc-rotate");
    }

    #[tokio::test]
    async fn terminate_ends_only_login_sessions() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.terminate_sessions(&ctx()).await.unwrap();

        let command = runner.calls()[0].command.clone();
        assert!(!command.contains("terminate-user"), "ends user units too");
        assert!(
            !command.contains("pkill -KILL -u \"$1\"'")
                && !command.contains("pkill -KILL -u \"$1\";"),
            "kills every process of the account"
        );
        assert!(command.contains("LC_ALL=C sudo -n loginctl terminate-session \"$s\""));
        assert!(command.contains("^Class=user"));
        assert!(command.contains("LC_ALL=C sudo -n pkill -KILL -u \"$1\" -s \"$c\""));
        assert!(command.contains("LC_ALL=C sudo -n pkill -KILL -u \"$1\" -x"));
        assert!(command.contains("sshd|sshd-session"));
        let floor = command.find("UID_MIN").unwrap();
        assert!(floor < command.find("terminate-session").unwrap());
    }

    #[tokio::test]
    async fn terminate_refuses_root_and_the_administrator() {
        for account in ["root", "svc-rotate"] {
            let runner = FakeRunner::replying(vec![]);
            let host = HostIntegration::with_runner(runner.clone());

            let err = host
                .terminate_sessions(&ctx_with(creds("svc-rotate"), account, NEW_PASSWORD))
                .await
                .unwrap_err();

            assert_eq!(err.detail.as_str(), "error kind: SessionTerminationRefused");
            assert!(runner.calls().is_empty());
        }
    }

    #[tokio::test]
    async fn terminate_on_a_host_refusing_a_uid_alias_reports_the_refusal() {
        let runner = FakeRunner::replying(vec![exit(1, "session termination refused\n")]);
        let host = HostIntegration::with_runner(runner.clone());

        let err = host
            .terminate_sessions(&ctx_with(creds("svc-rotate"), "toor", NEW_PASSWORD))
            .await
            .unwrap_err();

        assert_eq!(err.detail.as_str(), "error kind: SessionTerminationRefused");
        assert_eq!(err.effect, TargetEffect::NotApplied);
    }

    #[test]
    fn single_quotes_in_the_script_are_escaped() {
        assert_eq!(
            sh_c("echo 'a' \"$1\"", "x"),
            "sh -c 'echo '\\''a'\\'' \"$1\"' sh 'x'"
        );
    }

    #[test]
    fn the_account_name_is_a_positional_parameter_not_script_text() {
        for command in [
            reset_command("svc-rotate", "name$", None),
            reset_command("svc-rotate", "name$", Some("/usr/local/sbin/w")),
            terminate_command("svc-rotate", "name$"),
        ] {
            assert!(command.ends_with("' sh 'name$'"), "{command}");
            let script = command.strip_suffix(" sh 'name$'").unwrap();
            assert!(!script.contains("name$"), "{command}");
            assert!(script.contains("\"$1\""));
        }
    }

    #[tokio::test]
    async fn a_timeout_after_the_send_is_unknown_and_taints_the_retry() {
        let runner = FakeRunner::replying(vec![
            Err(SshInvokeError::Timeout),
            exit(
                255,
                "ssh: connect to host web01 port 2222: Connection refused",
            ),
            ok(),
        ]);
        let host = HostIntegration::with_runner(runner);
        let ctx = ctx();

        let first = host.rotate(&ctx).await.unwrap_err();
        assert_eq!(first.effect, TargetEffect::Unknown);

        let retry = host.rotate(&ctx).await.unwrap_err();
        assert_eq!(retry.code, RotationFailureCode::TargetUnreachable);
        assert_eq!(
            retry.effect,
            TargetEffect::Unknown,
            "the earlier send may have landed, whatever stopped this try"
        );

        host.rotate(&ctx).await.unwrap();
    }

    #[tokio::test]
    async fn a_later_attempt_is_not_tainted_by_an_earlier_one() {
        let runner = FakeRunner::replying(vec![
            Err(SshInvokeError::Timeout),
            exit(
                255,
                "ssh: connect to host web01 port 22: Connection refused",
            ),
        ]);
        let host = HostIntegration::with_runner(runner);
        let first = ctx();
        host.rotate(&first).await.unwrap_err();

        let mut later = ctx();
        later.rotation_started_at = first.rotation_started_at + chrono::Duration::seconds(60);
        let err = host.rotate(&later).await.unwrap_err();

        assert_eq!(err.effect, TargetEffect::NotApplied);
    }

    #[tokio::test]
    async fn an_unanswered_write_for_one_account_survives_another_accounts_rotation() {
        let runner = FakeRunner::replying(vec![
            Err(SshInvokeError::Timeout),
            ok(),
            exit(
                255,
                "ssh: connect to host web01 port 2222: Connection refused",
            ),
        ]);
        let host = HostIntegration::with_runner(runner);
        let jane = ctx();
        let svc = ctx_with(creds("svc-rotate"), "svc-app", "Other-New-Pw-2");

        host.rotate(&jane).await.unwrap_err();
        host.rotate(&svc).await.unwrap();
        let retry = host.rotate(&jane).await.unwrap_err();

        assert_eq!(retry.effect, TargetEffect::Unknown);
    }

    #[tokio::test]
    async fn a_handshake_that_never_logged_in_does_not_taint_the_retry() {
        let runner = FakeRunner::replying(vec![
            exit(
                255,
                "Unable to negotiate with 10.0.0.1 port 22: no matching key exchange method found. \
                 Their offer: diffie-hellman-group1-sha1",
            ),
            exit(
                255,
                "ssh: connect to host web01 port 2222: Connection refused",
            ),
        ]);
        let host = HostIntegration::with_runner(runner);
        let ctx = ctx();

        let first = host.rotate(&ctx).await.unwrap_err();
        assert_eq!(first.effect, TargetEffect::NotApplied);
        let retry = host.rotate(&ctx).await.unwrap_err();
        assert_eq!(retry.effect, TargetEffect::NotApplied);
    }

    #[tokio::test]
    async fn the_executor_never_repeats_a_verify_login() {
        use crate::executor::retry::{RetryCfg, with_retries};

        for first in [
            Err(SshInvokeError::Timeout),
            exit(255, ""),
            exit(255, "client_loop: send disconnect: Broken pipe"),
            exit(255, "Connection closed by 10.0.0.1 port 22"),
        ] {
            let runner = FakeRunner::replying(vec![first, exit(255, ""), exit(255, ""), ok()]);
            let host = HostIntegration::with_runner(runner.clone());
            let ctx = ctx();
            let cfg = RetryCfg {
                max_retry_attempts: 5,
                retry_base_delay: Duration::from_millis(1),
            };

            let result = with_retries(&cfg, None, || async {
                host.verify(&ctx).await.map_err(|e| (e.retry, e))
            })
            .await;

            assert_eq!(result.unwrap_err().effect, TargetEffect::Applied);
            assert_eq!(runner.calls().len(), 1, "each try sends the password again");
        }
    }

    #[tokio::test]
    async fn failures_never_carry_the_passwords() {
        let runner = FakeRunner::replying(vec![exit(
            1,
            &format!("chpasswd: bad password {NEW_PASSWORD} {ADMIN_PASSWORD}"),
        )]);
        let host = HostIntegration::with_runner(runner);

        let err = host.rotate(&ctx()).await.unwrap_err();

        let rendered = format!("{err} {err:?}");
        for secret in [NEW_PASSWORD, ADMIN_PASSWORD] {
            assert!(!rendered.contains(secret), "leaked: {rendered}");
        }
    }

    /// Runs the driver against a real `sshd`, which needs a host with the account, a sudoers entry
    /// for `chpasswd` and `pkill`, and password login enabled. Named by:
    ///
    /// - `BWAC_HOST_LIVE_HOST`: `host[:port]`
    /// - `BWAC_HOST_LIVE_HOST_KEY`: the host's public key, as `ssh-keyscan` prints it
    /// - `BWAC_HOST_LIVE_ADMIN_USER` and `BWAC_HOST_LIVE_ADMIN_KEY_FILE`: the privileged login
    /// - `BWAC_HOST_LIVE_ACCOUNT`: the account to rotate
    #[tokio::test]
    #[ignore = "needs a live sshd; see the doc comment for the variables"]
    async fn live_rotate_verify_and_terminate() {
        let var = |name: &str| std::env::var(format!("BWAC_HOST_LIVE_{name}")).expect(name);
        let key_line = var("HOST_KEY");
        let pin = key_line
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ");
        let mut creds = ResolvedCredentials::new();
        creds.insert(SSH_HOST_SUFFIX.to_string(), var("HOST"));
        creds.insert(SSH_USER_SUFFIX.to_string(), var("ADMIN_USER"));
        creds.insert(SSH_HOST_KEY_SUFFIX.to_string(), pin);
        creds.insert(
            crate::resolver::env::SSH_PRIVATE_KEY_FILE_SUFFIX.to_string(),
            var("ADMIN_KEY_FILE"),
        );
        let account = var("ACCOUNT");
        let host = HostIntegration::new();

        let new = ctx_with(creds, &account, "Live-Rotated-Pw-7!");
        host.rotate(&new).await.expect("rotate");
        host.verify(&new).await.expect("the new password logs in");
        host.terminate_sessions(&new).await.expect("terminate");

        let stale = RotateContext::new(
            Uuid::nil(),
            account,
            "Not-The-Password-1".to_string(),
            ResolvedCredentials::new(),
            Utc::now(),
        );
        let mut stale_creds = ResolvedCredentials::new();
        for (k, v) in new.creds.iter() {
            use bitwarden_sensitive_value::ExposeSensitive as _;
            stale_creds.insert(k.clone(), v.expose().to_string());
        }
        let stale = RotateContext {
            creds: stale_creds,
            ..stale
        };
        let err = host.verify(&stale).await.expect_err("a wrong password");
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
        assert_eq!(err.detail.as_str(), "error kind: PasswordLoginRefused");

        let mut wrong_pin = ResolvedCredentials::new();
        for (k, v) in new.creds.iter() {
            use bitwarden_sensitive_value::ExposeSensitive as _;
            let value = if k == SSH_HOST_KEY_SUFFIX {
                format!("ssh-ed25519 {ED25519_BLOB}")
            } else {
                v.expose().to_string()
            };
            wrong_pin.insert(k.clone(), value);
        }
        let err = host
            .rotate(&ctx_with(wrong_pin, "jane", "Live-Rotated-Pw-8!"))
            .await
            .expect_err("a host presenting another key");
        assert_eq!(err.detail.as_str(), "error kind: HostKeyMismatch");
        assert_eq!(err.effect, TargetEffect::NotApplied);

        // The rotated account is no administrator, so sudo refuses it.
        let mut as_account = ResolvedCredentials::new();
        for (k, v) in new.creds.iter() {
            use bitwarden_sensitive_value::ExposeSensitive as _;
            if k != crate::resolver::env::SSH_PRIVATE_KEY_FILE_SUFFIX && k != SSH_USER_SUFFIX {
                as_account.insert(k.clone(), v.expose().to_string());
            }
        }
        as_account.insert(SSH_USER_SUFFIX.to_string(), "jane".to_string());
        as_account.insert(
            SSH_PASSWORD_SUFFIX.to_string(),
            "Live-Rotated-Pw-7!".to_string(),
        );
        let err = host
            .rotate(&ctx_with(as_account, "svc-rotate", "Live-Rotated-Pw-9!"))
            .await
            .expect_err("an account with no sudoers entry");
        assert_eq!(err.detail.as_str(), "error kind: SudoDenied");
        assert_eq!(err.effect, TargetEffect::NotApplied);
    }

    /// Rotates through an allowlisting wrapper, with the variables of
    /// [`live_rotate_verify_and_terminate`] (`BWAC_HOST_LIVE_ACCOUNT` is the account the sudoers
    /// entry allows) plus:
    ///
    /// - `BWAC_HOST_LIVE_PASSWORD_COMMAND`: the wrapper's absolute path on the host
    /// - `BWAC_HOST_LIVE_OTHER_ACCOUNT`: an existing account the sudoers entry doesn't allow
    #[tokio::test]
    #[ignore = "needs a live sshd; see the doc comment for the variables"]
    async fn live_wrapper_changes_only_the_allowed_account() {
        let var = |name: &str| std::env::var(format!("BWAC_HOST_LIVE_{name}")).expect(name);
        let wrapped_creds = || {
            let mut creds = live_admin_creds();
            creds.insert(
                SSH_PASSWORD_COMMAND_SUFFIX.to_string(),
                var("PASSWORD_COMMAND"),
            );
            creds
        };
        let host = HostIntegration::new();

        let allowed = ctx_with(wrapped_creds(), &var("ACCOUNT"), "Live-Wrapped-Pw-7!");
        host.rotate(&allowed)
            .await
            .expect("rotate through the wrapper");
        host.verify(&allowed)
            .await
            .expect("the new password logs in");

        let other = ctx_with(wrapped_creds(), &var("OTHER_ACCOUNT"), "Live-Wrapped-Pw-8!");
        let err = host
            .rotate(&other)
            .await
            .expect_err("an account off the list");
        assert_eq!(err.detail.as_str(), "error kind: SudoDenied");
        assert_eq!(err.effect, TargetEffect::NotApplied);
    }

    /// The administrator login the live tests share, from the variables of
    /// [`live_rotate_verify_and_terminate`].
    fn live_admin_creds() -> ResolvedCredentials {
        let var = |name: &str| std::env::var(format!("BWAC_HOST_LIVE_{name}")).expect(name);
        let pin = var("HOST_KEY")
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ");
        let mut creds = ResolvedCredentials::new();
        creds.insert(SSH_HOST_SUFFIX.to_string(), var("HOST"));
        creds.insert(SSH_USER_SUFFIX.to_string(), var("ADMIN_USER"));
        creds.insert(SSH_HOST_KEY_SUFFIX.to_string(), pin);
        creds.insert(
            crate::resolver::env::SSH_PRIVATE_KEY_FILE_SUFFIX.to_string(),
            var("ADMIN_KEY_FILE"),
        );
        creds
    }

    /// Runs the account checks against a real `sshd`, with the variables of
    /// [`live_rotate_verify_and_terminate`] (the sudoers entry also needs `getent -s files shadow`)
    /// plus accounts in each refused state:
    ///
    /// - `BWAC_HOST_LIVE_ADMIN_ALIAS`: an account sharing the administrator's uid
    /// - `BWAC_HOST_LIVE_ROOT_ALIAS`: an account with uid 0 other than `root`
    /// - `BWAC_HOST_LIVE_LOCKED_ACCOUNTS`: space-separated accounts whose password field starts
    ///   with `!` or `*`
    /// - `BWAC_HOST_LIVE_NO_PASSWORD_ACCOUNT`: an account with an empty password field
    /// - `BWAC_HOST_LIVE_EXPIRED_ACCOUNT`: an account past its expiry date
    /// - `BWAC_HOST_LIVE_NON_LOCAL_ACCOUNT`, optional: an account that resolves through NSS but
    ///   isn't in `/etc/passwd`, for example from `libnss-extrausers`
    /// - `BWAC_HOST_LIVE_SYSTEM_ACCOUNT`: an account with a uid below `UID_MIN`, whose sessions are
    ///   never ended
    #[tokio::test]
    #[ignore = "needs a live sshd; see the doc comment for the variables"]
    async fn live_refused_accounts_are_left_unchanged() {
        let var = |name: &str| std::env::var(format!("BWAC_HOST_LIVE_{name}")).expect(name);
        let host = HostIntegration::new();
        let admin = var("ADMIN_USER");

        let mut cases = vec![
            (admin.clone(), "AdminAccountNotRotatable"),
            (var("ADMIN_ALIAS"), "AdminAccountNotRotatable"),
            ("root".to_string(), "RootAccountNotRotatable"),
            (var("ROOT_ALIAS"), "RootAccountNotRotatable"),
            (var("NO_PASSWORD_ACCOUNT"), "AccountHasNoPassword"),
            (var("EXPIRED_ACCOUNT"), "AccountExpired"),
            ("no-such-account".to_string(), "AccountNotFound"),
        ];
        for locked in var("LOCKED_ACCOUNTS").split_whitespace() {
            cases.push((locked.to_string(), "AccountLocked"));
        }
        if let Ok(account) = std::env::var("BWAC_HOST_LIVE_NON_LOCAL_ACCOUNT") {
            cases.push((account, "AccountNotLocal"));
        }
        for (account, kind) in cases {
            let err = host
                .rotate(&ctx_with(
                    live_admin_creds(),
                    &account,
                    "Live-Refused-Pw-1!",
                ))
                .await
                .expect_err(&account);
            assert_eq!(
                err.detail.as_str(),
                format!("error kind: {kind}"),
                "{account}"
            );
            assert_eq!(err.effect, TargetEffect::NotApplied, "{account}");
            assert_eq!(err.retry, Retry::Permanent, "{account}");
        }

        for account in [var("ADMIN_ALIAS"), var("ROOT_ALIAS"), var("SYSTEM_ACCOUNT")] {
            let err = host
                .terminate_sessions(&ctx_with(live_admin_creds(), &account, "unused"))
                .await
                .expect_err(&account);
            assert_eq!(
                err.detail.as_str(),
                "error kind: SessionTerminationRefused",
                "{account}"
            );
        }
    }

    /// Runs a rotation on a host that stores new passwords with a weak scheme (for example
    /// `pam_unix.so md5` in the password stack), with the variables of
    /// [`live_rotate_verify_and_terminate`] plus `BWAC_HOST_LIVE_WEAK_HASH_ACCOUNT`.
    #[tokio::test]
    #[ignore = "needs a live sshd; see the doc comment for the variables"]
    async fn live_a_weak_hash_is_reported_after_the_reset() {
        let account = std::env::var("BWAC_HOST_LIVE_WEAK_HASH_ACCOUNT").expect("account");
        let host = HostIntegration::new();

        let err = host
            .rotate(&ctx_with(
                live_admin_creds(),
                &account,
                "Live-Weak-Hash-Pw-1!",
            ))
            .await
            .expect_err("a weakly hashed password");

        assert_eq!(err.detail.as_str(), "error kind: WeakPasswordHash");
        assert_eq!(err.effect, TargetEffect::Applied);
    }

    /// Runs the failures that end before the command against a real `sshd`, with the variables of
    /// [`live_rotate_verify_and_terminate`] plus:
    ///
    /// - `BWAC_HOST_LIVE_UNOFFERED_HOST_KEY`: a pin (`type blob`) of a key type the host doesn't
    ///   offer
    /// - `BWAC_HOST_LIVE_DENIED_ACCOUNT`: an account whose password `sshd` accepts and PAM's
    ///   account stage then refuses, for example through `pam_access` (an expired account is
    ///   refused before the reset)
    #[tokio::test]
    #[ignore = "needs a live sshd; see the doc comment for the variables"]
    async fn live_failures_before_the_command() {
        use crate::{
            executor::retry::{RetryCfg, with_retries},
            resolver::env::SSH_PRIVATE_KEY_FILE_SUFFIX,
        };

        let var = |name: &str| std::env::var(format!("BWAC_HOST_LIVE_{name}")).expect(name);
        let pin = var("HOST_KEY")
            .split_whitespace()
            .skip(1)
            .collect::<Vec<_>>()
            .join(" ");
        let creds_with_pin = |pin: &str| {
            let mut creds = ResolvedCredentials::new();
            creds.insert(SSH_HOST_SUFFIX.to_string(), var("HOST"));
            creds.insert(SSH_USER_SUFFIX.to_string(), var("ADMIN_USER"));
            creds.insert(SSH_HOST_KEY_SUFFIX.to_string(), pin.to_string());
            creds.insert(
                SSH_PRIVATE_KEY_FILE_SUFFIX.to_string(),
                var("ADMIN_KEY_FILE"),
            );
            creds
        };
        let host = HostIntegration::new();

        let unoffered = ctx_with(
            creds_with_pin(&var("UNOFFERED_HOST_KEY")),
            &var("ACCOUNT"),
            "Live-Rotated-Pw-10!",
        );
        let err = host
            .rotate(&unoffered)
            .await
            .expect_err("no pinned key type");
        assert_eq!(err.detail.as_str(), "error kind: HostKeyTypeNotOffered");
        assert_eq!(err.effect, TargetEffect::NotApplied);
        assert_eq!(err.retry, Retry::Permanent);

        let denied = ctx_with(
            creds_with_pin(&pin),
            &var("DENIED_ACCOUNT"),
            "Live-Rotated-Pw-11!",
        );
        host.rotate(&denied).await.expect("rotate");
        let cfg = RetryCfg {
            max_retry_attempts: 5,
            retry_base_delay: Duration::from_millis(1),
        };
        let mut tries = 0;
        let err = with_retries(&cfg, None, || {
            tries += 1;
            async { host.verify(&denied).await.map_err(|e| (e.retry, e)) }
        })
        .await
        .expect_err("PAM refuses the account");
        assert_eq!(tries, 1, "a verify login is never repeated");
        assert_eq!(err.detail.as_str(), "error kind: LoginConnectionClosed");
        assert_eq!(err.code, RotationFailureCode::VerificationFailed);
        assert_eq!(err.effect, TargetEffect::Applied);
    }
}
