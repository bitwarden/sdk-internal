//! Local administrator accounts on a host, rotated by an administrative reset over SSH.
//!
//! `rotate` logs in as a privileged account (`SSH_USER`, with a key file or a password) and runs
//! `chpasswd`, through `sudo -n` unless that account is `root`. The account name and the new
//! password travel on the command's stdin, never in its arguments or the environment of either
//! process. A reset doesn't need the current password, so a retry can resend the same one.
//! `verify` opens a new connection as the rotated account and authenticates with the new
//! password. `terminate_sessions` ends the account's logins with `loginctl terminate-user` and
//! then `pkill -KILL -u`.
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
        if !is_account_name(&ctx.account_identity) {
            return Err(rejected("InvalidAccountName"));
        }
        if !is_line_safe(&ctx.new_password) {
            return Err(rejected("UnsupportedPasswordCharacters"));
        }

        // `chpasswd` takes `name:password` lines, and the password may itself hold colons.
        let stdin = format!("{}:{}\n", ctx.account_identity, ctx.new_password);
        self.run(
            Operation::Rotate,
            &creds.endpoint,
            creds.admin_user,
            creds.admin_login,
            &reset_command(creds.admin_user, &ctx.account_identity),
            stdin.as_bytes(),
        )
        .await
    }
}

/// The reset, preceded by a lookup of the account. A PAM `chpasswd` reports an unknown account with
/// the same `pam_chauthtok` failure as a rejected password, so only a lookup tells them apart.
/// `account` has been vetted as an account name, which needs no quoting.
fn reset_command(admin_user: &str, account: &str) -> String {
    sh_c(&format!(
        "id -u {account} >/dev/null 2>&1 || {{ echo 'account does not exist' >&2; exit 1; }}; {}",
        privileged(admin_user, "chpasswd")
    ))
}

/// Wraps `script` in `sh -c`, so POSIX syntax runs whatever login shell the administrator has.
fn sh_c(script: &str) -> String {
    format!("sh -c '{}'", script.replace('\'', r"'\''"))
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
        // `loginctl` and `pkill` read an all-digit argument as a uid, so "0" would name root and
        // the administrator's uid would name the administrator, whatever the account is called.
        if account.bytes().all(|b| b.is_ascii_digit()) {
            return Err(rejected("SessionTerminationRefused"));
        }
        // Ending root's processes takes the host down, and ending the administrator's own would
        // cut the connection that is doing it.
        if account == "root" || account == creds.admin_user {
            return Err(rejected("SessionTerminationRefused"));
        }

        // The names are no proof of a different account: `toor` and other aliases share a uid,
        // so the host has to resolve it. The `loginctl` call is allowed to fail: it ends systemd
        // logins, while `pkill` also covers hosts and processes that have none.
        let admin = creds.admin_user;
        let command = sh_c(&format!(
            "uid=$(id -u {account} 2>/dev/null) || {{ echo 'account does not exist' >&2; exit 1; }}; \
             if [ \"$uid\" = 0 ] || [ \"$uid\" = \"$(id -u {admin})\" ]; then \
             echo 'session termination refused' >&2; exit 1; fi; {}; {}",
            privileged(
                admin,
                &format!("loginctl terminate-user {account} >/dev/null 2>&1")
            ),
            privileged(admin, &format!("pkill -KILL -u {account}")),
        ));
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
                HOST_OS_SUFFIX, SSH_HOST_KEY_SUFFIX, SSH_HOST_SUFFIX, SSH_PASSWORD_SUFFIX,
                SSH_USER_SUFFIX,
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
        assert_eq!(
            calls[0].command,
            "sh -c 'id -u jane >/dev/null 2>&1 || { echo '\\''account does not exist'\\'' >&2; exit 1; }; \
             LC_ALL=C sudo -n chpasswd'"
        );
        assert_eq!(calls[0].stdin, format!("jane:{NEW_PASSWORD}\n").as_bytes());
        assert!(!calls[0].command.contains(NEW_PASSWORD));
    }

    #[tokio::test]
    async fn rotate_as_root_skips_sudo() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.rotate(&ctx_with(creds("root"), "jane", NEW_PASSWORD))
            .await
            .unwrap();

        assert_eq!(
            runner.calls()[0].command,
            "sh -c 'id -u jane >/dev/null 2>&1 || { echo '\\''account does not exist'\\'' >&2; exit 1; }; chpasswd'"
        );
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
    async fn terminate_ends_logins_then_kills_the_rest() {
        let runner = FakeRunner::replying(vec![]);
        let host = HostIntegration::with_runner(runner.clone());

        host.terminate_sessions(&ctx()).await.unwrap();

        let command = runner.calls()[0].command.clone();
        assert!(command.starts_with("sh -c '"));
        assert!(command.contains("uid=$(id -u jane 2>/dev/null)"));
        assert!(command.contains("\"$uid\" = 0"));
        assert!(command.contains("\"$uid\" = \"$(id -u svc-rotate)\""));
        assert!(command.ends_with(
            "LC_ALL=C sudo -n loginctl terminate-user jane >/dev/null 2>&1; LC_ALL=C sudo -n pkill -KILL -u jane'"
        ));
        let check = command.find("session termination refused").unwrap();
        assert!(check < command.find("pkill").unwrap());
        assert_eq!(runner.calls()[0].user, "svc-rotate");
    }

    #[tokio::test]
    async fn terminate_refuses_root_and_the_administrator() {
        for account in ["root", "svc-rotate", "0", "1000"] {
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
        assert_eq!(sh_c("echo 'a'"), "sh -c 'echo '\\''a'\\'''");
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

    /// Runs the failures that end before the command against a real `sshd`, with the variables of
    /// [`live_rotate_verify_and_terminate`] plus:
    ///
    /// - `BWAC_HOST_LIVE_UNOFFERED_HOST_KEY`: a pin (`type blob`) of a key type the host doesn't
    ///   offer
    /// - `BWAC_HOST_LIVE_DENIED_ACCOUNT`: an account whose password `sshd` accepts and PAM's
    ///   account stage then refuses, for example through `pam_access` or an expiry date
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
