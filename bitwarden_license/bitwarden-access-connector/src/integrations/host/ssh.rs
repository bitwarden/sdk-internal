//! The OpenSSH client behind a trait, so the driver can be tested without a host to connect to.
//!
//! The connector runs the system `ssh` client rather than linking an SSH implementation. Every
//! connection is built from a fixed, closed set of options: it ignores the user's SSH
//! configuration and agent, trusts only the pinned host keys, and never forwards anything.

use std::{path::Path, process::Stdio, time::Duration};

use async_trait::async_trait;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    process::Command,
    time,
};

use super::target::{Endpoint, Login};

/// Longest `ssh` stderr kept for classification. The end is kept, since the client's own message
/// comes last, after anything the host's banner or the remote command printed.
const STDERR_LIMIT: usize = 16 * 1024;

/// Seconds `ssh` waits for the TCP connection and the handshake.
const CONNECT_TIMEOUT_SECS: u32 = 15;

const SECRET_VAR: &str = "BWAC_SSH_SECRET";

/// One command to run on a host over a fresh connection.
pub(super) struct SshRequest<'a> {
    pub(super) endpoint: &'a Endpoint,
    pub(super) user: &'a str,
    pub(super) login: Login<'a>,
    /// The remote command line, built only from vetted parts. It never carries a secret.
    pub(super) command: &'a str,
    /// Written to the command's stdin, which is where secrets go.
    pub(super) stdin: &'a [u8],
    pub(super) timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SshExit {
    /// The exit status: the remote command's, or 255 when `ssh` itself failed.
    Code(i32),
    /// A signal ended the client.
    Signal,
}

pub(super) struct SshOutput {
    pub(super) exit: SshExit,
    /// The client's and remote command's stderr, for classification only. It is never reported.
    pub(super) stderr: String,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum SshInvokeError {
    #[error("ssh client unavailable")]
    Unavailable(#[source] std::io::Error),
    /// The temporary directory does not allow running the askpass helper, for example because it
    /// is mounted `noexec`.
    #[cfg(unix)]
    #[error("askpass helper cannot run from the temporary directory")]
    AskpassNotExecutable(#[source] std::io::Error),
    /// The connector's platform has no askpass support.
    #[cfg(not(unix))]
    #[error("ssh password login is unsupported on this platform")]
    UnsupportedPlatform,
    #[error("waiting for ssh failed")]
    Wait(#[source] std::io::Error),
    #[error("ssh timed out")]
    Timeout,
}

#[async_trait]
pub(super) trait SshRunner: Send + Sync {
    async fn run(&self, request: SshRequest<'_>) -> Result<SshOutput, SshInvokeError>;
}

pub(super) struct ProcessSshRunner {
    program: std::ffi::OsString,
}

impl ProcessSshRunner {
    pub(super) fn new() -> Self {
        Self::with_program("ssh")
    }

    pub(super) fn with_program(program: impl Into<std::ffi::OsString>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

#[async_trait]
impl SshRunner for ProcessSshRunner {
    async fn run(&self, request: SshRequest<'_>) -> Result<SshOutput, SshInvokeError> {
        // Holds the pinned `known_hosts` and the askpass helper, and is removed on drop.
        let workdir = tempfile::Builder::new()
            .prefix("bwac-ssh-")
            .tempdir()
            .map_err(SshInvokeError::Unavailable)?;
        let known_hosts = workdir.path().join("known_hosts");
        std::fs::write(&known_hosts, request.endpoint.known_hosts())
            .map_err(SshInvokeError::Unavailable)?;

        let mut command = Command::new(&self.program);
        command
            .args(ssh_args(&request, &known_hosts))
            .env_clear()
            .env("LC_ALL", "C")
            .env("LANG", "C");
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        if let Login::Password(password) = request.login {
            let askpass = write_askpass(workdir.path()).await?;
            command
                .env("SSH_ASKPASS", askpass)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env(SECRET_VAR, password);
        }

        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(SshInvokeError::Unavailable)?;

        let mut stdin = child.stdin.take();
        let stdin_payload = request.stdin;
        let run = async {
            if let Some(mut pipe) = stdin.take() {
                // A client that already exited closes the pipe; its exit status says why.
                let _ = pipe.write_all(stdin_payload).await;
                let _ = pipe.shutdown().await;
            }
            // All of it is read so the client never blocks on a full pipe, but only the tail is
            // kept.
            let mut stderr = Vec::new();
            if let Some(mut pipe) = child.stderr.take() {
                let mut chunk = [0u8; 4096];
                loop {
                    let read = pipe.read(&mut chunk).await?;
                    if read == 0 {
                        break;
                    }
                    stderr.extend_from_slice(chunk.get(..read).unwrap_or_default());
                    if stderr.len() > 2 * STDERR_LIMIT {
                        stderr.drain(..stderr.len() - STDERR_LIMIT);
                    }
                }
                if stderr.len() > STDERR_LIMIT {
                    stderr.drain(..stderr.len() - STDERR_LIMIT);
                }
            }
            child.wait().await.map(|status| (status, stderr))
        };

        match time::timeout(request.timeout, run).await {
            Ok(Ok((status, stderr))) => Ok(SshOutput {
                exit: status.code().map_or(SshExit::Signal, SshExit::Code),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
            }),
            Ok(Err(e)) => Err(SshInvokeError::Wait(e)),
            // The child is killed when the dropped future releases it.
            Err(_elapsed) => Err(SshInvokeError::Timeout),
        }
    }
}

/// An executable that prints the password from the environment, which `ssh` runs when it needs one.
#[cfg(unix)]
async fn write_askpass(dir: &Path) -> Result<std::path::PathBuf, SshInvokeError> {
    use std::os::unix::fs::PermissionsExt as _;

    let path = dir.join("askpass");
    let script = format!("#!/bin/sh\nprintf '%s\\n' \"${SECRET_VAR}\"\n");
    std::fs::write(&path, script).map_err(SshInvokeError::Unavailable)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .map_err(SshInvokeError::Unavailable)?;
    probe_executable(&path).await?;
    Ok(path)
}

/// Runs the helper once with no secret, so a directory that forbids execution is reported as such
/// instead of surfacing later as a failed login.
#[cfg(unix)]
async fn probe_executable(path: &Path) -> Result<(), SshInvokeError> {
    // Another thread forking while the helper was written can briefly keep it busy.
    const TEXT_FILE_BUSY: i32 = 26;
    let mut attempts = 0;
    loop {
        let probe = Command::new(path)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        match probe {
            Ok(_) => return Ok(()),
            Err(e) if e.raw_os_error() == Some(TEXT_FILE_BUSY) && attempts < 5 => {
                attempts += 1;
                time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => return Err(SshInvokeError::AskpassNotExecutable(e)),
        }
    }
}

#[cfg(not(unix))]
async fn write_askpass(_dir: &Path) -> Result<std::path::PathBuf, SshInvokeError> {
    Err(SshInvokeError::UnsupportedPlatform)
}

/// The complete argument list. Nothing from the host's or the user's SSH configuration applies,
/// and nothing secret appears in it.
fn ssh_args(request: &SshRequest<'_>, known_hosts: &Path) -> Vec<String> {
    let endpoint = request.endpoint;
    let mut args: Vec<String> = vec!["-F".into(), "/dev/null".into(), "-T".into()];

    let mut option = |name: &str, value: &str| {
        args.push("-o".into());
        args.push(format!("{name}={value}"));
    };
    option("StrictHostKeyChecking", "yes");
    option("UserKnownHostsFile", &known_hosts.to_string_lossy());
    option("GlobalKnownHostsFile", "/dev/null");
    option("HostKeyAlgorithms", &endpoint.host_key_algorithms());
    option("HashKnownHosts", "no");
    option("CheckHostIP", "no");
    option("UpdateHostKeys", "no");
    option("VerifyHostKeyDNS", "no");
    option("ConnectTimeout", &CONNECT_TIMEOUT_SECS.to_string());
    option("ServerAliveInterval", "10");
    option("ServerAliveCountMax", "3");
    // `INFO` is the lowest level at which the client says why a handshake or login ended, such as a
    // host offering no pinned key type or closing the connection after PAM refused the account.
    // At `ERROR` those runs exit 255 with nothing printed, which can't be told from a session lost
    // after the command started.
    option("LogLevel", "INFO");
    option("ProxyCommand", "none");
    option("ControlMaster", "no");
    option("ControlPath", "none");
    option("ForwardAgent", "no");
    option("ForwardX11", "no");
    option("ClearAllForwardings", "yes");
    option("PermitLocalCommand", "no");
    option("GSSAPIAuthentication", "no");
    option("KbdInteractiveAuthentication", "no");
    option("NumberOfPasswordPrompts", "1");
    option("IdentityAgent", "none");

    let mut identity = None;
    match &request.login {
        Login::KeyFile(path) => {
            option("BatchMode", "yes");
            option("PubkeyAuthentication", "yes");
            option("PasswordAuthentication", "no");
            option("PreferredAuthentications", "publickey");
            option("IdentitiesOnly", "yes");
            identity = Some(path);
        }
        Login::Password(_) => {
            option("BatchMode", "no");
            option("PubkeyAuthentication", "no");
            option("PasswordAuthentication", "yes");
            option("PreferredAuthentications", "password");
        }
    }

    if let Some(path) = identity {
        args.push("-i".into());
        args.push(path.to_string_lossy().into_owned());
    }
    args.push("-p".into());
    args.push(endpoint.port.to_string());
    args.push("-l".into());
    args.push(request.user.to_string());
    args.push("--".into());
    args.push(endpoint.host.clone());
    args.push(request.command.to_string());
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrations::host::target::{HostKey, test_support::ED25519_BLOB};

    fn endpoint() -> Endpoint {
        Endpoint {
            host: "web01.example".to_string(),
            port: 2222,
            host_keys: vec![HostKey {
                key_type: "ssh-ed25519",
                blob: ED25519_BLOB.to_string(),
            }],
        }
    }

    fn request<'a>(endpoint: &'a Endpoint, login: Login<'a>) -> SshRequest<'a> {
        SshRequest {
            endpoint,
            user: "svc-rotate",
            login,
            command: "sudo -n chpasswd",
            stdin: b"jane:never-in-argv\n",
            timeout: Duration::from_secs(5),
        }
    }

    fn option_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
        let prefix = format!("{name}=");
        args.iter().find_map(|a| a.strip_prefix(&prefix))
    }

    #[test]
    fn args_pin_the_host_and_ignore_ambient_configuration() {
        let endpoint = endpoint();
        let args = ssh_args(
            &request(&endpoint, Login::Password("sentinel-pw")),
            Path::new("/work/known_hosts"),
        );

        assert_eq!(&args[..3], ["-F", "/dev/null", "-T"]);
        assert_eq!(option_value(&args, "StrictHostKeyChecking"), Some("yes"));
        assert_eq!(
            option_value(&args, "UserKnownHostsFile"),
            Some("/work/known_hosts")
        );
        assert_eq!(
            option_value(&args, "GlobalKnownHostsFile"),
            Some("/dev/null")
        );
        assert_eq!(
            option_value(&args, "HostKeyAlgorithms"),
            Some("ssh-ed25519")
        );
        assert_eq!(option_value(&args, "UpdateHostKeys"), Some("no"));
        assert_eq!(option_value(&args, "ForwardAgent"), Some("no"));
        assert_eq!(option_value(&args, "IdentityAgent"), Some("none"));
        assert_eq!(option_value(&args, "ProxyCommand"), Some("none"));
        assert_eq!(option_value(&args, "LogLevel"), Some("INFO"));
        let tail: Vec<_> = args
            .iter()
            .rev()
            .take(7)
            .rev()
            .map(String::as_str)
            .collect();
        assert_eq!(
            tail,
            [
                "-p",
                "2222",
                "-l",
                "svc-rotate",
                "--",
                "web01.example",
                "sudo -n chpasswd"
            ]
        );
    }

    #[test]
    fn args_carry_no_secret() {
        let endpoint = endpoint();
        let args = ssh_args(
            &request(&endpoint, Login::Password("sentinel-pw")),
            Path::new("/work/known_hosts"),
        );
        let joined = args.join(" ");
        assert!(!joined.contains("sentinel-pw"), "{joined}");
        assert!(!joined.contains("never-in-argv"), "{joined}");
    }

    #[test]
    fn password_login_offers_only_the_password() {
        let endpoint = endpoint();
        let args = ssh_args(&request(&endpoint, Login::Password("p")), Path::new("/k"));
        assert_eq!(
            option_value(&args, "PreferredAuthentications"),
            Some("password")
        );
        assert_eq!(option_value(&args, "PubkeyAuthentication"), Some("no"));
        assert_eq!(option_value(&args, "BatchMode"), Some("no"));
        assert!(!args.contains(&"-i".to_string()));
    }

    #[test]
    fn key_login_offers_only_the_named_key() {
        let endpoint = endpoint();
        let args = ssh_args(
            &request(&endpoint, Login::KeyFile("/keys/id".into())),
            Path::new("/k"),
        );
        assert_eq!(
            option_value(&args, "PreferredAuthentications"),
            Some("publickey")
        );
        assert_eq!(option_value(&args, "PasswordAuthentication"), Some("no"));
        assert_eq!(option_value(&args, "IdentitiesOnly"), Some("yes"));
        assert_eq!(option_value(&args, "BatchMode"), Some("yes"));
        let at = args.iter().position(|a| a == "-i").unwrap();
        assert_eq!(args[at + 1], "/keys/id");
    }

    #[cfg(unix)]
    mod process {
        use std::os::unix::fs::PermissionsExt as _;

        use super::*;

        /// A stand-in `ssh` that records its argv, environment and stdin, then exits as told.
        fn fake_ssh(dir: &Path, exit: i32, stderr: &str) -> std::path::PathBuf {
            let script = dir.join("ssh");
            let body = format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$@\" > '{dir}/argv'\n\
                 env > '{dir}/env'\n\
                 cat > '{dir}/stdin'\n\
                 \"$SSH_ASKPASS\" 'Password: ' > '{dir}/asked' 2>/dev/null\n\
                 printf '%s' '{stderr}' >&2\n\
                 exit {exit}\n",
                dir = dir.display()
            );
            std::fs::write(&script, body).unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            script
        }

        #[tokio::test]
        async fn secrets_travel_by_stdin_and_askpass_only() {
            let dir = tempfile::tempdir().unwrap();
            let runner = ProcessSshRunner::with_program(fake_ssh(dir.path(), 0, ""));
            let endpoint = endpoint();

            let out = runner
                .run(request(&endpoint, Login::Password("sentinel-pw")))
                .await
                .unwrap();

            assert_eq!(out.exit, SshExit::Code(0));
            let read = |name: &str| std::fs::read_to_string(dir.path().join(name)).unwrap();
            assert_eq!(read("stdin"), "jane:never-in-argv\n");
            assert_eq!(read("asked"), "sentinel-pw\n");
            assert!(!read("argv").contains("sentinel-pw"));
            let env = read("env");
            assert!(env.contains("SSH_ASKPASS_REQUIRE=force"));
            assert!(!env.contains("SSH_AUTH_SOCK"));
        }

        #[tokio::test]
        async fn key_login_sets_no_secret_variable() {
            let dir = tempfile::tempdir().unwrap();
            let runner = ProcessSshRunner::with_program(fake_ssh(dir.path(), 0, ""));
            let endpoint = endpoint();

            runner
                .run(request(&endpoint, Login::KeyFile("/keys/id".into())))
                .await
                .unwrap();

            let env = std::fs::read_to_string(dir.path().join("env")).unwrap();
            assert!(!env.contains(SECRET_VAR));
            assert!(!env.contains("SSH_ASKPASS"));
        }

        #[tokio::test]
        async fn exit_code_and_stderr_are_reported() {
            let dir = tempfile::tempdir().unwrap();
            let runner = ProcessSshRunner::with_program(fake_ssh(
                dir.path(),
                255,
                "Permission denied (publickey).",
            ));
            let endpoint = endpoint();

            let out = runner
                .run(request(&endpoint, Login::KeyFile("/keys/id".into())))
                .await
                .unwrap();

            assert_eq!(out.exit, SshExit::Code(255));
            assert_eq!(out.stderr, "Permission denied (publickey).");
        }

        #[tokio::test]
        async fn stderr_is_capped_without_stalling_the_client() {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("ssh");
            std::fs::write(
                &script,
                "#!/bin/sh\ncat >/dev/null\nhead -c 300000 /dev/zero | tr '\\0' x >&2\nexit 255\n",
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let runner = ProcessSshRunner::with_program(script);
            let endpoint = endpoint();

            let out = runner
                .run(request(&endpoint, Login::KeyFile("/keys/id".into())))
                .await
                .unwrap();

            assert_eq!(out.exit, SshExit::Code(255));
            assert_eq!(out.stderr.len(), STDERR_LIMIT);
        }

        #[tokio::test]
        async fn the_end_of_a_long_stderr_is_kept() {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("ssh");
            std::fs::write(
                &script,
                "#!/bin/sh\ncat >/dev/null\nhead -c 100000 /dev/zero | tr '\\0' x >&2\n\
                 printf '\\nConnection closed by 10.0.0.1 port 22\\n' >&2\nexit 255\n",
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let runner = ProcessSshRunner::with_program(script);
            let endpoint = endpoint();

            let out = runner
                .run(request(&endpoint, Login::KeyFile("/keys/id".into())))
                .await
                .unwrap();

            assert_eq!(out.stderr.len(), STDERR_LIMIT);
            assert!(
                out.stderr
                    .ends_with("Connection closed by 10.0.0.1 port 22\n")
            );
        }

        #[tokio::test]
        async fn a_client_that_outlives_the_timeout_is_reported_as_such() {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("ssh");
            std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let runner = ProcessSshRunner::with_program(script);
            let endpoint = endpoint();
            let mut req = request(&endpoint, Login::KeyFile("/keys/id".into()));
            req.timeout = Duration::from_millis(200);

            let err = runner.run(req).await.err().unwrap();
            assert!(matches!(err, SshInvokeError::Timeout));
        }

        #[tokio::test]
        async fn an_askpass_helper_that_cannot_run_is_reported_before_connecting() {
            let dir = tempfile::tempdir().unwrap();
            let helper = dir.path().join("askpass");
            std::fs::write(&helper, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o600)).unwrap();

            let err = probe_executable(&helper).await.unwrap_err();
            assert!(matches!(err, SshInvokeError::AskpassNotExecutable(_)));

            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
            probe_executable(&helper).await.unwrap();
        }

        #[tokio::test]
        async fn a_missing_client_is_unavailable() {
            let runner = ProcessSshRunner::with_program("/nonexistent/ssh");
            let endpoint = endpoint();
            let err = runner
                .run(request(&endpoint, Login::KeyFile("/keys/id".into())))
                .await
                .err()
                .unwrap();
            assert!(matches!(err, SshInvokeError::Unavailable(_)));
        }
    }
}
