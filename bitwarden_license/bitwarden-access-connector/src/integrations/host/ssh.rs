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
    /// The client is older than OpenSSH 8.4, which ignores `SSH_ASKPASS_REQUIRE`, or its version
    /// could not be read.
    #[error("ssh client is not OpenSSH 8.4 or newer")]
    UnsupportedClient,
    /// The temporary directory can be renamed or replaced by other local users.
    #[cfg(unix)]
    #[error("temporary directory is writable by other users without the sticky bit")]
    UnsafeTempDir,
    /// The password cannot be handed to `ssh` unchanged through askpass.
    #[error("password cannot be passed through ssh askpass")]
    UnusablePassword,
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
    /// Whether to require OpenSSH 8.4 or newer, checked once per runner.
    check_version: bool,
    version_ok: tokio::sync::OnceCell<bool>,
}

/// Where the client is looked up. The connector's inherited `PATH` is never consulted, so a
/// planted `ssh` in a writable or relative `PATH` entry can't receive the secrets.
const SSH_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"];

/// The `PATH` the client itself gets. It needs none of it: the askpass helper only uses shell
/// builtins.
const CHILD_PATH: &str = "/usr/bin:/bin";

/// The longest password askpass can return: `ssh` reads the reply into a 1024-byte buffer.
pub(super) const MAX_ASKPASS_BYTES: usize = 1023;

fn resolve_ssh() -> std::path::PathBuf {
    SSH_DIRS
        .iter()
        .map(|dir| Path::new(dir).join("ssh"))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| Path::new(SSH_DIRS[0]).join("ssh"))
}

impl ProcessSshRunner {
    pub(super) fn new() -> Self {
        Self {
            program: resolve_ssh().into_os_string(),
            check_version: true,
            version_ok: tokio::sync::OnceCell::new(),
        }
    }

    /// Uses `program` as given, without the version check.
    #[cfg(test)]
    pub(super) fn with_program(program: impl Into<std::ffi::OsString>) -> Self {
        Self {
            program: program.into(),
            check_version: false,
            version_ok: tokio::sync::OnceCell::new(),
        }
    }

    async fn ensure_supported(&self) -> Result<(), SshInvokeError> {
        if !self.check_version {
            return Ok(());
        }
        let ok = *self
            .version_ok
            .get_or_try_init(|| async {
                let out = Command::new(&self.program)
                    .arg("-V")
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .output();
                let out = time::timeout(Duration::from_secs(10), out)
                    .await
                    .map_err(|_| SshInvokeError::Timeout)?
                    .map_err(SshInvokeError::Unavailable)?;
                Ok::<_, SshInvokeError>(version_supported(&String::from_utf8_lossy(&out.stderr)))
            })
            .await?;
        if ok {
            Ok(())
        } else {
            Err(SshInvokeError::UnsupportedClient)
        }
    }
}

/// Whether `ssh -V` output names OpenSSH 8.4 or newer, which is the first to honour
/// `SSH_ASKPASS_REQUIRE`.
fn version_supported(output: &str) -> bool {
    let Some(rest) = output.trim_start().strip_prefix("OpenSSH_") else {
        return false;
    };
    let mut parts = rest.split(|c: char| !c.is_ascii_digit());
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    (major, minor) >= (8, 4)
}

/// A password `ssh` reads back from askpass unchanged: one line that fits its reply buffer.
pub(super) fn askpass_safe(password: &str) -> bool {
    password.len() <= MAX_ASKPASS_BYTES && !password.contains(['\n', '\r', '\0'])
}

/// Refuses a directory other users could rename or replace before `ssh` runs the helper in it.
#[cfg(unix)]
fn check_temp_dir(dir: &Path) -> Result<(), SshInvokeError> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = std::fs::metadata(dir)
        .map_err(SshInvokeError::Unavailable)?
        .permissions()
        .mode();
    if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        return Err(SshInvokeError::UnsafeTempDir);
    }
    Ok(())
}

#[async_trait]
impl SshRunner for ProcessSshRunner {
    async fn run(&self, request: SshRequest<'_>) -> Result<SshOutput, SshInvokeError> {
        if let Login::Password(password) = request.login
            && !askpass_safe(password)
        {
            return Err(SshInvokeError::UnusablePassword);
        }
        self.ensure_supported().await?;
        #[cfg(unix)]
        check_temp_dir(&std::env::temp_dir())?;

        // Holds the pinned `known_hosts` and the askpass helper, and is removed on drop. The client
        // runs in it and names its files relatively: an absolute path in an option or `-i` is
        // split at spaces and has `%` and `${` expanded, which breaks the pin for some temporary
        // directories.
        let mut builder = tempfile::Builder::new();
        builder.prefix("bwac-ssh-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            builder.permissions(std::fs::Permissions::from_mode(0o700));
        }
        let workdir = builder.tempdir().map_err(SshInvokeError::Unavailable)?;
        std::fs::write(
            workdir.path().join(KNOWN_HOSTS_FILE),
            request.endpoint.known_hosts(),
        )
        .map_err(SshInvokeError::Unavailable)?;
        #[cfg(unix)]
        if let Login::KeyFile(path) = &request.login {
            std::os::unix::fs::symlink(path, workdir.path().join(IDENTITY_FILE))
                .map_err(SshInvokeError::Unavailable)?;
        }
        // Without the link the key's own path would reach the client's option parsing, which
        // splits it at spaces and expands `%` and `${`. Refuse rather than pin the wrong key.
        #[cfg(not(unix))]
        if matches!(request.login, Login::KeyFile(_)) {
            return Err(SshInvokeError::Unavailable(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "key file logins need a Unix host",
            )));
        }

        let mut command = Command::new(&self.program);
        command
            .args(ssh_args(&request))
            .current_dir(workdir.path())
            .env_clear()
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("PATH", CHILD_PATH);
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
        let mut stderr_pipe = child.stderr.take();
        let stdin_payload = request.stdin;
        let run = async {
            // Written and read at once: a client that fills its stderr before reading all of stdin
            // would otherwise stall both sides.
            let write = async {
                if let Some(mut pipe) = stdin.take() {
                    // A client that already exited closes the pipe; its exit status says why.
                    let _ = pipe.write_all(stdin_payload).await;
                    let _ = pipe.shutdown().await;
                }
            };
            // All of it is read so the client never blocks on a full pipe, but only the tail is
            // kept.
            let read = async {
                let mut stderr = Vec::new();
                if let Some(pipe) = stderr_pipe.as_mut() {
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
                Ok::<_, std::io::Error>(stderr)
            };
            let ((), stderr) = tokio::join!(write, read);
            let stderr = stderr?;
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

/// The `known_hosts` file name inside the work directory the client runs in.
const KNOWN_HOSTS_FILE: &str = "known_hosts";

/// The private key, linked into the work directory so its own path never reaches the client's
/// option parsing.
#[cfg(unix)]
const IDENTITY_FILE: &str = "identity";

#[cfg(unix)]
fn identity_arg(_path: &Path) -> String {
    IDENTITY_FILE.to_string()
}

#[cfg(not(unix))]
fn identity_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The complete argument list. Nothing from the host's or the user's SSH configuration applies,
/// and nothing secret appears in it.
fn ssh_args(request: &SshRequest<'_>) -> Vec<String> {
    let endpoint = request.endpoint;
    let mut args: Vec<String> = vec!["-F".into(), "/dev/null".into(), "-T".into()];

    let mut option = |name: &str, value: &str| {
        args.push("-o".into());
        args.push(format!("{name}={value}"));
    };
    option("StrictHostKeyChecking", "yes");
    option("UserKnownHostsFile", KNOWN_HOSTS_FILE);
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
        args.push(identity_arg(path));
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
            timeout: Duration::from_secs(60),
        }
    }

    fn option_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
        let prefix = format!("{name}=");
        args.iter().find_map(|a| a.strip_prefix(&prefix))
    }

    #[test]
    fn args_pin_the_host_and_ignore_ambient_configuration() {
        let endpoint = endpoint();
        let args = ssh_args(&request(&endpoint, Login::Password("sentinel-pw")));

        assert_eq!(&args[..3], ["-F", "/dev/null", "-T"]);
        assert_eq!(option_value(&args, "StrictHostKeyChecking"), Some("yes"));
        assert_eq!(
            option_value(&args, "UserKnownHostsFile"),
            Some("known_hosts")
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
        let args = ssh_args(&request(&endpoint, Login::Password("sentinel-pw")));
        let joined = args.join(" ");
        assert!(!joined.contains("sentinel-pw"), "{joined}");
        assert!(!joined.contains("never-in-argv"), "{joined}");
    }

    #[test]
    fn password_login_offers_only_the_password() {
        let endpoint = endpoint();
        let args = ssh_args(&request(&endpoint, Login::Password("p")));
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
        let args = ssh_args(&request(&endpoint, Login::KeyFile("/keys/id".into())));
        assert_eq!(
            option_value(&args, "PreferredAuthentications"),
            Some("publickey")
        );
        assert_eq!(option_value(&args, "PasswordAuthentication"), Some("no"));
        assert_eq!(option_value(&args, "IdentitiesOnly"), Some("yes"));
        assert_eq!(option_value(&args, "BatchMode"), Some("yes"));
        let at = args.iter().position(|a| a == "-i").unwrap();
        assert_eq!(args[at + 1], identity_arg(Path::new("/keys/id")));
    }

    // A key file is only supported where it can be linked into the work directory, so its path
    // never reaches an option. Other platforms refuse a key file login instead.
    #[cfg(unix)]
    #[test]
    fn no_path_reaches_an_option_and_gssapi_is_not_named() {
        let endpoint = endpoint();
        let args = ssh_args(&request(
            &endpoint,
            Login::KeyFile("/k %p/${X} y/id".into()),
        ));
        let joined = args.join(" ");
        assert!(
            !joined.contains("%p") && !joined.contains("${X}"),
            "{joined}"
        );
        assert!(!joined.to_lowercase().contains("gssapi"), "{joined}");
    }

    #[test]
    fn only_openssh_8_4_or_newer_is_supported() {
        for ok in [
            "OpenSSH_8.4p1 Debian-5, OpenSSL 1.1.1",
            "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13",
            "OpenSSH_10.0p2, OpenSSL 3.5.0",
            "OpenSSH_8.10p1",
        ] {
            assert!(version_supported(ok), "{ok}");
        }
        for bad in [
            "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11, OpenSSL 1.1.1f",
            "OpenSSH_7.9p1",
            "OpenSSH_8.3",
            "Dropbear v2022.83",
            "",
        ] {
            assert!(!version_supported(bad), "{bad}");
        }
    }

    #[test]
    fn askpass_refuses_passwords_it_would_change() {
        assert!(askpass_safe(&"a".repeat(MAX_ASKPASS_BYTES)));
        assert!(!askpass_safe(&"a".repeat(MAX_ASKPASS_BYTES + 1)));
        assert!(!askpass_safe("first\nsecond"));
        assert!(!askpass_safe("first\rsecond"));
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
        async fn the_work_directory_is_private_whatever_the_umask() {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("ssh");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\ncat >/dev/null\nls -ld . | cut -c1-10 > '{}/mode'\n",
                    dir.path().display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let runner = ProcessSshRunner::with_program(script);
            let endpoint = endpoint();
            let mut req = request(&endpoint, Login::KeyFile("/keys/id".into()));
            req.stdin = b"";

            // The mask is process-wide, so it is held for the one run only.
            let previous = unsafe { libc::umask(0) };
            let out = runner.run(req).await;
            unsafe { libc::umask(previous) };
            out.unwrap();

            let mode = std::fs::read_to_string(dir.path().join("mode")).unwrap();
            assert_eq!(mode.trim(), "drwx------");
        }

        #[tokio::test]
        async fn paths_with_spaces_and_expansion_tokens_never_reach_the_client() {
            let dir = tempfile::tempdir().unwrap();
            let keys = dir.path().join("k %p ${X}");
            std::fs::create_dir(&keys).unwrap();
            let key = keys.join("id");
            std::fs::write(&key, "k").unwrap();
            let runner = ProcessSshRunner::with_program(fake_ssh(dir.path(), 0, ""));
            let endpoint = endpoint();

            runner
                .run(request(&endpoint, Login::KeyFile(key.clone())))
                .await
                .unwrap();

            let argv = std::fs::read_to_string(dir.path().join("argv")).unwrap();
            assert!(argv.lines().any(|l| l == "UserKnownHostsFile=known_hosts"));
            assert!(!argv.contains("%p") && !argv.contains("${X}"), "{argv}");
        }

        #[tokio::test]
        async fn a_client_that_fills_stderr_before_reading_stdin_does_not_stall() {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("ssh");
            std::fs::write(
                &script,
                "#!/bin/sh\nhead -c 1048576 /dev/zero | tr '\\0' x >&2\ncat >/dev/null\nexit 255\n",
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let runner = ProcessSshRunner::with_program(script);
            let endpoint = endpoint();
            let mut req = request(&endpoint, Login::KeyFile("/keys/id".into()));
            let payload = vec![b'y'; 1024 * 1024];
            req.stdin = &payload;
            req.timeout = Duration::from_secs(20);

            let out = runner.run(req).await.unwrap();

            assert_eq!(out.exit, SshExit::Code(255));
            assert_eq!(out.stderr.len(), STDERR_LIMIT);
        }

        #[tokio::test]
        async fn passwords_askpass_would_alter_are_refused_before_spawning() {
            let dir = tempfile::tempdir().unwrap();
            let runner = ProcessSshRunner::with_program(fake_ssh(dir.path(), 0, ""));
            let endpoint = endpoint();
            for password in ["a\nb".to_string(), "x".repeat(MAX_ASKPASS_BYTES + 1)] {
                let err = runner
                    .run(request(&endpoint, Login::Password(&password)))
                    .await
                    .err()
                    .unwrap();
                assert!(matches!(err, SshInvokeError::UnusablePassword));
            }
            assert!(!dir.path().join("argv").exists());
        }

        #[tokio::test]
        async fn an_old_client_is_refused_before_any_secret_is_sent() {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("ssh");
            std::fs::write(
                &script,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = -V ]; then echo 'OpenSSH_8.2p1 Ubuntu' >&2; exit 0; fi\n\
                     touch '{}/connected'\n",
                    dir.path().display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let runner = ProcessSshRunner {
                check_version: true,
                ..ProcessSshRunner::with_program(script)
            };
            let endpoint = endpoint();

            let err = runner
                .run(request(&endpoint, Login::Password("pw")))
                .await
                .err()
                .unwrap();

            assert!(matches!(err, SshInvokeError::UnsupportedClient));
            assert!(!dir.path().join("connected").exists());
        }

        #[tokio::test]
        async fn a_supported_client_passes_the_check() {
            let dir = tempfile::tempdir().unwrap();
            let script = dir.path().join("ssh");
            std::fs::write(
                &script,
                "#!/bin/sh\nif [ \"$1\" = -V ]; then echo 'OpenSSH_9.6p1' >&2; exit 0; fi\ncat >/dev/null\n",
            )
            .unwrap();
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
            let runner = ProcessSshRunner {
                check_version: true,
                ..ProcessSshRunner::with_program(script)
            };
            let endpoint = endpoint();
            let out = runner
                .run(request(&endpoint, Login::KeyFile("/keys/id".into())))
                .await
                .unwrap();
            assert_eq!(out.exit, SshExit::Code(0));
        }

        #[test]
        fn a_shared_temp_dir_without_the_sticky_bit_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            let set = |mode| {
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap()
            };
            set(0o777);
            assert!(matches!(
                check_temp_dir(dir.path()),
                Err(SshInvokeError::UnsafeTempDir)
            ));
            set(0o1777);
            check_temp_dir(dir.path()).unwrap();
            set(0o700);
            check_temp_dir(dir.path()).unwrap();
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
