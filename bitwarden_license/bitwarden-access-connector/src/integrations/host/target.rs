//! The host a rotation reaches and how the connector logs in to it, resolved and validated from
//! the target's credentials before anything connects.

use std::path::PathBuf;

use bitwarden_encoding::B64;
use bitwarden_pam::RotationFailureCode;
use bitwarden_sensitive_value::ExposeSensitive as _;

use crate::{
    error::{Retry, SafeDetail},
    integrations::{IntegrationError, TargetEffect},
    resolver::{
        ResolvedCredentials,
        env::{
            HOST_OS_SUFFIX, SSH_HOST_KEY_SUFFIX, SSH_HOST_SUFFIX, SSH_PASSWORD_COMMAND_SUFFIX,
            SSH_PASSWORD_SUFFIX, SSH_PRIVATE_KEY_FILE_SUFFIX, SSH_USER_SUFFIX,
        },
    },
};

const DEFAULT_PORT: u16 = 22;

/// Key types a pin may name, each with the signature algorithms the client must accept for it.
const HOST_KEY_TYPES: &[(&str, &str)] = &[
    ("ssh-ed25519", "ssh-ed25519"),
    ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"),
    ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384"),
    ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521"),
    // An `ssh-rsa` key is used with the SHA-2 signatures; the SHA-1 one is disabled by default.
    ("ssh-rsa", "rsa-sha2-512,rsa-sha2-256"),
];

/// The operating system family of the host, which picks the transport and commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostOs {
    Unix,
    Windows,
}

impl HostOs {
    /// `HOST_OS` is optional and defaults to Unix.
    pub(super) fn resolve(creds: &ResolvedCredentials) -> Result<Self, IntegrationError> {
        let Some(value) = creds.get(HOST_OS_SUFFIX) else {
            return Ok(Self::Unix);
        };
        match value.expose().trim().to_ascii_lowercase().as_str() {
            "linux" | "unix" => Ok(Self::Unix),
            "windows" => Ok(Self::Windows),
            _ => Err(unresolved(HOST_OS_SUFFIX)),
        }
    }
}

/// A host key the connector accepts, as a `known_hosts` key type and base64 blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HostKey {
    pub(super) key_type: &'static str,
    pub(super) blob: String,
}

pub(super) enum Login<'a> {
    /// A private key file, read by the `ssh` client itself.
    KeyFile(PathBuf),
    /// A password, handed to the `ssh` client through its askpass helper.
    Password(&'a str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) host_keys: Vec<HostKey>,
}

pub(super) struct HostCredentials<'a> {
    pub(super) endpoint: Endpoint,
    pub(super) admin_user: &'a str,
    pub(super) admin_login: Login<'a>,
    /// The command that resets the password in place of `chpasswd`, when one is configured.
    pub(super) password_command: Option<&'a str>,
}

impl<'a> HostCredentials<'a> {
    pub(super) fn resolve(creds: &'a ResolvedCredentials) -> Result<Self, IntegrationError> {
        let admin_user = required(creds, SSH_USER_SUFFIX)?;
        if !is_account_name(admin_user) {
            return Err(unresolved(SSH_USER_SUFFIX));
        }

        // An empty value is an unset one, so it can't hide a password that is set.
        let key_file =
            optional(creds, SSH_PRIVATE_KEY_FILE_SUFFIX).filter(|p| !p.trim().is_empty());
        let admin_login = if let Some(path) = key_file {
            // The client runs in its own work directory, where a relative path would not resolve.
            let path =
                std::path::absolute(path).map_err(|_| unresolved(SSH_PRIVATE_KEY_FILE_SUFFIX))?;
            // `ssh` reports a key it can't read as a refused login, which would blame the host.
            if !path.is_file() || std::fs::File::open(&path).is_err() {
                return Err(unresolved(SSH_PRIVATE_KEY_FILE_SUFFIX));
            }
            Login::KeyFile(path)
        } else if let Some(password) =
            optional(creds, SSH_PASSWORD_SUFFIX).filter(|p| !p.is_empty())
        {
            // `ssh` takes one line from askpass, so a multi-line password would log in as another.
            if password.contains(['\n', '\r', '\0']) {
                return Err(unresolved(SSH_PASSWORD_SUFFIX));
            }
            Login::Password(password)
        } else {
            return Err(unresolved(SSH_PRIVATE_KEY_FILE_SUFFIX));
        };

        // An empty value is an unset one, like the key file.
        let password_command =
            optional(creds, SSH_PASSWORD_COMMAND_SUFFIX).filter(|c| !c.trim().is_empty());
        if let Some(command) = password_command
            && !is_command_path(command)
        {
            return Err(unresolved(SSH_PASSWORD_COMMAND_SUFFIX));
        }

        Ok(Self {
            endpoint: Endpoint::resolve(creds)?,
            admin_user,
            admin_login,
            password_command,
        })
    }
}

impl Endpoint {
    /// Resolves the endpoint alone, which `verify` needs without any administrator login.
    pub(super) fn resolve(creds: &ResolvedCredentials) -> Result<Self, IntegrationError> {
        let (host, port) = parse_host(required(creds, SSH_HOST_SUFFIX)?)
            .ok_or_else(|| unresolved("MalformedSshHost"))?;
        let host_keys = parse_host_keys(required(creds, SSH_HOST_KEY_SUFFIX)?)
            .ok_or_else(|| unresolved("MalformedSshHostKey"))?;
        Ok(Self {
            host,
            port,
            host_keys,
        })
    }

    /// The `known_hosts` file that pins this host, and nothing else.
    pub(super) fn known_hosts(&self) -> String {
        let pattern = if self.port == DEFAULT_PORT {
            self.host.clone()
        } else {
            format!("[{}]:{}", self.host, self.port)
        };
        self.host_keys
            .iter()
            .map(|key| format!("{pattern} {} {}\n", key.key_type, key.blob))
            .collect()
    }

    /// The `HostKeyAlgorithms` value that restricts the handshake to the pinned key types.
    pub(super) fn host_key_algorithms(&self) -> String {
        let mut algorithms: Vec<&str> = Vec::new();
        for key in &self.host_keys {
            if let Some((_, accepted)) = HOST_KEY_TYPES.iter().find(|(t, _)| *t == key.key_type) {
                for algorithm in accepted.split(',') {
                    if !algorithms.contains(&algorithm) {
                        algorithms.push(algorithm);
                    }
                }
            }
        }
        algorithms.join(",")
    }
}

/// Whether `name` is safe to use as a Unix account name and to interpolate into a remote command:
/// a portable name, which never starts with `-` and holds no shell or `chpasswd` metacharacters.
/// An all-digit name is refused: `id`, `pkill` and `loginctl` read it as a uid, so `0` would name
/// root whatever the account is called.
pub(super) fn is_account_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= 32
        && !name.bytes().all(|b| b.is_ascii_digit())
        && (first.is_ascii_alphanumeric() || first == '_')
        && name
            .strip_suffix('$')
            .unwrap_or(name)
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Whether `path` can name the password-change command: an absolute path without control
/// characters, so it is one `sudo` argument whatever it holds once quoted. Arguments are refused;
/// the wrapper gets the account name only.
pub(super) fn is_command_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 1024 && !path.chars().any(char::is_control)
}

/// A password `chpasswd` can take on one line.
pub(super) fn is_line_safe(password: &str) -> bool {
    !password.is_empty() && !password.contains(['\n', '\r', '\0'])
}

fn parse_host(value: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after {
            "" => DEFAULT_PORT,
            _ => parse_port(after.strip_prefix(':')?)?,
        };
        (host, port)
    } else if value.matches(':').count() > 1 {
        // A bare IPv6 address has no port.
        (value, DEFAULT_PORT)
    } else if let Some((host, port)) = value.split_once(':') {
        (host, parse_port(port)?)
    } else {
        (value, DEFAULT_PORT)
    };
    let valid = if host.contains(':') {
        host.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        is_dns_name(host)
    };
    valid.then(|| (host.to_ascii_lowercase(), port))
}

/// A decimal port without a sign or leading zeros, which `ssh` and the pin must agree on.
fn parse_port(value: &str) -> Option<u16> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// A host name or IPv4 address: dot-separated labels of at most 63 characters, 253 in all, none of
/// which starts with `-`, so the name can't be read as a client option.
fn is_dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
}

/// Parses `known_hosts`-style `<type> <base64>` entries, one per line or separated by `;`. A
/// leading host pattern, marker or option is refused, so the pin can only name this host.
fn parse_host_keys(value: &str) -> Option<Vec<HostKey>> {
    let keys = value
        .split(['\n', ';'])
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(parse_host_key)
        .collect::<Option<Vec<_>>>()?;
    (!keys.is_empty()).then_some(keys)
}

fn parse_host_key(line: &str) -> Option<HostKey> {
    let mut parts = line.split_whitespace();
    let key_type = parts.next()?;
    let blob = parts.next()?;
    let (key_type, _) = HOST_KEY_TYPES.iter().find(|(t, _)| *t == key_type)?;
    let decoded = B64::try_from(blob).ok()?;
    // The blob opens with its own length-prefixed key type, which must agree with the label.
    let bytes = decoded.as_bytes();
    let len = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    (bytes.get(4..4_usize.checked_add(len)?)? == key_type.as_bytes()).then(|| HostKey {
        key_type,
        blob: blob.to_string(),
    })
}

fn optional<'a>(creds: &'a ResolvedCredentials, suffix: &'static str) -> Option<&'a str> {
    creds.get(suffix).map(|s| s.expose().as_ref() as &str)
}

fn required<'a>(
    creds: &'a ResolvedCredentials,
    suffix: &'static str,
) -> Result<&'a str, IntegrationError> {
    optional(creds, suffix).ok_or_else(|| unresolved(suffix))
}

fn unresolved(kind: &'static str) -> IntegrationError {
    IntegrationError::new(
        Retry::Permanent,
        TargetEffect::NotApplied,
        RotationFailureCode::CredentialsUnresolved,
        SafeDetail::from_kind(kind),
    )
}

#[cfg(test)]
pub(super) mod test_support {
    /// A valid `ssh-ed25519` public key blob, which no real host uses.
    pub(in crate::integrations::host) const ED25519_BLOB: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIODcO0E9nctMAEf50aqlzesofpwFtYzk8NdBIQvJvOZX";
}

#[cfg(test)]
mod tests {
    use super::{test_support::ED25519_BLOB, *};

    fn creds(pairs: &[(&str, &str)]) -> ResolvedCredentials {
        let mut creds = ResolvedCredentials::new();
        for (key, value) in pairs {
            creds.insert((*key).to_string(), (*value).to_string());
        }
        creds
    }

    fn key_line() -> String {
        format!("ssh-ed25519 {ED25519_BLOB}")
    }

    #[test]
    fn account_names_are_portable_and_never_an_option() {
        for good in [
            "root", "svc_app", "jane.doe", "a-b", "_x", "build$", "U1", "1e3", "0x0",
        ] {
            assert!(is_account_name(good), "{good}");
        }
        for bad in [
            "",
            "-rf",
            "a b",
            "a:b",
            "a;b",
            "a$b",
            "$",
            "a\nb",
            "a'b",
            "0",
            "1000",
            &"x".repeat(33),
        ] {
            assert!(!is_account_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn passwords_must_fit_on_one_line() {
        assert!(is_line_safe("p:ss word!"));
        assert!(!is_line_safe(""));
        assert!(!is_line_safe("a\nroot:b"));
        assert!(!is_line_safe("a\rb"));
    }

    #[test]
    fn host_parsing_covers_names_ports_and_ipv6() {
        assert_eq!(
            parse_host("Web01.example"),
            Some(("web01.example".into(), 22))
        );
        assert_eq!(parse_host("web01:2222"), Some(("web01".into(), 2222)));
        assert_eq!(parse_host("[::1]:2200"), Some(("::1".into(), 2200)));
        assert_eq!(parse_host("[::1]"), Some(("::1".into(), 22)));
        assert_eq!(parse_host("fe80::1"), Some(("fe80::1".into(), 22)));
        for bad in [
            "",
            ":::",
            "web01:22:x",
            "web01::22",
            "h:+22",
            "h:022",
            "h:",
            "[::1]:+22",
            ".h",
            "h..x",
            "h.",
            "-oProxyCommand=x",
            "a b",
            "h:0",
            "h:99999",
            "h:x",
            "[::1",
            "h;x",
        ] {
            assert_eq!(parse_host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn host_labels_and_total_length_are_bounded() {
        let label = "a".repeat(63);
        assert!(parse_host(&format!("{label}.example")).is_some());
        assert_eq!(parse_host(&format!("{}.example", "a".repeat(64))), None);
        assert_eq!(parse_host(&"a".repeat(300)), None);
        let long = [label.as_str(); 4].join(".");
        assert_eq!(parse_host(&long), None);
    }

    #[test]
    fn host_os_ignores_surrounding_whitespace() {
        for (value, os) in [
            (" windows ", HostOs::Windows),
            ("linux\n", HostOs::Unix),
            ("\tUnix", HostOs::Unix),
        ] {
            let c = creds(&[(HOST_OS_SUFFIX, value)]);
            assert_eq!(HostOs::resolve(&c).unwrap(), os, "{value:?}");
        }
        assert!(HostOs::resolve(&creds(&[(HOST_OS_SUFFIX, "win dows")])).is_err());
    }

    #[test]
    fn an_empty_key_file_does_not_hide_a_password() {
        for empty in ["", "  "] {
            let c = creds(&[
                (SSH_HOST_SUFFIX, "h"),
                (SSH_USER_SUFFIX, "admin"),
                (SSH_HOST_KEY_SUFFIX, &key_line()),
                (SSH_PRIVATE_KEY_FILE_SUFFIX, empty),
                (SSH_PASSWORD_SUFFIX, "hunter2"),
            ]);
            let resolved = HostCredentials::resolve(&c).unwrap();
            assert!(matches!(resolved.admin_login, Login::Password("hunter2")));
        }
    }

    #[test]
    fn an_admin_password_with_a_line_break_is_refused() {
        for password in ["first\nsecond", "a\rb"] {
            let c = creds(&[
                (SSH_HOST_SUFFIX, "h"),
                (SSH_USER_SUFFIX, "admin"),
                (SSH_HOST_KEY_SUFFIX, &key_line()),
                (SSH_PASSWORD_SUFFIX, password),
            ]);
            let err = HostCredentials::resolve(&c).err().unwrap();
            assert_eq!(err.detail.as_str(), "error kind: SSH_PASSWORD");
        }
    }

    #[test]
    fn an_empty_admin_password_is_an_unset_one() {
        let c = creds(&[
            (SSH_HOST_SUFFIX, "h"),
            (SSH_USER_SUFFIX, "admin"),
            (SSH_HOST_KEY_SUFFIX, &key_line()),
            (SSH_PASSWORD_SUFFIX, ""),
        ]);
        let err = HostCredentials::resolve(&c).err().unwrap();
        assert_eq!(err.detail.as_str(), "error kind: SSH_PRIVATE_KEY_FILE");
    }

    #[test]
    fn the_readme_config_example_pin_is_a_valid_key() {
        let readme = include_str!("../../../README.md");
        let line = readme
            .lines()
            .find(|l| l.starts_with("ssh_host_key") && l.contains('='))
            .expect("the host example in the README");
        let pin = line.split('"').nth(1).expect("a quoted pin");
        assert!(parse_host_keys(pin).is_some(), "{pin}");
    }

    #[test]
    fn the_env_template_lists_the_host_variables() {
        let template = include_str!("../../../bundle/templates/bwac.env.in");
        for suffix in [
            "SSH_HOST",
            "SSH_USER",
            "SSH_HOST_KEY",
            "SSH_PRIVATE_KEY_FILE",
            "SSH_PASSWORD",
            "SSH_PASSWORD_COMMAND",
        ] {
            assert!(template.contains(suffix), "{suffix}");
        }
    }

    #[test]
    fn host_key_must_agree_with_its_label() {
        assert!(parse_host_key(&key_line()).is_some());
        assert!(parse_host_key(&format!("ssh-ed25519 {ED25519_BLOB} comment")).is_some());
        assert!(
            parse_host_key(&format!("ecdsa-sha2-nistp256 {ED25519_BLOB}")).is_none(),
            "a mislabelled key must not become a pin"
        );
        assert!(parse_host_key("ssh-ed25519 not-base64!!").is_none());
        assert!(parse_host_key("ssh-dss AAAA").is_none());
        assert!(parse_host_key("@cert-authority * ssh-ed25519 AAAA").is_none());
        assert!(parse_host_key("other.example ssh-ed25519 AAAA").is_none());
    }

    #[test]
    fn known_hosts_pins_only_the_target() {
        let endpoint = Endpoint::resolve(&creds(&[
            (SSH_HOST_SUFFIX, "web01.example"),
            (SSH_HOST_KEY_SUFFIX, &key_line()),
        ]))
        .unwrap();
        assert_eq!(
            endpoint.known_hosts(),
            format!("web01.example ssh-ed25519 {ED25519_BLOB}\n")
        );

        let endpoint = Endpoint::resolve(&creds(&[
            (SSH_HOST_SUFFIX, "web01.example:2222"),
            (SSH_HOST_KEY_SUFFIX, &key_line()),
        ]))
        .unwrap();
        assert_eq!(
            endpoint.known_hosts(),
            format!("[web01.example]:2222 ssh-ed25519 {ED25519_BLOB}\n")
        );
        assert_eq!(endpoint.host_key_algorithms(), "ssh-ed25519");
    }

    #[test]
    fn several_pins_are_accepted() {
        let both = format!("{};{}", key_line(), key_line());
        let endpoint = Endpoint::resolve(&creds(&[
            (SSH_HOST_SUFFIX, "h"),
            (SSH_HOST_KEY_SUFFIX, &both),
        ]))
        .unwrap();
        assert_eq!(endpoint.host_keys.len(), 2);
    }

    #[test]
    fn host_os_defaults_to_unix_and_rejects_unknown_values() {
        assert_eq!(HostOs::resolve(&creds(&[])).unwrap(), HostOs::Unix);
        assert_eq!(
            HostOs::resolve(&creds(&[(HOST_OS_SUFFIX, "Linux")])).unwrap(),
            HostOs::Unix
        );
        assert_eq!(
            HostOs::resolve(&creds(&[(HOST_OS_SUFFIX, "windows")])).unwrap(),
            HostOs::Windows
        );
        let err = HostOs::resolve(&creds(&[(HOST_OS_SUFFIX, "plan9")]))
            .err()
            .unwrap();
        assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
        assert_eq!(err.detail.as_str(), "error kind: HOST_OS");
    }

    #[test]
    fn credentials_need_a_key_file_or_a_password() {
        let key = key_line();
        let base = [
            (SSH_HOST_SUFFIX, "h"),
            (SSH_USER_SUFFIX, "admin"),
            (SSH_HOST_KEY_SUFFIX, key.as_str()),
        ];
        assert!(HostCredentials::resolve(&creds(&base)).is_err());

        let mut with_password = base.to_vec();
        with_password.push((SSH_PASSWORD_SUFFIX, "hunter2"));
        let with_password = creds(&with_password);
        let resolved = HostCredentials::resolve(&with_password).unwrap();
        assert!(matches!(resolved.admin_login, Login::Password("hunter2")));

        let mut missing_file = base.to_vec();
        missing_file.push((SSH_PRIVATE_KEY_FILE_SUFFIX, "/nonexistent/key"));
        let missing_file = creds(&missing_file);
        let err = HostCredentials::resolve(&missing_file).err().unwrap();
        assert_eq!(err.detail.as_str(), "error kind: SSH_PRIVATE_KEY_FILE");
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_key_file_is_unresolved() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("id");
        std::fs::write(&key, "k").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&key).is_ok() {
            // Running as root, which reads any file.
            return;
        }
        let resolved_creds = creds(&[
            (SSH_HOST_SUFFIX, "h"),
            (SSH_USER_SUFFIX, "admin"),
            (SSH_HOST_KEY_SUFFIX, &key_line()),
            (SSH_PRIVATE_KEY_FILE_SUFFIX, key.to_str().unwrap()),
        ]);

        let err = HostCredentials::resolve(&resolved_creds).err().unwrap();

        assert_eq!(err.code, RotationFailureCode::CredentialsUnresolved);
        assert_eq!(err.detail.as_str(), "error kind: SSH_PRIVATE_KEY_FILE");
    }

    #[test]
    fn a_key_file_wins_over_a_password() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("id");
        std::fs::write(&key, "k").unwrap();
        let resolved_creds = creds(&[
            (SSH_HOST_SUFFIX, "h"),
            (SSH_USER_SUFFIX, "admin"),
            (SSH_HOST_KEY_SUFFIX, &key_line()),
            (SSH_PASSWORD_SUFFIX, "hunter2"),
            (SSH_PRIVATE_KEY_FILE_SUFFIX, key.to_str().unwrap()),
        ]);
        let resolved = HostCredentials::resolve(&resolved_creds).unwrap();
        assert!(matches!(resolved.admin_login, Login::KeyFile(_)));
    }

    #[test]
    fn a_relative_key_file_is_made_absolute() {
        // Tests run in the crate directory, so its manifest is a readable relative path.
        let resolved_creds = creds(&[
            (SSH_HOST_SUFFIX, "h"),
            (SSH_USER_SUFFIX, "admin"),
            (SSH_HOST_KEY_SUFFIX, &key_line()),
            (SSH_PRIVATE_KEY_FILE_SUFFIX, "Cargo.toml"),
        ]);

        let resolved = HostCredentials::resolve(&resolved_creds).unwrap();

        let Login::KeyFile(path) = resolved.admin_login else {
            panic!("expected a key file login");
        };
        assert!(path.is_absolute(), "{path:?}");
        assert!(path.is_file(), "{path:?}");
    }

    #[test]
    fn an_option_shaped_admin_user_is_refused() {
        let creds = creds(&[
            (SSH_HOST_SUFFIX, "h"),
            (SSH_USER_SUFFIX, "-oProxyCommand=x"),
            (SSH_HOST_KEY_SUFFIX, &key_line()),
            (SSH_PASSWORD_SUFFIX, "x"),
        ]);
        let err = HostCredentials::resolve(&creds).err().unwrap();
        assert_eq!(err.detail.as_str(), "error kind: SSH_USER");
    }
}
