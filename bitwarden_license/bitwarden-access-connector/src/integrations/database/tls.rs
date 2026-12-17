use std::{io::Read as _, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject as _},
};
use rustls_platform_verifier::Verifier;

use super::failure::Failure;

/// The largest CA file accepted. A bundle of trust anchors is a few tens of kilobytes.
const MAX_CA_BYTES: u64 = 1024 * 1024;

/// Verifies the server's certificate with the platform verifier, the same one the connector's
/// HTTPS uses, plus the PEM file's anchors if given, never the file alone. Failing to load the
/// file is fatal rather than a quiet fallback to platform trust.
pub(super) fn client_config(ca_certificate: Option<&str>) -> Result<ClientConfig, Failure> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = match ca_certificate {
        Some(path) => {
            let anchors = parse_anchors(&read_pem(path)?)?;
            Verifier::new_with_extra_roots(anchors, provider.clone())
        }
        None => Verifier::new(provider.clone()),
    }
    .map_err(|_| Failure::Config("TlsVerifierUnavailable"))?;
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| Failure::Config("TlsProviderUnavailable"))?
        // rustls gates any non-default verifier behind `dangerous()`. This one is the platform
        // verifier, so the OS (or webpki over system roots on Linux) still checks chain and host.
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth())
}

/// Reads the PEM file of extra trust anchors. The file is opened once and every check is made on
/// that handle, so the bytes that were checked are the bytes used. A FIFO or device is refused,
/// not read, and the file is limited in size. The error carries a fixed kind, never the path.
pub(super) fn read_pem(path: &str) -> Result<Vec<u8>, Failure> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Opening a FIFO that has no writer would otherwise wait for one forever.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, libc::O_NONBLOCK);
    let file = options
        .open(path)
        .map_err(|_| Failure::Config("CaCertificateUnreadable"))?;
    let metadata = file
        .metadata()
        .map_err(|_| Failure::Config("CaCertificateUnreadable"))?;
    if !metadata.is_file() {
        return Err(Failure::Config("CaCertificateNotRegularFile"));
    }
    if metadata.len() > MAX_CA_BYTES {
        return Err(Failure::Config("CaCertificateTooLarge"));
    }
    let mut pem = Vec::new();
    file.take(MAX_CA_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(|_| Failure::Config("CaCertificateUnreadable"))?;
    if pem.len() as u64 > MAX_CA_BYTES {
        return Err(Failure::Config("CaCertificateTooLarge"));
    }
    Ok(pem)
}

/// Checks the PEM for at least one usable trust anchor and returns them.
pub(super) fn parse_anchors(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, Failure> {
    let anchors: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| Failure::Config("CaCertificateInvalid"))?;
    if anchors.is_empty() {
        return Err(Failure::Config("CaCertificateEmpty"));
    }

    // Reject an unusable anchor here, as `CaCertificateInvalid`, not as a generic verifier error.
    let mut scratch = RootCertStore::empty();
    for anchor in &anchors {
        scratch
            .add(anchor.clone())
            .map_err(|_| Failure::Config("CaCertificateInvalid"))?;
    }
    Ok(anchors)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn write_temp(contents: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().expect("temp file");
        f.write_all(contents.as_bytes()).expect("write pem");
        f.flush().expect("flush");
        f
    }

    /// A self-signed certificate used only as a parseable trust anchor.
    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIDJTCCAg2gAwIBAgIUP9bWk+gm4n6VqzhqhQz9YDiwR/UwDQYJKoZIhvcNAQEL\n\
BQAwIjEgMB4GA1UEAwwXcm90YXRpb24tZGFlbW9uLXRlc3QtY2EwHhcNMjYwODMx\n\
MjIzODU5WhcNMzYwODI4MjIzODU5WjAiMSAwHgYDVQQDDBdyb3RhdGlvbi1kYWVt\n\
b24tdGVzdC1jYTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALCVyUmM\n\
86vormZ7E/vOxdZMvJOYVjp17OrAI1tPWq0PywOizZ1gJORWXjArJFT0PoG2OqmA\n\
hafaOoZTeZH0J4DwEjgGVn/rGVIa8f5a8qjfnJdDn23fnqa2Wd+9Tf1/LDeCUZil\n\
7jZ4NqtddZe+GOkkWJXB+55u7JhxPyX/AdfVK9idmGANXGuCOUZhTLSnz+p5SrLP\n\
WWDgQeAHTvFlWcpu8eff5Agj5cdhqyJiBcpaLzga0xiUifpdG4yEU/7H/909XKOQ\n\
/O0wiPwnObHwOVFALDppeHo9FtGmvK0OQArxgo40gaeWEvctURyXc6Lqu5u8eZXV\n\
MX5nIS+hPAYLZ50CAwEAAaNTMFEwHQYDVR0OBBYEFE7MLaoHaLKLcBeZsdAfGTk0\n\
0ToLMB8GA1UdIwQYMBaAFE7MLaoHaLKLcBeZsdAfGTk00ToLMA8GA1UdEwEB/wQF\n\
MAMBAf8wDQYJKoZIhvcNAQELBQADggEBAJyvTvcTCL6s3MPlhYHrcCAfc6/PcVro\n\
NvLM9fOUvmlqdlyXyvwZ/FOwGogLUSVVR+68wLQ4NFac4nhyeaApiFsKoHP+bA6X\n\
bsgmmsTYuH0fw43szFTlI+Lw2a8Ai9Nx8JTeyILL9FzCV6ranWW7YcQBEPTvpfB7\n\
vBWeCGTA+sHqgBbltU/5jsWYslt9YhOpxkoJHHxyt2JA8XYCpdSkfgFOsjReofHn\n\
SavmVaBabR7Vq3QVTfvp+/WO41z7hGKsGAZ2dVldkHeOjgu4oktTOeblDbnZogZ2\n\
D2kYx4ka5O/dEuqcrMf/qd6GW5H2PJcrdc4PtRJeIBDR0TgweD2xjJ0=\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn a_valid_ca_certificate_builds_a_client_config() {
        let f = write_temp(TEST_CA_PEM);
        assert!(client_config(f.path().to_str()).is_ok());
    }

    #[test]
    fn no_ca_certificate_builds_a_client_config() {
        assert!(client_config(None).is_ok());
    }

    #[test]
    fn missing_ca_certificate_file_is_fatal() {
        let err = client_config(Some("/nonexistent/ca.pem")).expect_err("must not fall back");
        assert_eq!(err, Failure::Config("CaCertificateUnreadable"));
    }

    #[test]
    fn a_pem_without_certificates_is_fatal() {
        let f = write_temp("not a certificate\n");
        let err = client_config(f.path().to_str()).expect_err("no anchors");
        assert_eq!(err, Failure::Config("CaCertificateEmpty"));
    }

    #[test]
    fn a_malformed_certificate_is_fatal() {
        let f = write_temp("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n");
        let err = client_config(f.path().to_str()).expect_err("bad anchor");
        assert_eq!(err, Failure::Config("CaCertificateInvalid"));
    }

    #[test]
    fn the_file_read_is_the_file_that_is_parsed() {
        let f = write_temp(TEST_CA_PEM);
        let pem = read_pem(f.path().to_str().unwrap()).unwrap();
        assert_eq!(pem, TEST_CA_PEM.as_bytes());
        assert_eq!(parse_anchors(&pem).unwrap().len(), 1);
    }

    #[test]
    fn an_oversized_ca_file_is_refused() {
        let f = write_temp(&"#".repeat(MAX_CA_BYTES as usize + 1));
        assert_eq!(
            read_pem(f.path().to_str().unwrap()),
            Err(Failure::Config("CaCertificateTooLarge"))
        );
    }

    #[test]
    fn a_directory_is_not_a_ca_file() {
        let dir = tempfile::tempdir().unwrap();
        // Windows refuses to open a directory as a file, so the open fails first there.
        let expected = if cfg!(windows) {
            "CaCertificateUnreadable"
        } else {
            "CaCertificateNotRegularFile"
        };
        assert_eq!(
            read_pem(dir.path().to_str().unwrap()),
            Err(Failure::Config(expected))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_device_that_never_ends_is_refused_not_read() {
        assert_eq!(
            read_pem("/dev/zero"),
            Err(Failure::Config("CaCertificateNotRegularFile"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_without_a_writer_is_refused_instead_of_blocking() {
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.pem");
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let (tx, rx) = std::sync::mpsc::channel();
        let path = path.to_str().unwrap().to_owned();
        std::thread::spawn(move || tx.send(read_pem(&path)));
        let outcome = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("read_pem blocked on a FIFO");
        assert_eq!(outcome, Err(Failure::Config("CaCertificateNotRegularFile")));
    }
}
