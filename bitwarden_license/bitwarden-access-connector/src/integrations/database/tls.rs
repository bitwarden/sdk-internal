use std::{path::Path, sync::Arc};

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject as _},
};
use rustls_platform_verifier::Verifier;

use super::failure::Failure;

/// Verifies the server's certificate with the platform verifier, the same one the connector's
/// HTTPS uses, plus the PEM file's anchors if given, never the file alone. Failing to load the
/// file is fatal rather than a quiet fallback to platform trust.
pub(super) fn client_config(ca_certificate: Option<&str>) -> Result<ClientConfig, Failure> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = match ca_certificate {
        Some(path) => Verifier::new_with_extra_roots(read_anchors(path)?, provider.clone()),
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

/// Reads and checks the PEM file of extra trust anchors. The error carries a fixed kind, never
/// the path.
pub(super) fn read_anchors(path: &str) -> Result<Vec<CertificateDer<'static>>, Failure> {
    let anchors: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(Path::new(path))
        .map_err(|_| Failure::Config("CaCertificateUnreadable"))?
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
}
