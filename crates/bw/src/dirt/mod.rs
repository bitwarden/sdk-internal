use bitwarden_pm::PasswordManagerClient;
use bitwarden_vault::{
    CipherId, CipherLoginDetails, CipherRiskOptions, CipherView, ExposedPasswordResult,
    GetCipherError,
};
use clap::Args;
use color_eyre::eyre::{Result, eyre};

use crate::{
    client_state::{BwCommand, Unlocked},
    render::CommandResult,
};

#[derive(Args, Clone)]
pub struct GetExposedArgs {
    pub id: String,
}

impl BwCommand for GetExposedArgs {
    type Client = Unlocked;

    async fn run(self, Unlocked { user, .. }: Unlocked) -> CommandResult {
        // TODO: accept search terms through `resolve_cipher` in PM-35687
        let id: CipherId = self
            .id
            .parse()
            .map_err(|_| eyre!("Search terms are not supported yet. Use the item's `id`."))?;
        let cipher = user.vault().ciphers().get(id).await.map_err(|e| match e {
            GetCipherError::ItemNotFound(_) => eyre!("Not found."),
            e => e.into(),
        })?;
        check_exposed(&user, login_details(cipher)?, None).await
    }
}

fn login_details(cipher: CipherView) -> Result<CipherLoginDetails> {
    let password = cipher
        .login
        .and_then(|login| login.password)
        .filter(|password| cipher.view_password && !password.is_empty())
        .ok_or_else(|| eyre!("No password available for this login."))?;
    Ok(CipherLoginDetails {
        id: cipher.id.ok_or_else(|| eyre!("Not found."))?,
        password,
        username: None,
    })
}

async fn check_exposed(
    user: &PasswordManagerClient,
    details: CipherLoginDetails,
    hibp_base_url: Option<String>,
) -> CommandResult {
    let options = CipherRiskOptions {
        check_exposed: true,
        hibp_base_url,
        ..Default::default()
    };
    let results = user
        .vault()
        .cipher_risk()
        .compute_risk(vec![details], options)
        .await?;

    match results.into_iter().next().map(|r| r.exposed_result) {
        Some(ExposedPasswordResult::Found(count)) => Ok(count.to_string().into()),
        Some(ExposedPasswordResult::Error(e)) => {
            Err(eyre!("Could not check for exposed passwords: {e}"))
        }
        Some(ExposedPasswordResult::NotChecked) | None => {
            Err(eyre!("The password was not checked."))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, path},
    };

    use super::*;
    use crate::render::CommandOutput;

    fn cipher(password: &str, view_password: bool) -> CipherView {
        serde_json::from_value(json!({
            "id": "11111111-1111-4111-8111-111111111111",
            "collectionIds": [],
            "name": "Example",
            "type": 1,
            "login": { "password": password },
            "favorite": false,
            "reprompt": 0,
            "organizationUseTotp": false,
            "edit": true,
            "viewPassword": view_password,
            "creationDate": "2025-01-01T00:00:00Z",
            "revisionDate": "2025-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    async fn check(response: ResponseTemplate) -> Result<String, String> {
        let server = MockServer::start().await;
        // SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
        Mock::given(path("/range/5BAA6"))
            .and(header("Add-Padding", "true"))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let user = PasswordManagerClient::new(None);
        let details = login_details(cipher("password", true)).unwrap();
        match check_exposed(&user, details, Some(server.uri())).await {
            Ok(CommandOutput::Plain(text)) => Ok(text),
            Ok(CommandOutput::Object(_)) => panic!("expected plain output"),
            Err(e) => Err(e.to_string()),
        }
    }

    #[tokio::test]
    async fn returns_breach_count() {
        let body = "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n";
        let result = check(ResponseTemplate::new(200).set_body_string(body)).await;
        assert_eq!(result.unwrap(), "42");
    }

    #[tokio::test]
    async fn returns_zero_when_not_exposed() {
        let result = check(ResponseTemplate::new(200)).await;
        assert_eq!(result.unwrap(), "0");
    }

    #[tokio::test]
    async fn service_failure_is_an_error_not_zero() {
        let err = check(ResponseTemplate::new(503)).await.unwrap_err();
        assert!(err.contains("Could not check"), "{err}");
    }

    #[test]
    fn hidden_or_empty_password_is_rejected() {
        assert!(login_details(cipher("password", false)).is_err());
        assert!(login_details(cipher("", true)).is_err());
    }
}
