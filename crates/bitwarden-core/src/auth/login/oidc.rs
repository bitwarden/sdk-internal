use std::sync::Arc;

use bitwarden_access_token::AccessToken;

use super::{LoginError, oidc_token_source::OidcTokenSource};
use crate::{
    Client,
    auth::JwtToken,
    client::{LoginMethod, ServiceAccountLoginMethod},
    key_management::SymmetricKeySlotId,
    require,
};

/// Finishes a workload identity login after the token exchange succeeded.
///
/// Opens `encrypted_payload` with the decrypt-only key, installs the organization key, and stores
/// the access token and the login method in memory. Nothing is written to disk and no refresh
/// token exists: renewal repeats the exchange with a fresh subject token from `token_source`.
pub async fn complete_oidc_login(
    client: &Client,
    decrypt_key: Arc<AccessToken>,
    token_source: Arc<dyn OidcTokenSource>,
    access_token: String,
    expires_in: u64,
    encrypted_payload: &str,
) -> Result<(), LoginError> {
    let jwt: JwtToken = access_token.parse()?;
    let organization_id = require!(jwt.organization)
        .parse()
        .map_err(|_| LoginError::InvalidResponse)?;

    {
        let mut ctx = client.internal.get_key_store().context_mut();
        decrypt_key
            .open_payload(
                &mut ctx,
                encrypted_payload,
                SymmetricKeySlotId::Organization(organization_id),
            )
            .map_err(|_| LoginError::InvalidEncryptedPayload)?;
    }

    client
        .internal
        .set_tokens(access_token, None, expires_in)
        .await;

    client
        .internal
        .set_login_method(LoginMethod::ServiceAccount(
            ServiceAccountLoginMethod::Oidc {
                decrypt_key,
                token_source,
                organization_id,
            },
        ))
        .await;

    Ok(())
}
