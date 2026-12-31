use std::fmt;

use bitwarden_api_base::ResponseContent;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};

use crate::auth::{
    api::response::{
        IdentityTokenFailResponse, IdentityTokenPayloadResponse, IdentityTokenRefreshResponse,
        IdentityTokenSuccessResponse, IdentityTwoFactorResponse,
    },
    login::LoginError,
};

#[derive(Serialize, Deserialize, PartialEq)]
pub(crate) enum IdentityTokenResponse {
    Authenticated(IdentityTokenSuccessResponse),
    Payload(IdentityTokenPayloadResponse),
    Refreshed(IdentityTokenRefreshResponse),
    TwoFactorRequired(Box<IdentityTwoFactorResponse>),
}

impl fmt::Debug for IdentityTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Each inner type has a redacting Debug implementation.
        match self {
            Self::Authenticated(r) => f.debug_tuple("Authenticated").field(r).finish(),
            Self::Payload(r) => f.debug_tuple("Payload").field(r).finish(),
            Self::Refreshed(r) => f.debug_tuple("Refreshed").field(r).finish(),
            Self::TwoFactorRequired(r) => f.debug_tuple("TwoFactorRequired").field(r).finish(),
        }
    }
}

pub(crate) fn parse_identity_response(
    status: StatusCode,
    response: String,
) -> Result<IdentityTokenResponse, LoginError> {
    if let Ok(r) = serde_json::from_str::<IdentityTokenSuccessResponse>(&response) {
        Ok(IdentityTokenResponse::Authenticated(r))
    } else if let Ok(r) = serde_json::from_str::<IdentityTokenPayloadResponse>(&response) {
        Ok(IdentityTokenResponse::Payload(r))
    } else if let Ok(r) = serde_json::from_str::<IdentityTokenRefreshResponse>(&response) {
        Ok(IdentityTokenResponse::Refreshed(r))
    } else if let Ok(r) = serde_json::from_str::<IdentityTwoFactorResponse>(&response) {
        Ok(IdentityTokenResponse::TwoFactorRequired(Box::new(r)))
    } else if let Ok(r) = serde_json::from_str::<IdentityTokenFailResponse>(&response) {
        Err(LoginError::IdentityFail(r))
    } else {
        Err(LoginError::Api(
            ResponseContent {
                status,
                // The body is never embedded: it may contain tokens or key material.
                message: "Unexpected identity response".to_string(),
            }
            .into(),
        ))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn success() {
        let expected = IdentityTokenSuccessResponse::default();
        let success = serde_json::to_string(&expected).unwrap();
        let expected = IdentityTokenResponse::Authenticated(expected);
        let actual = parse_identity_response(StatusCode::OK, success).unwrap();
        assert_eq!(expected, actual);
    }

    #[test]
    fn two_factor() {
        let expected = Box::<IdentityTwoFactorResponse>::default();
        let two_factor = serde_json::to_string(&expected).unwrap();
        let expected = IdentityTokenResponse::TwoFactorRequired(expected);
        let actual = parse_identity_response(StatusCode::BAD_REQUEST, two_factor).unwrap();
        assert_eq!(expected, actual);
    }

    #[test]
    fn debug_does_not_leak_secrets() {
        let mut success = IdentityTokenSuccessResponse::default();
        success.access_token = "SECRET-AT".into();
        success.key = Some("SECRET-KEY".into());
        let d = format!("{:?}", IdentityTokenResponse::Authenticated(success));
        assert!(d.contains("Authenticated"));
        assert!(!d.contains("SECRET-AT") && !d.contains("SECRET-KEY"));

        let mut payload = IdentityTokenPayloadResponse::default();
        payload.encrypted_payload = "SECRET-PAYLOAD".into();
        let d = format!("{:?}", IdentityTokenResponse::Payload(payload));
        assert!(!d.contains("SECRET-PAYLOAD"));
    }

    #[test]
    fn malformed_2xx_body_is_not_embedded_in_error() {
        let body = r#"{"access_token":"SECRET-ACCESS-TOKEN-123","Key":"SECRET-KEY-456"}"#;
        let err = parse_identity_response(StatusCode::OK, body.to_string()).unwrap_err();
        let shown = err.to_string();
        let debug = format!("{err:?}");
        for needle in ["SECRET-ACCESS-TOKEN-123", "SECRET-KEY-456", "access_token"] {
            assert!(!shown.contains(needle), "Display leaked {needle}");
            assert!(!debug.contains(needle), "Debug leaked {needle}");
        }
    }
}
