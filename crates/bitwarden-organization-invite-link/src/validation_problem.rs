//! Parses the server's RFC 7807 validation problem error format.
//!
//! Endpoints that expose stable error codes answer a failed request with a validation problem on
//! `400` or `422`:
//!
//! ```json
//! {
//!   "type": "validation_error",
//!   "status": 400,
//!   "errors": { "code": [{ "type": "already_organization_member", "detail": "..." }] }
//! }
//! ```
//!
//! Older servers (and endpoints not yet migrated) answer with the legacy `ErrorResponseModel`
//! (`{ "message": "...", ... }`), which carries no code and is not a validation problem.

use std::collections::BTreeMap;

use bitwarden_core::ApiError;
use http::StatusCode;
use serde::Deserialize;

/// The subset of the server's RFC 7807 validation problem needed to extract error codes.
#[derive(Deserialize)]
pub(crate) struct ValidationProblem {
    errors: BTreeMap<String, Vec<ValidationError>>,
}

/// A single error reported in a [`ValidationProblem`].
#[derive(Debug, Deserialize)]
pub(crate) struct ValidationError {
    /// The stable, machine-readable error code.
    #[serde(rename = "type")]
    pub(crate) code: String,
    /// A human-readable English description of the error, suitable for display when the code is
    /// not recognized.
    pub(crate) detail: Option<String>,
}

impl ValidationProblem {
    /// Parses the validation problem carried by an API error, or returns `None` if the error is not
    /// a `400` or `422` response with a validation problem body (e.g. a transport error, another
    /// status, or the legacy error format).
    pub(crate) fn from_api_error(error: &ApiError) -> Option<Self> {
        let ApiError::Response(content) = error else {
            return None;
        };
        if !matches!(
            content.status,
            StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return None;
        }
        serde_json::from_str(&content.message).ok()
    }

    /// Returns the first error in the problem, or `None` if it carries no errors.
    ///
    /// Properties are visited in alphabetical order, so the result is deterministic when the
    /// server reports errors under more than one property.
    pub(crate) fn into_first_error(self) -> Option<ValidationError> {
        self.errors.into_values().flatten().next()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use bitwarden_api_api::ResponseContent;

    use super::*;

    pub(crate) fn response_error(status: u16, body: &str) -> ApiError {
        ApiError::Response(ResponseContent {
            status: status.try_into().expect("valid status code"),
            message: body.to_string(),
        })
    }

    pub(crate) fn validation_problem(property: &str, code: &str) -> String {
        format!(
            r#"{{"type":"validation_error","title":"One or more validation errors occurred.","status":400,"errors":{{"{property}":[{{"type":"{code}","detail":"Some detail."}}]}}}}"#
        )
    }

    fn first_error(status: u16, body: &str) -> Option<ValidationError> {
        ValidationProblem::from_api_error(&response_error(status, body))?.into_first_error()
    }

    fn first_code(status: u16, body: &str) -> Option<String> {
        first_error(status, body).map(|error| error.code)
    }

    #[test]
    fn parses_first_error() {
        let error = first_error(400, &validation_problem("code", "some_code")).unwrap();
        assert_eq!(error.code, "some_code");
        assert_eq!(error.detail.as_deref(), Some("Some detail."));
    }

    #[test]
    fn parses_unprocessable_entity() {
        let code = first_code(422, &validation_problem("code", "some_code"));
        assert_eq!(code.as_deref(), Some("some_code"));
    }

    #[test]
    fn parses_error_without_detail() {
        let error = first_error(
            400,
            r#"{"type":"validation_error","status":400,"errors":{"code":[{"type":"some_code"}]}}"#,
        )
        .unwrap();
        assert_eq!(error.code, "some_code");
        assert_eq!(error.detail, None);
    }

    #[test]
    fn parses_first_code_deterministically_across_properties() {
        let body = r#"{"type":"validation_error","status":400,"errors":{"resetPasswordKey":[{"type":"second_code"}],"code":[{"type":"first_code"}]}}"#;
        for _ in 0..16 {
            assert_eq!(first_code(400, body).as_deref(), Some("first_code"));
        }
    }

    #[test]
    fn parses_problem_without_errors() {
        let code = first_code(
            400,
            r#"{"type":"validation_error","status":400,"errors":{}}"#,
        );
        assert_eq!(code, None);
    }

    #[test]
    fn rejects_legacy_body() {
        let error = response_error(
            400,
            r#"{"message":"You're already a member of Acme.","validationErrors":null,"object":"error"}"#,
        );
        assert!(ValidationProblem::from_api_error(&error).is_none());
    }

    #[test]
    fn rejects_model_binding_problem() {
        // ASP.NET's default validation problem uses plain strings rather than error codes.
        let error = response_error(
            400,
            r#"{"type":"https://tools.ietf.org/html/rfc9110#section-15.5.1","status":400,"errors":{"Code":["The Code field is required."]}}"#,
        );
        assert!(ValidationProblem::from_api_error(&error).is_none());
    }

    #[test]
    fn rejects_other_statuses() {
        let error = response_error(500, &validation_problem("code", "some_code"));
        assert!(ValidationProblem::from_api_error(&error).is_none());
    }

    #[test]
    fn rejects_transport_errors() {
        let error = ApiError::from(std::io::Error::other("boom"));
        assert!(ValidationProblem::from_api_error(&error).is_none());
    }
}
