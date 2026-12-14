use bitwarden_api_api::models::PendingOrganizationAuthRequestResponseModel;
use bitwarden_core::{AuthRequestId, UserId, auth::AuthRequestFingerprint, require};
use bitwarden_crypto::{PublicKey, SpkiPublicKeyBytes};
use bitwarden_encoding::B64;
use bitwarden_organizations::OrganizationUserId;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::OrganizationDeviceApprovalsError;

/// A pending admin device request awaiting approval by an organization admin.
///
/// An organization member creates one of these when they log in on a new device without
/// their master password. An admin approves it by sharing the member's user key with the
/// requesting device, encrypted to the device's public key.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[bitwarden_ffi::wasm_record]
#[serde(rename_all = "camelCase")]
pub struct PendingAdminDeviceRequestView {
    /// The ID of the auth request.
    pub id: AuthRequestId,
    /// The ID of the user who made the request.
    pub user_id: UserId,
    /// The organization user ID of the user who made the request.
    pub organization_user_id: OrganizationUserId,
    /// The email address of the user who made the request.
    pub email: String,
    /// The identifier of the device that made the request.
    pub request_device_identifier: String,
    /// The type of the device that made the request, as reported by the server.
    pub request_device_type: String,
    /// The IP address the request came from.
    pub request_ip_address: String,
    /// When the request was created.
    pub creation_date: DateTime<Utc>,
    /// The fingerprint to verify the request. The admin compares it with the phrase shown on the
    /// requesting device before approving.
    pub fingerprint: AuthRequestFingerprint,
}

impl TryFrom<PendingOrganizationAuthRequestResponseModel> for PendingAdminDeviceRequestView {
    type Error = OrganizationDeviceApprovalsError;

    fn try_from(
        response: PendingOrganizationAuthRequestResponseModel,
    ) -> Result<Self, Self::Error> {
        let email = require!(response.email);
        let public_key: B64 = require!(response.public_key)
            .parse()
            .map_err(|_| OrganizationDeviceApprovalsError::ParseFailure("public_key"))?;
        let public_key = PublicKey::from_der(&SpkiPublicKeyBytes::from(&public_key))
            .map_err(|_| OrganizationDeviceApprovalsError::ParseFailure("public_key"))?;
        let id = AuthRequestId::new(require!(response.id));
        let fingerprint = AuthRequestFingerprint::derive(id, &email, &public_key)?;

        Ok(Self {
            id,
            user_id: UserId::new(require!(response.user_id)),
            organization_user_id: OrganizationUserId::new(require!(response.organization_user_id)),
            email,
            request_device_identifier: require!(response.request_device_identifier),
            request_device_type: require!(response.request_device_type),
            request_ip_address: require!(response.request_ip_address),
            creation_date: require!(response.creation_date)
                .parse()
                .map_err(|_| OrganizationDeviceApprovalsError::ParseFailure("creation_date"))?,
            fingerprint,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use bitwarden_core::MissingFieldError;
    use uuid::{Uuid, uuid};

    use super::*;

    const AUTH_REQUEST_ID: Uuid = uuid!("7d4e6c8a-1f2b-4c3d-9e5f-6a7b8c9d0e1f");
    const USER_ID: Uuid = uuid!("a09726a0-9590-49d1-a5f5-afe300b6a515");
    const ORGANIZATION_USER_ID: Uuid = uuid!("3f2e1d0c-4b5a-4968-8776-5a4b3c2d1e0f");
    const EMAIL: &str = "test@bitwarden.com";
    /// SPKI-encoded RSA-2048 public key, base64.
    const PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuyYs8W7NWf0Zv35Ueco93730dtRKi4Jhc6Snar+86drE+ruSfaCWMcbgsAoAj2Pm6KAzaJrTIVCqBERQ23OncpzjfcGAeyf+v3w/gSw/EjihMJ4AG5ICY4hLFYcGdgwa+7is+TVO0i6PEWjKQa3l2+mQo2XY7pg2ngHDMssV4gxSqq+qoBX3+FBhewCYdOV+3cebwsAzz7HwoFTxKViwNW8crbHonhZPhZgfIAzEkzo5MvzQg5azhLKW6vuPfaOQFC5HqPykVnh8OPzO0uzUi3+97CguAu4N2CgwVYXltZuw2fGamdVw3kjbxQPbOE1tL0j7gyTwYKkfUl2m8gMh1QIDAQAB";
    /// Fingerprint phrase derived from [`EMAIL`] and [`PUBLIC_KEY`].
    const FINGERPRINT: &str = "unfasten-conduit-bankable-zoologist-handler";
    const CREATION_DATE: &str = "2026-12-01T10:15:30.123Z";

    /// A valid server response for a pending admin device request.
    pub(crate) fn pending_request_response() -> PendingOrganizationAuthRequestResponseModel {
        PendingOrganizationAuthRequestResponseModel {
            object: None,
            id: Some(AUTH_REQUEST_ID),
            user_id: Some(USER_ID),
            organization_user_id: Some(ORGANIZATION_USER_ID),
            email: Some(EMAIL.to_string()),
            public_key: Some(PUBLIC_KEY.to_string()),
            request_device_identifier: Some("device-identifier".to_string()),
            request_device_type: Some("Android".to_string()),
            request_ip_address: Some("192.0.2.1".to_string()),
            request_country_name: None,
            creation_date: Some(CREATION_DATE.to_string()),
        }
    }

    #[test]
    fn converts_response_with_fingerprint() {
        let result = PendingAdminDeviceRequestView::try_from(pending_request_response()).unwrap();

        assert_eq!(
            result,
            PendingAdminDeviceRequestView {
                id: AuthRequestId::new(AUTH_REQUEST_ID),
                user_id: UserId::new(USER_ID),
                organization_user_id: OrganizationUserId::new(ORGANIZATION_USER_ID),
                email: EMAIL.to_string(),
                request_device_identifier: "device-identifier".to_string(),
                request_device_type: "Android".to_string(),
                request_ip_address: "192.0.2.1".to_string(),
                creation_date: CREATION_DATE.parse().unwrap(),
                fingerprint: AuthRequestFingerprint {
                    auth_request_id: AuthRequestId::new(AUTH_REQUEST_ID),
                    fingerprint_text: FINGERPRINT.to_string(),
                },
            }
        );
    }

    #[test]
    fn errors_when_field_missing() {
        let mut response = pending_request_response();
        response.email = None;

        let result = PendingAdminDeviceRequestView::try_from(response);

        assert!(matches!(
            result,
            Err(OrganizationDeviceApprovalsError::MissingField(
                MissingFieldError("response.email")
            ))
        ));
    }

    #[test]
    fn errors_when_public_key_not_base64() {
        let mut response = pending_request_response();
        response.public_key = Some("not base64!".to_string());

        let result = PendingAdminDeviceRequestView::try_from(response);

        assert!(matches!(
            result,
            Err(OrganizationDeviceApprovalsError::ParseFailure("public_key"))
        ));
    }

    #[test]
    fn errors_when_creation_date_invalid() {
        let mut response = pending_request_response();
        response.creation_date = Some("not a date".to_string());

        let result = PendingAdminDeviceRequestView::try_from(response);

        assert!(matches!(
            result,
            Err(OrganizationDeviceApprovalsError::ParseFailure(
                "creation_date"
            ))
        ));
    }
}
