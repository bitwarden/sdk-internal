//! The password + Secret Key login of the staged import. A copy of `login_attempt` and the steps
//! it calls in `access/login.rs`, which differs only in using the V2 two-factor exchange, so a code
//! 1Password refuses with a bare 400 or 401 is asked for again. Everything else is the original.

use serde_json::json;
use zeroize::Zeroizing;

use super::{
    super::{
        account_key::AccountKey,
        credentials::Credentials,
        device::{ClientInfo, reauthorize_device, register_device},
        error::OnePasswordError,
        login::{AUTH_COMPLETE_ENDPOINT, AUTH_START_ENDPOINT, LoginOutcome},
        mac::MacSigner,
        opdata::{AesKey, decode64_loose},
        rest::RestClient,
        session::Session,
        srp::{self, SrpInfo},
        two_factor::{MfaOutcome, TwoFactorUi},
        wire::{AuthComplete, MfaInfo, NewSession},
    },
    two_factor::perform_second_factor_authentication,
};

/// How many times the server may send us back to register or reauthorize the device before we give
/// up. One round is the normal case.
const MAX_DEVICE_ATTEMPTS: u32 = 2;

/// Runs one full login sequence: start a session, exchange SRP, verify the key, and drive 2FA if
/// the server asks for it.
pub(super) async fn login_attempt(
    credentials: &Credentials,
    account_key: &AccountKey,
    client_info: &ClientInfo,
    attempt: u32,
    ui: &dyn TwoFactorUi,
    rest: &RestClient,
) -> Result<LoginOutcome, OnePasswordError> {
    // Step 1: Request to initiate a new session
    let (session_id, srp_info) =
        start_new_session(credentials, account_key, client_info, rest).await?;

    // After a new session has been initiated, all the subsequent requests must be signed with the
    // session ID.
    let session_rest = rest.with_session_id(&session_id)?;

    // Step 2: Perform SRP exchange and verify key
    let srp_x = Zeroizing::new(srp::compute_x(credentials, account_key, &srp_info)?);
    let session_key = srp::perform_and_verify_with_x(
        srp_x.as_slice(),
        &credentials.username,
        &account_key.uuid,
        srp_info.salt(),
        &session_id,
        &session_rest,
    )
    .await?;

    // Assign a request signer now that we have a key. All the following requests are expected to be
    // signed with the MAC.
    let mac_rest = session_rest.with_signer(MacSigner::new(&session_key));

    // Step 3: Verify the key with the server
    let mfa = verify_session_key(client_info, &session_key, &mac_rest).await?;

    // Step 4: Submit 2FA code if needed
    if let Some(mfa) = mfa {
        let outcome = perform_second_factor_authentication(
            &mfa,
            client_info,
            &session_key,
            attempt,
            ui,
            &mac_rest,
        )
        .await?;

        match outcome {
            MfaOutcome::Verified => {}
            MfaOutcome::BadOtp => return Ok(LoginOutcome::BadOtp),
        }
    }

    Ok(LoginOutcome::Success(Box::new(Session::new(
        session_key,
        mac_rest,
    ))))
}

/// Starts a new session, looping through device registration/reauthorization until the server
/// returns SRP parameters.
async fn start_new_session(
    credentials: &Credentials,
    account_key: &AccountKey,
    client_info: &ClientInfo,
    rest: &RestClient,
) -> Result<(String, SrpInfo), OnePasswordError> {
    let mut device_attempts = 0;
    loop {
        // Step 1: Request to initiate a new session
        let response: NewSession = rest
            .post_json(
                AUTH_START_ENDPOINT,
                json!({
                    "email": credentials.username,
                    "skformat": account_key.format,
                    "skid": account_key.uuid,
                    "deviceUuid": client_info.device_uuid,
                }),
            )
            .await?;

        // Step 2: We could be either done at this point, or the server could ask us to register or
        // reauthorize the device.
        match response.status.as_str() {
            // Done. For a previously unknown device ID this should never happen on a first try,
            // though.
            "ok" => {
                if response.key_format.as_deref() != Some(account_key.format.as_str())
                    || response.key_uuid.as_deref() != Some(account_key.uuid.as_str())
                {
                    return Err(OnePasswordError::BadCredentials);
                }

                let auth = response.auth.ok_or_else(|| {
                    OnePasswordError::Internal(
                        "missing SRP parameters in the start response".into(),
                    )
                })?;
                let srp_info = SrpInfo::new(
                    auth.method,
                    auth.algorithm,
                    auth.iterations,
                    decode64_loose(&auth.salt)?,
                )?;
                return Ok((response.session_id, srp_info));
            }
            // "Device deleted" should never really happen, unless we managed to guess a device UUID
            // that was previously registered and then deleted. Unlikely.
            status @ ("device-not-registered" | "device-deleted") => {
                device_attempts += 1;
                if device_attempts > MAX_DEVICE_ATTEMPTS {
                    return Err(OnePasswordError::Internal(format!(
                        "the server still reports the device as '{status}' after \
                         {MAX_DEVICE_ATTEMPTS} attempts"
                    )));
                }

                let session_rest = rest.with_session_id(&response.session_id)?;
                if status == "device-not-registered" {
                    register_device(client_info, &session_rest).await?;
                } else {
                    reauthorize_device(client_info, &session_rest).await?;
                }
            }
            other => {
                return Err(OnePasswordError::Internal(format!(
                    "failed to start a new session, unsupported status '{other}'"
                )));
            }
        }
    }
}

/// Completes authentication over the MAC-signed, encrypted channel, returning the enabled 2FA
/// methods when the account needs a second factor.
async fn verify_session_key(
    client_info: &ClientInfo,
    session_key: &AesKey,
    rest: &RestClient,
) -> Result<Option<MfaInfo>, OnePasswordError> {
    let params = json!({
        "client": client_info.client_id(),
        "device": client_info.device_body(),
    });
    let response: AuthComplete = rest
        .post_encrypted_json(AUTH_COMPLETE_ENDPOINT, params, session_key)
        .await?;
    Ok(response.mfa)
}
