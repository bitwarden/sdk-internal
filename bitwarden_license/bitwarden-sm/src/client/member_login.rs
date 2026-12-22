//! Sign in as an organization member with a personal API key.

use std::collections::HashMap;

use bitwarden_auth::{
    AuthClient,
    login::{
        login_via_api_key::{ApiKeyLoginError, ApiKeyLoginRequest},
        models::{LoginDeviceRequest, LoginResponse, LoginSuccessResponse},
    },
};
use bitwarden_core::{
    DeviceType, OrganizationId, UserId,
    auth::TokenHandler,
    client::encryption_settings::EncryptionSettingsError,
    key_management::{
        MasterPasswordUnlockData,
        crypto::{InitOrgCryptoRequest, InitUserCryptoMethod, InitUserCryptoRequest},
    },
};
use bitwarden_crypto::UnsignedSharedKey;
use bitwarden_unlock::{UnlockClientExt, UnlockError, UnlockMethod};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{SecretsManagerClient, error::SecretsManagerError};

const DEVICE_NAME: &str = "Bitwarden Secrets Manager SDK";

/// Sign in with a member's personal API key.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberLoginRequest {
    /// Personal API key client_id (`user.<id>`)
    pub client_id: String,
    /// Personal API key client_secret
    pub client_secret: String,
    /// How to unlock the account
    pub unlock: MemberUnlock,
}

impl MemberLoginRequest {
    /// Builds the API key login request sent to the identity service for this member.
    fn to_api_key_login_request(&self, device_identifier: &str) -> ApiKeyLoginRequest {
        ApiKeyLoginRequest {
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            device: LoginDeviceRequest {
                device_type: DeviceType::SDK,
                device_identifier: device_identifier.to_string(),
                device_name: DEVICE_NAME.to_string(),
                device_push_token: None,
            },
        }
    }
}

/// How to unlock the member's account after signing in.
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum MemberUnlock {
    /// Unlock with the master password.
    MasterPassword {
        /// Master password
        password: String,
    },
}

impl std::fmt::Debug for MemberLoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberLoginRequest")
            .field("client_id", &self.client_id)
            .field("unlock", &self.unlock)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for MemberUnlock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MemberUnlock::MasterPassword { .. } => {
                f.debug_struct("MasterPassword").finish_non_exhaustive()
            }
        }
    }
}

/// Result of a member sign-in.
#[derive(Serialize, Deserialize, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct MemberLoginResponse {
    /// Organizations whose keys were loaded
    pub organization_ids: Vec<Uuid>,
}

/// Errors from signing in as an organization member.
#[derive(Debug, thiserror::Error)]
pub enum MemberLoginError {
    /// [`ClientSettings::device_identifier`] isn't set. The server tells a member's devices apart
    /// by this identifier, so each installation must generate one and keep it.
    ///
    /// [`ClientSettings::device_identifier`]: bitwarden_core::ClientSettings::device_identifier
    #[error("A device identifier must be configured to sign in as a member")]
    MissingDeviceIdentifier,
    /// The server rejected the API key, or the request failed.
    #[error(transparent)]
    ApiKey(#[from] ApiKeyLoginError),
    /// The account must change its master password in a Bitwarden client first.
    #[error("The account must update its master password before signing in")]
    PasswordResetRequired,
    /// The account has no master password, for example because it uses Key Connector or
    /// trusted devices.
    #[error("The account has no master password, so it can't be unlocked with one")]
    NoMasterPassword,
    /// The server response didn't include the account keys (`AccountKeys`).
    #[error("The server response didn't include the account keys (AccountKeys)")]
    MissingAccountKeys,
    /// The profile response didn't include the user's ID.
    #[error("The profile response didn't include the user ID")]
    MissingUserId,
    /// Unlocking the account failed, for example because the master password is wrong.
    #[error(transparent)]
    Unlock(#[from] UnlockError),
    /// Loading the organization keys failed.
    #[error(transparent)]
    OrganizationKeys(#[from] EncryptionSettingsError),
}

impl SecretsManagerClient {
    /// Sign in with a member's personal API key, unlock the account and load the keys of every
    /// organization the member belongs to.
    ///
    /// Requires [`ClientSettings::device_identifier`]: a stable identifier the caller generates
    /// once per installation and persists. Without it this returns
    /// [`MemberLoginError::MissingDeviceIdentifier`] before contacting the server.
    ///
    /// [`ClientSettings::device_identifier`]: bitwarden_core::ClientSettings::device_identifier
    pub async fn login_member(
        &self,
        request: &MemberLoginRequest,
    ) -> Result<MemberLoginResponse, SecretsManagerError> {
        let device_identifier = self
            .device_identifier
            .as_deref()
            .ok_or(MemberLoginError::MissingDeviceIdentifier)?;

        let LoginResponse::Authenticated(response) = AuthClient::new(self.client.clone())
            .login()
            .login_via_api_key(request.to_api_key_login_request(device_identifier))
            .await
            .map_err(MemberLoginError::from)?;

        if response.force_password_reset == Some(true) {
            return Err(MemberLoginError::PasswordResetRequired.into());
        }
        let master_password_unlock = response
            .user_decryption_options
            .master_password_unlock
            .clone()
            .ok_or(MemberLoginError::NoMasterPassword)?;

        self.token_handler
            .set_tokens(
                response.access_token.clone(),
                response.refresh_token.clone(),
                response.expires_in,
            )
            .await;
        self.token_handler
            .set_user_api_key(request.to_api_key_login_request(device_identifier));

        let config = self.client.internal.get_api_configurations();
        let profile = config.api_client.accounts_api().get_profile().await?;
        let user_id = profile.id.ok_or(MemberLoginError::MissingUserId)?;

        self.unlock_member(
            request,
            &response,
            master_password_unlock,
            UserId::new(user_id),
        )
        .await?;

        // TODO(PM-42649): Remove this once the SDK decrypts organization keys itself.
        let organization_keys = profile
            .organizations
            .unwrap_or_default()
            .into_iter()
            .filter_map(|org| Some((org.id?, org.key?)))
            .map(|(id, key)| Ok((OrganizationId::new(id), key.parse::<UnsignedSharedKey>()?)))
            .collect::<Result<HashMap<_, _>, SecretsManagerError>>()?;

        let organization_ids = organization_keys.keys().map(|id| (*id).into()).collect();

        self.client
            .crypto()
            .initialize_org_crypto(InitOrgCryptoRequest { organization_keys })
            .await
            .map_err(MemberLoginError::from)?;

        Ok(MemberLoginResponse { organization_ids })
    }

    async fn unlock_member(
        &self,
        request: &MemberLoginRequest,
        response: &LoginSuccessResponse,
        master_password_unlock: MasterPasswordUnlockData,
        user_id: UserId,
    ) -> Result<(), MemberLoginError> {
        let MemberUnlock::MasterPassword { password } = &request.unlock;

        let account_cryptographic_state = response
            .wrapped_account_crypto_state
            .clone()
            .ok_or(MemberLoginError::MissingAccountKeys)?;

        self.client
            .unlock()
            .unlock(UnlockMethod::Legacy(InitUserCryptoRequest {
                user_id: Some(user_id),
                kdf_params: master_password_unlock.kdf.clone(),
                email: master_password_unlock.salt.clone(),
                account_cryptographic_state,
                method: InitUserCryptoMethod::MasterPasswordUnlock {
                    password: password.clone(),
                    master_password_unlock,
                },
                upgrade_token: None,
            }))
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bitwarden_core::ClientSettings;
    use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

    use super::*;

    const USER_PRIVATE_KEY: &str = "2.yN7l00BOlUE0Sb0M//Q53w==|EwKG/BduQRQ33Izqc/ogoBROIoI5dmgrxSo82sgzgAMIBt3A2FZ9vPRMY+GWT85JiqytDitGR3TqwnFUBhKUpRRAq4x7rA6A1arHrFp5Tp1p21O3SfjtvB3quiOKbqWk6ZaU1Np9HwqwAecddFcB0YyBEiRX3VwF2pgpAdiPbSMuvo2qIgyob0CUoC/h4Bz1be7Qa7B0Xw9/fMKkB1LpOm925lzqosyMQM62YpMGkjMsbZz0uPopu32fxzDWSPr+kekNNyLt9InGhTpxLmq1go/pXR2uw5dfpXc5yuta7DB0EGBwnQ8Vl5HPdDooqOTD9I1jE0mRyuBpWTTI3FRnu3JUh3rIyGBJhUmHqGZvw2CKdqHCIrQeQkkEYqOeJRJVdBjhv5KGJifqT3BFRwX/YFJIChAQpebNQKXe/0kPivWokHWwXlDB7S7mBZzhaAPidZvnuIhalE2qmTypDwHy22FyqV58T8MGGMchcASDi/QXI6kcdpJzPXSeU9o+NC68QDlOIrMVxKFeE7w7PvVmAaxEo0YwmuAzzKy9QpdlK0aab/xEi8V4iXj4hGepqAvHkXIQd+r3FNeiLfllkb61p6WTjr5urcmDQMR94/wYoilpG5OlybHdbhsYHvIzYoLrC7fzl630gcO6t4nM24vdB6Ymg9BVpEgKRAxSbE62Tqacxqnz9AcmgItb48NiR/He3n3ydGjPYuKk/ihZMgEwAEZvSlNxYONSbYrIGDtOY+8Nbt6KiH3l06wjZW8tcmFeVlWv+tWotnTY9IqlAfvNVTjtsobqtQnvsiDjdEVtNy/s2ci5TH+NdZluca2OVEr91Wayxh70kpM6ib4UGbfdmGgCo74gtKvKSJU0rTHakQ5L9JlaSDD5FamBRyI0qfL43Ad9qOUZ8DaffDCyuaVyuqk7cz9HwmEmvWU3VQ+5t06n/5kRDXttcw8w+3qClEEdGo1KeENcnXCB32dQe3tDTFpuAIMLqwXs6FhpawfZ5kPYvLPczGWaqftIs/RXJ/EltGc0ugw2dmTLpoQhCqrcKEBDoYVk0LDZKsnzitOGdi9mOWse7Se8798ib1UsHFUjGzISEt6upestxOeupSTOh0v4+AjXbDzRUyogHww3V+Bqg71bkcMxtB+WM+pn1XNbVTyl9NR040nhP7KEf6e9ruXAtmrBC2ah5cFEpLIot77VFZ9ilLuitSz+7T8n1yAh1IEG6xxXxninAZIzi2qGbH69O5RSpOJuJTv17zTLJQIIc781JwQ2TTwTGnx5wZLbffhCasowJKd2EVcyMJyhz6ru0PvXWJ4hUdkARJs3Xu8dus9a86N8Xk6aAPzBDqzYb1vyFIfBxP0oO8xFHgd30Cgmz8UrSE3qeWRrF8ftrI6xQnFjHBGWD/JWSvd6YMcQED0aVuQkuNW9ST/DzQThPzRfPUoiL10yAmV7Ytu4fR3x2sF0Yfi87YhHFuCMpV/DsqxmUizyiJuD938eRcH8hzR/VO53Qo3UIsqOLcyXtTv6THjSlTopQ+JOLOnHm1w8dzYbLN44OG44rRsbihMUQp+wUZ6bsI8rrOnm9WErzkbQFbrfAINdoCiNa6cimYIjvvnMTaFWNymqY1vZxGztQiMiHiHYwTfwHTXrb9j0uPM=|09J28iXv9oWzYtzK2LBT6Yht4IT4MijEkk0fwFdrVQ4=";
    const USER_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Ww2chogqCpaAR7Uw448am4b7vDFXiM5kXjFlGfXBlrAdAqTTggEvTDlMNYqPlCo+mBM6iFmTTUY9rpZBvFskMnKvsvpJ47/fehAH2o2e3Ulv/5NFevaVCMCmpkBDtbMbO1A4a3btdRtCP8DsKWMefHauEpaoLxNTLWnOIZVfCMjsSgx2EvULHAZPTtbFwm4+UVKniM4ds4jvOsD85h4jn2aLs/jWJXFfxN8iVSqEqpC2TBvsPdyHb49xQoWWfF0Z6BiNqeNGKEU9Uos1pjL+kzhEzzSpH31PZT/ufJ/oo4+93wrUt57hb6f0jxiXhwd5yQ+9F6wVwpbfkq0IwhjOwIDAQAB";
    const MASTER_KEY_WRAPPED_USER_KEY: &str = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
    const ORG_KEY: &str = "4.rY01mZFXHOsBAg5Fq4gyXuklWfm6mQASm42DJpx05a+e2mmp+P5W6r54WU2hlREX0uoTxyP91bKKwickSPdCQQ58J45LXHdr9t2uzOYyjVzpzebFcdMw1eElR9W2DW8wEk9+mvtWvKwu7yTebzND+46y1nRMoFydi5zPVLSlJEf81qZZ4Uh1UUMLwXz+NRWfixnGXgq2wRq1bH0n3mqDhayiG4LJKgGdDjWXC8W8MMXDYx24SIJrJu9KiNEMprJE+XVF9nQVNijNAjlWBqkDpsfaWTUfeVLRLctfAqW1blsmIv4RQ91PupYJZDNc8nO9ZTF3TEVM+2KHoxzDJrLs2Q==";
    const ORG_ID: &str = "1bc9ac1e-f5aa-45f2-94bf-b181009709b8";

    // V2 account vectors. The key material is shared with the `bitwarden-core` crypto tests; the
    // master-key-wrapped user key (password `asdfasdfasdf`, salt `test@bitwarden.com`, PBKDF2
    // 600000) and the organization key encapsulated to the V2 public key were generated for this
    // test.
    const V2_PRIVATE_KEY: &str = "7.g1gdowE6AAEReQMZARwEULFmQoUOmnvQ/mZY+Y6N/fGhBVgYe16rmgYXX3Orgo6y5U5Z8eb+JHTGfcivWQTR+1rVWtHJhEm8G/AtE78Ud3S8qxZmstUKhC5u9xgPvx2e8Fe8QL80Dv0WoEsy0XEb+5EFd8xDlu7OBuCVv2MaoJ/XzAkbpn9IT1vMCPhvRuaktIWMNrQgJ1jnmqjTGObftA02sHnj938tLRNfilw8ln/PBO2GBZQVzTUYfnc+mBeedGyZAxhSxyUwtFB8h3HC/t9BGtLT/bm83Df8rwTc+rGFL5r+T6vczQ+6hvF6kKpUb37XwgLEDsc+J4UTb+4zHaDcTioOYq6Hki8PrsN9PWL57nkhRMi3fKgfz8GDtY+pjp7D9HYV6OMuveSK9l+h16enJwiFDy6XEx+eth4aHPT5hybnOfTWbkEIhUmPD3K2JKvUUxeL9Z6e1EtSylVitO4Lit485KYaY8VASW4MnAzPOUQVwZ4jowHr5X8g0jVtHiLeUuOwDGcqjO/q6//tkiCwjW/W79jk4eqMtqPbOl0XelYVmM4KZCslPZ+2IYS56g/gl8Q2Oj9UGq7QJCsZvV9rBNa4wS3uC9atoWWRqO2PTWkVTurakkK3Fc9VP2bC1lJaWoWVjYpyJJVZh77ktpD3VrFdrT62+de0iaWUAtAr/1ALToNzoTYu3ihyGb6FZMN//XLTKk8GhZGVCluEDClHnziBxCX7Qg/0HRiU7EjsYGhpFnmG2XkvZQb9Pds8gucTbmbUeVfjXZ/IOLm16G/tdit2VIf80zcsvhgxTYys4Cm12N+62fM3aT5L9lqWvBYOMDksy00/3uLPzWbLFWbKItaC1c+bceGS7UDrLim6Pm/Voo2jXCi6EHpXX2/THrJybRDwqmQi7UVWXR3aPx//q9busEXxRyeu0m4lq2AjhQWhOvfPjpJzNX1hRE9Bu7UKYJhUF6DAsXFFKpob0LoARpcjGLFLcO61yV6He2nQFAa+ULXxhrKbISzqO3Q2xMs2p3jQ4Ctm0T+03w9Y5/Yf1qNKaL6AayA2nf0thYgh+OHNEnnkFwvBnTyB5B32E+/cUy7bb3329Pz7h+ruLo5IhGZM5GiEjF4vOSZmZJZ1t2eR4U7oxX0VTpwFPPBUQ3O7A5C2l0g/pGCFda4QlgR5qRA09kaAd9VBSJbQABGH0zWlXNPAjPQ6M9CxxTv9lM/72RSzTvnJqjQNpWGQjYuTi++EN5QZ37Nmlcw9eSa6X1C97ADndWV46dlFowUUDXiczi+Q0bZmFtpvkRg0TWlicS/cURLIfpG7sGwgqIis5R4haQ+RDB1+4oC0xmncWqy7vMESW6trh+icEL2PybwGPnzdngUqEIw5fG9huX3BmxbJjukSjWWk2CH8AaY2lHRXttzpOhpfP9c1cmrwXXUuHwTFMiKdmdwSqGbgebUP25kB9priXO88Jri3Wb739KRV5M2k6/9AspCwpOqlKN6MZm2vElNI+cXSWMHeX3666p4ALr7Vu7+q7iw4s4cO09MMJWsaiTaZBsVRhdoocsej+091JM/yJ29TVDJEMp2vEiia8HQ4k2bH9W9XCB71cpygRMYTFRDJ3Yjly4MYg7whBQnkeu8IYagCY6UZ60V73qhKRZJKuiV6ZTC+objnMPMmi9Kd05WmYFab8ZDP8s4yhU0WJNXdZGwpX7pnoi0T+g/y94sfZNGs5QuKgNEX";
    const V2_PUBLIC_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz/+1jPJ1HqcaCdKrTPms8XJcvnmd9alI42U2XF/4GMNTM5KF1gI6snhR/23ZLatZRFMHoK8ZCMSpGNkjLadArz52ldceTvBOhQUiWylkZQ4NfNa3xIYJubXOmkeDyfNuyLxVZvcZOko9PdT+Qx2QxDrFi2XNo2I7aVFd19/COIEkex4mJ0eA3MHFpKCdxYbcTAsGID8+kVR9L84S1JptZoG8x+iB/D3/Q4y02UsQYpFTu0vbPY84YmW03ngJdxWzS8X4/UJI/jaEn5rO4xlU5QcL0l4IybP5LRpE9XEeUHATKVOG7eNfpe9zDfKV2qQoofQMH9VvkWO4psaWDjBSdwIDAQAB";
    const V2_SIGNED_PUBLIC_KEY: &str = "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";
    const V2_SIGNING_KEY: &str = "7.g1gcowE6AAEReQMYZQRQsWZChQ6ae9D+Zlj5jo398aEFWBhuyrTAdu+3y8YJWlKBfdotEItt7r6hGOJZBXJck5n99qNAKrGsn/anHAgVFNV8qbyMrh3X+hyF7F4yVDo2GLUckq91RK5oUCIjrjkZRPhuE4oKYcR0sAr6SM7JLXj/E+VyTNk5vyN3oluI8gMsuKqErWFqJC9pAhAXM8V8ju/x4f64IkA68NkWe3p0av6reJBaSrKjgMmP/fGtSegx2EMDnAu7BMf3p0VL3NJrFWOqyRhReJoVvxjXHqZryGuf81h3G7aPWoAUJNTLy1kYuqM6uEOgHo2Te8BKviM5I5sK8QDbc+8TgL9JNqckcDDnlYNhZLNpMlCr2OSgAMzKib4QP+Jf92jl4rtkpZ5MbQ7ZV8r5ojCZbbbRIKWGbILpHlgiyR3QlgoBYStlQ6PSDY8muSrYAWhT5ACecs2N7tsMAF+ri2I085YEbzYy7mioR39hKAcTAvQKumlYxBalam8Ic4JA2cma5V6SISknYP9XKjtzqJQrS9umLsK3kjr+aHvhhB3nCQhtKcwq+lQnTGHTYLlZx57ReJil3aGQeEA7SJR3QhGWRhM8TTxI9npIbOZ92/EMlWcVzuxBAK9/g5iYc2Eq/4HeodiQmJDXf6+wmzW8h5XfJsCkGOvHIr8BQpZEaC9NNAeMhDrJGYntV6NtsPLbM2x++dZR3drf8FtKO7jUd83b5O/FB8jwHto9WqEVNiIVZYeGJcRgbrzkngv9PGZWkqaAwrID7ZkA1etsjo3hnMKDAYKawujAOcz6QiPMg0GcSJIKWHtSU9pE0xnbevHxFbCgcuQVZ1EpeMx4p7UwYtstAgJkUs2vcLE1qWi2vaCDltDXmnGRWbDbl4atY1wjk1lrOQ9WNqNw8+dvOpay8V++EO3NovbflWvLb+OCM/iVDzkBYJ9GJ1mJ3QT2gPMrEmUWGCJZdGdemSoqzHDp6WSBelvuqCFxr7XRk+LjqVxNe5aZayucYkm7xYEmI6ygL9rticjYjot0imeMbEVZNz7QYtuOh385Y9ajArkK7KpwPy0Zfmqd8o2xh8Ov9pcw2PlZYwfCw808Namdi33SZRJgVt8lErk87hd0qNxdAY5vk9KPUmdNTLsMJ2+nWuNqgH6hPHijxOwi5TlaRERMZdepoq7LjLvW9QPpHtSDh28YSPSdWo4Dpc0kQlXttUu6KSmzMlelPNRPNafXK3tnAlyxTBGo1PEQymJWJAqLTWgEF4ai13QDjZnkcXR60XXRMu55fK2hoicND+rI9ienV0Q5ICM7RPNuEdiOTtd89cKO1CtD3wDiR+L3fy+PV+rSgz5uMYIXAetEmmHKV4NrIOxNJmzryoFcoCg9jjFYZqjUM3Mo//fC4Kx1r3lFhO6Md0pjcOzW91e3p4Qq7FKgxBisViKBJiqySVaLCCm711mLU0Pjz4RGyErUWamKr1CXaha8d90tbQsQyHkHf6aLtYYCsnUR+W/zjUFwIaPxjL03G8j/Csm+BqtD8YIoxdVSkMj8DMeVKrZ+LwM2FKi3+XMNYos1n8E+VY7HQKhqrWCMDzyVQdwal3iLKw4ropoGofgJ/jL8evbOCRRZ83GJOHqRgAK9jvhq16IeEYdGLx10W7CF2HDz/QmkcoDtpWtkvRCgPMV/Ze2r2+dujl8PHfY8kM6sWKPxPNww2vYBy1VnIn5x6FRBNNfh6e5I/jXkD1gCs906pCdXBP07288FnFq7NOKpasyVxpEACo7NAo/XwQQaME8ipVvnH0T5TDnhhkCLKrx5Z8N2gUKmfAfeTgOPs0EgQ0+mrK7tUJ7KsU1TBPLhS+DzqHA75IV/zOMbzaM1DhO++2E73bOwIZZ7JKWAJUFSJBudfedH1xMBvKFRAm8n1HOAASKipROmfTYglMDRHwgdtdxpqw==";
    const V2_VERIFYING_KEY: &str = "pQEHAlDhT6pmgI0FZSIiU2IWfklBAzgvBIECIFkFIBbbApFIVFL9EgnpDaEsWYfRqom3TLwR56Whg46wGMX+kAJmztiWJVNi+VwhviAmNQw2R+QGOr05LI6B/DkJ+24zlz8OiHRPz0iV4pi5fgeDrFlMws8dxQYogZvToAphh3Zwkq8VwNiNT9n0gw29DH9rhiA1S3d2uA3KprV3wL/+trhpUsf/gkFm2g96CL02BK9F4ydeU8/TQMBBNd5Z729dO73MS3qQOTGf86Qk2C1EtmpyEUzqDncvkLpkYrIlXlQbyAIr/7G4XccC2xLnkWm5nPeivBOHc0jwR2nyit7UfVLDc1uzF/O73M677Z332CPQd8LeH6NHudy1TS2Orv1ecWPmfFrY2iwpiIYv/H3CGwJeXeyEWDrFKpi1S/gN5/7t1OVgZKzpdiUrKhDS5e45gtg9jyufSDFVL6++6ZH1kiTXf33sPOQCu/wAUIysE6nUV8vrwZmkAJgOPKMkksifBX+txq/twJPY+Ms42atoONCljSTui9+c/W88h4GzNt6iifr1BlMyWqvE47/eOrU5Nnj4fxwXbjJXQMA1mAImP7qLUy2je9Qr/fbqNGmCjNlI8WqK62FzGTIWLu28+Z5CMk2fMFquojnB+cefiUie7VDE7ebQ3O+Gwwo4QFKlMr+QhCnwuDM0udrJphBjO3BPWmoSzVJN6ndGmaJ9q7eWY1+XG+Tdb9sH2MeFKIrBVGgz82vn+vN3dBa5fsaBBq+VFD1TwEm+nieekEh8K94Y2RxSaAIazvZrYc+1yrYMe8Ng7BXZOKJ6LnW/i94qGsAzO9LybLRa22DPn7oKkr1Ak784yon33Gnm+FTBRPOUyC7ptCndFPIHrVaQ5A+uwaptIhIb+xf8EPovCK0zT1M1qWphu2qfCjT93zjWet0wKGjikIaVcehmIxhbCVn1UZJ28ml/vpnGUyub9rFkK1lGIVEs/Zj25+aN42fNsVzxtZJwIrQDveQ1leqZtdYECxjVMQDJRv13LRztojcJiWPlsfvGXIbH2JIgoZACI/XNfRH3ifr2+j5Qmr/zSgCYJnpMZPa1S0hNEZSK9y+7cbJPUupvYr/S5H+rS/bD1KhJWzOpP7oVUMPkKd7X17X00Ho/WLxSmwkzyqORa/ON6K7/tPFmO/x+n/PKJnCCAVw8jHUDwnPDbQ97Ft924WIXVIEq8jV8lBAcBd5Clx33E+YzcA8B2h7JMsgCjQP6WKIDC8o1K4XqtM5/d6XjyHWIlLdmfjXTP22J+k9TfT1g7t/muP7Es+MnlgIJFVPwg840Bz8lGSVNzXdhIh12xzbnF6IqxqqmPy+FPOaaW9h3fr9UE2O10OfzxG7Fz4yFf2oQuoRgTJqdwNES7IrCy/Xe9gtDgR4Q3VgfV6OhpU1Sh08+Kp6PsiiFGWd1HMLN+ioJpM+n6v7WsLkBZHPZgM6TaBRSsLomBoJC9sfIeB1gu6f2+pAIYF3BTwU9xK6wl++43jC6mOXtypWkeCtDbB3luFNc27QouR08pgAipUGUCXdGpg7/sgpxnxD0CwaN6j7/yZb18R27Ltej5y8QVvEOjimmIH+sijbkh8LPkX23pFTB5bUz8lvEXe92hUnfgRx2XpDza6yBNudQyUUtsZ6KbyIBP2q4IqrzM4s02bXthatBhW/Ar2uyFqanPmK8HTe+cz1i0H7cSNuHgPMIji41LR5UpJwdcAPcv/4slluyKimUvzXV0733IHCKuUwONw7TzXw+fQ4PkYNAuv4horzt2D0=";
    const V2_SECURITY_STATE: &str = "hFgfpAE4LwMYPARQ4U+qZoCNBWUiIlNiFn5JQToAATh/AqBKoWd2ZXJzaW9uAlkJdDsOl100vYeeW7/w7HI6pIrT8fve/1CjwFDPfxIpsEeTTVSVaIcrDCb2sdS6DL6yaT8jAQfdNvFDcP9j+W3Yint5AU9G/VueXhoMzCyE0OZKKN5N+yupYYzvvQp2Kvl7liBo3FKz/e6T7oV3RJ31tD5j8qqKeS66jKauQqpFsHHGnIxmdwEOZVNDqruiKafXW6grKMFi1FAOsHGNtTIq+/jPNHxNrewfKAI76/Tlmt28qPk8jna9G3XqD0v5h2UPc9UqMgB1qPwQSQuONXU3N2HpBJ/Y82E4YI3F+bpzSg3niGpfbVUxPXrKyEwit5ORf5LE8t6Mi1jQvzJTehd7I8ZH3k6uanFoaxTe4unX1bBwWVL7U/ybAQVipSBBRCiaxgxCWTN/yAxVpRBGZYWLkaLF7ueW+8mA6D9+Z2/nF07neLP0fbm1iykuOw9N8W1PqwIzcBGfpZA86fP4CUeNpW1CYR7ESoHJwemvv1T4lhdq8CsTMjeAB6sJs6SWj3cYTvn6DyQdRUcU0tP+ttN+9NOgofROuuUPbAmk1tE+oGcXHYl/OV/7cATm4FC/+mOlUessBl3F82nFw8iNXXVA9afwW1UIJTJH3UVCjYJOiIlrrydJRxzOZeJfuGbaqR1nHfvJ+cfuLKXcWGlg+d7Pgd0Ag+zgpNCDGRx1/+zn4YUZZTgd7tPQH+qWCyNzAVGLUIgvDiVIM4vuLsi9eYFeYODwWMOc2rDGdflVTpvY1x+Bjlag6rfNikpclECIOHM755We4DdDBzvzG+Trv5Zj3WdJRQvpHmlr/FuRMYzUsFLRiVuzVHsd2cMHg4ePvOa1wsDU7SGrUJiONXLH0B0ZBXTEm6auNoCu8Hr8pjkSy8De9RjgyTlHK6M50qpTRPtQhRnyDCSTH1P6l7qHAKsF6X8E7VyByrPSmVu3oX7hqArPMu5ow3Rk6LF4iLqGS4V8KHE43YwVylhwE4VhWwLoeyif0JAIkxqaxc3OldbjPD6YYL0DzOY0HgSiHShnuNKBdrSbDamSN76DbBUIdiqWoeSarhMLdEzzb6824gsD/ukIVMvd5Q9RvbGasokLQA3x2fnrbzRSoYr1koZ5kXDyKhbwPFJ1gcN6XySjHRCePU09Dm7dbYRKhsZ5JG2Q4KoMMp44I83sbN2Wx6XvOIg4WkLUKDcJs27gyWheuRlvZR/VjKmfiMOrImq+5rluLcJsVbYl3gK06PFEjvew5qWW/lxCBDGysb4Ti9jgtFf+/AqpUWFoAfcbeYF8k3pZuDNQBt/OabTQLYFWqYLXI3iAhjO6Vyar9d2548FDD9vK8i1q9XlrkcfLNohypu+iWNOdZsE/0/P3RQdvbvwASTqlE8zoTMr/gzBjRA3TQjHvXgKQrHaC/A+b1US8oPov6Kg763oSwa/EAooqwwEwAOM7cr2tI/uaDcG9cMiwvOSKa7a8FDzaAAAyocTsYCNknIziKE1KPcCMlArZsveh1XL1Kka+8qMHO/ktYaxLch8IHYO7i+vkYAjBWkVo4GrYvSyD9Oo1w1O9b5jJ8Z7xL8xDP9x4roOarRSruSEm5JzHQcwtTgPcFalBlmW9T2NbeST20TK26rNhJstWZ3QpLbSpI1jmnK1teZXSA0apE57VKmPGX0yfpdhoySJDJ6ChYUrf0yingrdR4IrW/u4+Tu5iur28kRSLl7Y4l1HDhcKbj+rPR/6EPL8ZyxuveED5u4D59yZ/3lTuyx0I7oecpXtbKWxGNtMXafRItE18xPpC0Ubczf4EWzr29zrS0ll4Pk9Rr8P9PHFADGxbjzwq3jIKbihMUmbEpkAAlg6RR28mzip1kJ44zFiQ7Iu53pIjUZc/fsbZmThBs1y08xFMf9IV/XHCNznbGpxo2EG41eajIU60vTJBbv61f+K8MdTMWt+ID+DF4l7Ml4OmnjnmSd+nLG6R6Nump6dftSlA+lqHBC46c4gANJW5zJg9M04KHxUuNThnuwqpzMyCOCrWV/pmlAVoIczh0ipxVmPU6dWYfEnhEhar/UVP6IRN3ob5E1WsQUCK93SFKpPdBs2PxI3TN5vO2IDFKddoFVTcSaDhwRx5BmgyBb1svRUAXe9EQFdENHnv8tyGELuWhE5+tT3R+WavR9riE08OYKwxWlXPMTy773H8011h8IPCQrRnisHHR11ZaRokmETGugk4H4P/OUJXNh0Z+WAFMfvGLJyUAJP9cD1XovKETSypqM+4ybgWpEZAuJnljVdTu7ZvmtBkywBgQL5yUvD449dwKQwdescLPudWzxCZjoSOODBChhFiDUTbEsqt7Aes+eceo4TPlouzi7zkgYpy87hbCFlEsVNKMn+lxI2bWyxKOxuTORupLHu4MHJjum8IB0+SDyHLhzda6C8ogdeDPzjiLyWsCF1PWN3wKMURY2VfQs0w9Qb+RxUaxFHi81CMvEjSRWDEY3S8GoZb5vCy3x1NCcsa3V560fm7u2j7D8wKd6UaLl+Z24WYHCAgTPuYc+wY1pIPKlxIQ8ekbRQtfUXfcuHEbskmOuOWguX1V0+jWAYxr4M7busv/kXv7a8Mc9OWlEDbLsDjWGAgIOm6yPwV2BCluTTmiCuk8XQAWm9zhPcBnhc/5F6lOD9HrfRTZ0JkrrAbqftf5CQ1s30ZeUfOmOkUH8T/8tDFdJ4mgFDcSh4mEQkBo+ZGv5vBEeecNKqY4mzdmEfMtLTwgUfnHdBh3osmj9bymu/jCUgpN3j2rxDdlHrln+748EnUXbj6IJeFKBQhNG/qLXxpNNuWzQ1/DbYD1kNYAUpPEc19kmbqOJw4CowEPx7DFLrYQCowE6Zsf7zmf6ac2L8yozfY7WQpXryr+2Crjzi4X4B2NgtmDq8Xo6NQ6FSA62qKR7Bg167agu+JQf1WY+2iukEbRVNZ2UOdSESTpAdq25UDhGZ84KgLmODBXl/L8PM/Qdevhlg8h096yDX32Ad8IfWkvtOM8ap1As5nqbskdaMQ/OXIHt04iAfJadHKIp1af0H+WzsJMVL8iRGMaajCfqmZCUt0L/qhsP4JnpbKO+ZvBMUoicEfAJgGqUt/rKMaW99Tjb/MQbO7H2T9FkzXFgrX6AuEv3A++ktVCRASGiQoao+uw+Ht+glxdpWjxsnZ7QAMTFlqd4KHjpumys3S4+ryB0WKlcnU2O/8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAANFicw";
    const V2_MASTER_KEY_WRAPPED_USER_KEY: &str = "2.W/CaKBGDORFmNN1VKhOC5w==|B/QSjKI01CojAG2cSHrlpCuffdIJ9HAivHZSQLNgXGjM99zzPFKyTdZVykMDgbtXrJMC05SFBHXn6IyCfZojGt1ooTfkL18B9/EBVXYpEDU=|jqyQJx2Eb2uJvnqRfz0jyZvIxu9QWaeo3Kk+IlQzIBU=";
    const V2_ORG_KEY: &str = "4.N9AqZS+KxNeoHXgKuiJPpOLbHyNNXAE5FWbsQrnWyw4erh/i7mvyPTn5/BvZcRtQhdEz96ZFHOSgZC+FPTpEVgUQGRL+fNn5SIy91UEMZSW49dlDLe16ihElnBTYaOat/Bt/TzhWX4TVRFTFLaoKJxkOArnTRKmsIXRCLgEf58dwzQ0b4T7RGfdn9HoIUq+ODy/KdGg7OdGmu4m4alo8YKPeCdvkJS7ohiglw3+U8KruRTyQ1iMqpkcQFwz1R5gE5Gdc/AjhbXXmodwfPRO9MB5um3useQuPRV+8hW/rP4muGxteAcu4foyQB+36iAv+tHqgT9ZX/qii2Oq9dyNEFg==";

    fn client_for(server: &MockServer) -> SecretsManagerClient {
        SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            user_agent: "Bitwarden Rust-SDK [TEST]".into(),
            device_type: DeviceType::SDK,
            device_identifier: Some("test-device".to_string()),
            ..Default::default()
        }))
    }

    fn identity_response() -> serde_json::Value {
        serde_json::json!({
            "access_token": "member-token",
            "expires_in": 3600,
            "token_type": "Bearer",
            "scope": "api",
            "Key": MASTER_KEY_WRAPPED_USER_KEY,
            "PrivateKey": USER_PRIVATE_KEY,
            "AccountKeys": {
                "publicKeyEncryptionKeyPair": {
                    "wrappedPrivateKey": USER_PRIVATE_KEY,
                    "publicKey": USER_PUBLIC_KEY,
                    "Object": "publicKeyEncryptionKeyPair"
                },
                "Object": "privateKeys"
            },
            "Kdf": 0,
            "KdfIterations": 600000,
            "ForcePasswordReset": false,
            "UserDecryptionOptions": {
                "HasMasterPassword": true,
                "MasterPasswordUnlock": {
                    "Kdf": { "KdfType": 0, "Iterations": 600000 },
                    "MasterKeyEncryptedUserKey": MASTER_KEY_WRAPPED_USER_KEY,
                    "Salt": "test@bitwarden.com"
                }
            }
        })
    }

    fn identity_response_v2() -> serde_json::Value {
        let mut response = identity_response();
        response["Key"] = V2_MASTER_KEY_WRAPPED_USER_KEY.into();
        response["PrivateKey"] = V2_PRIVATE_KEY.into();
        response["AccountKeys"] = serde_json::json!({
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": V2_PRIVATE_KEY,
                "publicKey": V2_PUBLIC_KEY,
                "signedPublicKey": V2_SIGNED_PUBLIC_KEY,
                "Object": "publicKeyEncryptionKeyPair"
            },
            "signatureKeyPair": {
                "wrappedSigningKey": V2_SIGNING_KEY,
                "verifyingKey": V2_VERIFYING_KEY,
                "Object": "signatureKeyPair"
            },
            "securityState": {
                "securityState": V2_SECURITY_STATE,
                "securityVersion": 2
            },
            "Object": "privateKeys"
        });
        response["UserDecryptionOptions"]["MasterPasswordUnlock"]["MasterKeyEncryptedUserKey"] =
            V2_MASTER_KEY_WRAPPED_USER_KEY.into();
        response
    }

    fn password_request() -> MemberLoginRequest {
        MemberLoginRequest {
            client_id: "user.060000fb-0922-4dd3-b170-6e15cb5df8c8".to_string(),
            client_secret: "secret".to_string(),
            unlock: MemberUnlock::MasterPassword {
                password: "asdfasdfasdf".to_string(),
            },
        }
    }

    async fn mount_identity(server: &MockServer, response: serde_json::Value) {
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn login_member_sends_the_api_key_and_device_to_identity() {
        let server = MockServer::start().await;
        mount_identity(&server, identity_response()).await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": []
            })))
            .mount(&server)
            .await;

        let client = SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            device_identifier: Some("my-device".to_string()),
            ..Default::default()
        }));
        client.login_member(&password_request()).await.unwrap();

        let requests = server.received_requests().await.unwrap();
        let body: HashMap<String, String> =
            serde_urlencoded::from_bytes(&requests[0].body).unwrap();
        assert_eq!(body["grant_type"], "client_credentials");
        assert_eq!(body["scope"], "api");
        assert_eq!(
            body["client_id"],
            "user.060000fb-0922-4dd3-b170-6e15cb5df8c8"
        );
        assert_eq!(body["client_secret"], "secret");
        assert_eq!(body["deviceType"], "SDK");
        assert_eq!(body["deviceIdentifier"], "my-device");
        assert_eq!(body["deviceName"], DEVICE_NAME);
    }

    #[tokio::test]
    async fn login_member_without_master_password_fails() {
        let server = MockServer::start().await;
        let mut response = identity_response();
        response["UserDecryptionOptions"] = serde_json::json!({ "HasMasterPassword": false });
        mount_identity(&server, response).await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::NoMasterPassword)
        ));
    }

    #[tokio::test]
    async fn login_member_with_forced_password_reset_fails() {
        let server = MockServer::start().await;
        let mut response = identity_response();
        response["ForcePasswordReset"] = serde_json::json!(true);
        mount_identity(&server, response).await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::PasswordResetRequired)
        ));
    }

    #[tokio::test]
    async fn login_member_without_account_keys_fails() {
        let server = MockServer::start().await;
        let mut response = identity_response();
        response.as_object_mut().unwrap().remove("AccountKeys");
        mount_identity(&server, response).await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": []
            })))
            .mount(&server)
            .await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::MissingAccountKeys)
        ));
    }

    #[tokio::test]
    async fn login_member_with_wrong_master_password_fails_to_unlock() {
        let server = MockServer::start().await;
        mount_identity(&server, identity_response()).await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": []
            })))
            .mount(&server)
            .await;

        let mut request = password_request();
        request.unlock = MemberUnlock::MasterPassword {
            password: "wrong-password".to_string(),
        };
        let err = client_for(&server)
            .login_member(&request)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::Unlock(_))
        ));
    }

    #[tokio::test]
    async fn login_member_with_master_password_loads_org_keys() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .and(matchers::body_string_contains(
                "grant_type=client_credentials",
            ))
            .and(matchers::body_string_contains(
                "client_id=user.060000fb-0922-4dd3-b170-6e15cb5df8c8",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(identity_response()))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .and(matchers::header("Authorization", "Bearer member-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": [
                    { "id": ORG_ID, "key": ORG_KEY },
                    { "id": "2bc9ac1e-f5aa-45f2-94bf-b181009709b8" }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_for(&server);
        let org_id: Uuid = ORG_ID.parse().unwrap();

        assert!(matches!(
            client.require_org_key(OrganizationId::new(org_id)),
            Err(SecretsManagerError::MissingOrganizationKey(_))
        ));

        let response = client.login_member(&password_request()).await.unwrap();

        assert_eq!(response.organization_ids, vec![org_id]);
        assert!(client.require_org_key(OrganizationId::new(org_id)).is_ok());
    }

    #[tokio::test]
    async fn login_member_with_rejected_api_key_fails() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client",
                "error_description": "invalid_client"
            })))
            .mount(&server)
            .await;

        let err = client_for(&server)
            .login_member(&password_request())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::ApiKey(
                ApiKeyLoginError::InvalidApiKey
            ))
        ));
    }

    #[test]
    fn debug_redacts_secrets() {
        let request = password_request();
        let debug = format!("{request:?}");
        assert!(debug.contains("user.060000fb-0922-4dd3-b170-6e15cb5df8c8"));
        assert!(!debug.contains("secret"));
        assert!(!debug.contains("asdfasdfasdf"));
    }

    #[test]
    fn unlock_is_an_externally_tagged_camel_case_enum() {
        let unlock: MemberUnlock = serde_json::from_value(serde_json::json!({
            "masterPassword": { "password": "asdfasdfasdf" }
        }))
        .unwrap();
        assert!(matches!(
            unlock,
            MemberUnlock::MasterPassword { password } if password == "asdfasdfasdf"
        ));

        assert!(
            serde_json::from_value::<MemberUnlock>(serde_json::json!({
                "keyConnector": {}
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn login_member_sends_the_sdk_device_type_and_client_version_to_identity() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/identity/connect/token"))
            .and(matchers::header("Bitwarden-Client-Version", "2026.10.1"))
            .and(matchers::header("Device-Type", "21"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_client"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            bitwarden_client_version: Some("2026.10.1".to_string()),
            device_type: DeviceType::WindowsDesktop,
            device_identifier: Some("test-device".to_string()),
            ..Default::default()
        }));
        assert!(client.login_member(&password_request()).await.is_err());
    }

    #[tokio::test]
    async fn login_member_without_device_identifier_fails_before_contacting_the_server() {
        let server = MockServer::start().await;
        Mock::given(matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;

        let client = SecretsManagerClient::new(Some(ClientSettings {
            identity_url: format!("http://{}/identity", server.address()),
            api_url: format!("http://{}/api", server.address()),
            ..Default::default()
        }));
        let err = client.login_member(&password_request()).await.unwrap_err();
        assert!(matches!(
            err,
            SecretsManagerError::MemberLogin(MemberLoginError::MissingDeviceIdentifier)
        ));
    }

    #[tokio::test]
    async fn login_member_with_v2_account_loads_org_keys() {
        let server = MockServer::start().await;
        mount_identity(&server, identity_response_v2()).await;
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/api/accounts/profile"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "profile",
                "id": "060000fb-0922-4dd3-b170-6e15cb5df8c8",
                "organizations": [{ "id": ORG_ID, "key": V2_ORG_KEY }]
            })))
            .mount(&server)
            .await;

        let client = client_for(&server);
        let org_id: Uuid = ORG_ID.parse().unwrap();

        let response = client.login_member(&password_request()).await.unwrap();

        assert_eq!(response.organization_ids, vec![org_id]);
        assert!(client.require_org_key(OrganizationId::new(org_id)).is_ok());
    }
}
