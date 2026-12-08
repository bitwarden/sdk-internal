//! serde DTOs for every 1Password endpoint.
//!
//! These carry only the fields the client reads. serde ignores everything else on the wire, so the
//! structs stay small while remaining forward compatible with the full server responses.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The JSON "opdata" envelope as it appears on the wire.
///
/// It is also serialized back to the server as the request body of the encrypted POST endpoints.
#[derive(Debug, Deserialize, Serialize)]
pub(super) struct EncryptedEnvelope {
    pub kid: String,
    pub enc: String,
    pub cty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iv: Option<String>,
    pub data: String,
}

/// An RSA private key JWK as it appears on the wire.
///
/// Extra JWK members (`dp`, `dq`, `qi`, `alg`, `kty`, `ext`) are ignored: the CRT values are
/// recomputed from `p` and `q` when the key is built.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct RsaKeyJwk {
    pub kid: String,
    pub e: String,
    pub n: String,
    pub p: String,
    pub q: String,
    pub d: String,
}

/// The decrypted AES key JSON.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub(super) struct AesKeyJson {
    pub kid: String,
    pub k: String,
}

/// The `v1/account/keysets` payload.
#[derive(Debug, Deserialize)]
pub(super) struct KeysetsInfo {
    pub keysets: Vec<KeysetInfo>,
}

/// A single keyset.
#[derive(Debug, Deserialize)]
pub(super) struct KeysetInfo {
    pub uuid: String,
    #[serde(default, rename = "encryptedBy")]
    pub encrypted_by: String,
    pub sn: i64,
    #[serde(rename = "encSymKey")]
    pub enc_sym_key: KeyDerivationInfo,
    #[serde(rename = "encPriKey")]
    pub enc_pri_key: EncryptedEnvelope,
}

/// An encrypted symmetric key envelope that additionally carries the KDF parameters for the master
/// keyset (`alg`/`p2s`/`p2c`).
#[derive(Debug, Deserialize)]
pub(super) struct KeyDerivationInfo {
    pub kid: String,
    pub enc: String,
    pub cty: String,
    #[serde(default)]
    pub iv: Option<String>,
    pub data: String,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub p2s: Option<String>,
    #[serde(default)]
    pub p2c: u32,
}

impl KeyDerivationInfo {
    /// The envelope half, without the KDF parameters.
    pub(super) fn envelope(&self) -> EncryptedEnvelope {
        EncryptedEnvelope {
            kid: self.kid.clone(),
            enc: self.enc.clone(),
            cty: self.cty.clone(),
            iv: self.iv.clone(),
            data: self.data.clone(),
        }
    }
}

/// Response from `v2/auth/methods`.
///
/// `userUuid` and `signInAddress` are only needed for an SSO login, and the server may leave them
/// out.
#[derive(Debug, Deserialize)]
pub(super) struct LoginInfo {
    #[serde(rename = "userUuid")]
    pub user_uuid: Option<String>,
    #[serde(rename = "signInAddress")]
    pub sign_in_address: Option<String>,
    #[serde(rename = "authMethods")]
    pub auth_methods: Vec<AuthMethod>,
}

/// A single auth method offered for an account.
#[derive(Debug, Deserialize)]
pub(super) struct AuthMethod {
    #[serde(rename = "type")]
    pub kind: String,
}

/// Response from `v3/auth/sso/oidc/start`.
#[derive(Debug, Deserialize)]
pub(super) struct SsoLoginUrl {
    #[serde(rename = "authRedirect")]
    pub auth_redirect: String,
}

/// Response from `v3/auth/sso/oidc/verify`.
///
/// `type` is `device_not_enrolled` for a device the server has not seen, which every import is.
#[derive(Debug, Deserialize)]
pub(super) struct SsoSession {
    #[serde(rename = "type")]
    pub state: String,
    pub user: SsoUser,
    #[serde(rename = "ssoAuth")]
    pub sso_auth: SsoAuth,
}

/// The user an SSO login authenticated.
#[derive(Debug, Deserialize)]
pub(super) struct SsoUser {
    /// Goes into the header of every request that follows.
    #[serde(rename = "sessionUuid")]
    pub session_uuid: String,
}

/// What the identity provider login earned: a token to sign in with.
#[derive(Debug, Deserialize)]
pub(super) struct SsoAuth {
    #[serde(rename = "signInTokenDetails")]
    pub sign_in_token_details: SignInTokenDetails,
}

/// The sign-in token, a bearer credential for the login after the SSO step.
#[derive(Deserialize)]
pub(super) struct SignInTokenDetails {
    pub token: Zeroizing<String>,
}

impl fmt::Debug for SignInTokenDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInTokenDetails").finish_non_exhaustive()
    }
}

/// Response from `v3/auth/start`.
///
/// `status` drives the state machine: `ok` carries the SRP parameters, while
/// `device-not-registered` and `device-deleted` ask the client to (re)authorize the device and
/// retry.
#[derive(Debug, Deserialize)]
pub(super) struct NewSession {
    pub status: String,
    #[serde(rename = "sessionID")]
    pub session_id: String,
    #[serde(rename = "accountKeyFormat")]
    pub key_format: Option<String>,
    #[serde(rename = "accountKeyUuid")]
    pub key_uuid: Option<String>,
    #[serde(rename = "userAuth")]
    pub auth: Option<UserAuth>,
}

/// The SRP parameters carried by a successful `NewSession`.
#[derive(Debug, Deserialize)]
pub(super) struct UserAuth {
    pub method: String,
    #[serde(rename = "alg")]
    pub algorithm: String,
    pub iterations: u32,
    pub salt: String,
}

/// Response from `v1/device`, `v1/device/{uuid}/reauthorize` and the CPace `msgb` and `tagb`.
#[derive(Debug, Deserialize)]
pub(super) struct SuccessStatus {
    pub success: i32,
}

/// Response from `v2/auth` (the SRP A -> B exchange).
#[derive(Debug, Deserialize)]
pub(super) struct AForB {
    #[serde(rename = "userB")]
    pub b: String,
}

/// Response from `v2/auth/confirm-key`.
#[derive(Debug, Deserialize)]
pub(super) struct ServerHash {
    #[serde(rename = "serverVerifyHash")]
    pub server_verify_hash: String,
}

/// Response from `v2/auth/complete` (decrypted).
#[derive(Debug, Deserialize)]
pub(super) struct AuthComplete {
    pub mfa: Option<MfaInfo>,
}

/// The set of 2FA methods enabled for an account.
///
/// Only the enabled flags are modelled: TOTP is the one interactive method implemented, so the
/// per-method parameters (WebAuthn challenge, Duo host, and so on) are not read.
#[derive(Debug, Deserialize)]
pub(super) struct MfaInfo {
    #[serde(rename = "totp")]
    pub google_auth: Option<BasicMfa>,
    #[serde(rename = "webAuthn")]
    pub web_authn: Option<BasicMfa>,
    pub duo: Option<BasicMfa>,
    #[serde(rename = "dsecret")]
    pub remember_me: Option<BasicMfa>,
}

impl MfaInfo {
    /// Whether TOTP (Google Authenticator) is enabled, the only interactive method supported.
    pub(super) fn totp_enabled(&self) -> bool {
        self.google_auth.as_ref().is_some_and(|f| f.enabled)
    }

    /// Names of the enabled 2FA methods, in the order 1Password reports them.
    pub(super) fn enabled_methods(&self) -> Vec<&'static str> {
        let mut methods = Vec::new();
        for (factor, name) in [
            (&self.google_auth, "TOTP"),
            (&self.web_authn, "WebAuthn"),
            (&self.duo, "Duo"),
            (&self.remember_me, "remember-me"),
        ] {
            if factor.as_ref().is_some_and(|f| f.enabled) {
                methods.push(name);
            }
        }
        methods
    }
}

/// The `{ "enabled": bool }` shared by every 2FA method entry.
#[derive(Debug, Deserialize)]
pub(super) struct BasicMfa {
    pub enabled: bool,
}

/// Response from `v3/device/enrollments`.
#[derive(Debug, Deserialize)]
pub(super) struct SsoEnrollInfo {
    #[serde(rename = "enrollmentUuid")]
    pub enrollment_uuid: String,
}

/// Response from `v3/device/enrollments/status`.
#[derive(Debug, Deserialize)]
pub(super) struct SsoEnrollStatus {
    pub status: String,
}

/// Response from `v3/device/enrollments/{uuid}/cpace/msga`.
#[derive(Debug, Deserialize)]
pub(super) struct CpaceMsgA {
    pub msga: String,
}

/// The CPace message from the enrolled device, base64 encoded inside the `msga` response of
/// `v3/device/enrollments/{uuid}/cpace/msga`.
#[derive(Debug, Deserialize)]
pub(super) struct MsgA {
    pub ya: String,
    pub ad: MsgAAd,
}

/// The associated data of a CPace message.
///
/// `session_id` is a JSON array of byte values, so an element above 255 fails to parse.
#[derive(Debug, Deserialize)]
pub(super) struct MsgAAd {
    pub version: i32,
    pub salt: String,
    pub session_id: Vec<u8>,
}

/// Response from `v3/device/enrollments/{uuid}/cpace/taga`.
#[derive(Debug, Deserialize)]
pub(super) struct CpaceTagA {
    pub taga: String,
}

/// Response from `v3/device/enrollments/{uuid}/share/credentials`.
#[derive(Debug, Deserialize)]
pub(super) struct SharedCredentials {
    #[serde(rename = "encCreds")]
    pub encrypted_credentials: EncryptedEnvelope,
}

/// The credentials the enrolled device hands over, decrypted from the `encCreds` of
/// `v3/device/enrollments/{uuid}/share/credentials`.
///
/// Deliberately not `Debug`: it holds the SRP `x` and the account unlock key. The secrets are
/// `Zeroizing` field by field, so a bundle that fails to parse halfway is wiped too.
#[derive(Deserialize)]
pub(super) struct CredentialBundle {
    pub srpx: Zeroizing<String>,
    pub auk: Auk,
}

/// The account unlock key in the shape of a JWK, of which only the key is read. Deliberately not
/// `Debug`.
#[derive(Deserialize)]
pub(super) struct Auk {
    pub k: Zeroizing<String>,
}

/// A server error body.
#[derive(Debug, Deserialize)]
pub(super) struct ErrorResponse {
    #[serde(rename = "errorCode")]
    pub code: i32,
    #[serde(rename = "errorMessage")]
    pub message: String,
}

/// A server failure body used by some endpoints instead of `Error`.
#[derive(Debug, Deserialize)]
pub(super) struct FailureReason {
    pub reason: String,
}

/// Response from `v1/account` (decrypted). Only the vault list is used.
#[derive(Debug, Deserialize)]
pub(super) struct AccountInfo {
    pub vaults: Vec<VaultInfo>,
}

/// A vault entry in the account info.
#[derive(Debug, Deserialize)]
pub(super) struct VaultInfo {
    pub uuid: String,
    #[serde(rename = "activeItemCount")]
    pub active_item_count: Option<u32>,
    #[serde(rename = "encAttrs")]
    pub enc_attrs: EncryptedEnvelope,
    pub access: Vec<VaultAccess>,
}

/// An access-control entry carrying the vault key encrypted for a key we may hold.
#[derive(Debug, Deserialize)]
pub(super) struct VaultAccess {
    pub acl: i32,
    #[serde(rename = "encVaultKey")]
    pub enc_vault_key: EncryptedEnvelope,
}

/// Decrypted vault attributes.
#[derive(Deserialize)]
pub(super) struct VaultAttributes {
    pub name: Option<String>,
}

/// A page of vault items. The last page is marked `batchComplete`.
#[derive(Debug, Deserialize)]
pub(super) struct VaultItemsBatch {
    #[serde(rename = "contentVersion")]
    pub version: i64,
    #[serde(rename = "batchComplete")]
    pub complete: bool,
    pub items: Option<Vec<VaultItem>>,
}

/// A single encrypted vault item.
#[derive(Debug, Deserialize)]
pub(super) struct VaultItem {
    pub uuid: String,
    #[serde(rename = "templateUuid")]
    pub template_uuid: String,
    pub trashed: String,
    #[serde(rename = "encOverview")]
    pub enc_overview: EncryptedEnvelope,
    #[serde(rename = "encDetails")]
    pub enc_details: EncryptedEnvelope,
}

/// A decrypted item overview.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemOverview {
    pub title: Option<String>,
    pub url: Option<String>,
    #[serde(rename = "URLs")]
    pub urls: Option<Vec<VaultItemUrl>>,
    pub tags: Option<Vec<String>>,
}

/// A URL entry in an item overview.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemUrl {
    #[serde(rename = "u")]
    pub url: Option<String>,
}

/// Decrypted item details.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemDetails {
    #[serde(rename = "notesPlain")]
    pub note: Option<String>,
    pub fields: Option<Vec<VaultItemField>>,
    pub sections: Option<Vec<VaultItemSection>>,
    /// The secret of a Password-category item, which carries no `fields`.
    pub password: Option<String>,
}

/// A designation-based login field (username/password).
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemField {
    pub designation: Option<String>,
    pub value: Option<String>,
    pub name: Option<String>,
    /// `T` for text, `P` for password.
    #[serde(rename = "type")]
    pub kind: Option<String>,
}

/// A section of fields. Bitwarden custom fields are a flat list, so only the fields are read.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemSection {
    pub fields: Option<Vec<VaultItemSectionField>>,
}

/// A field inside a section. The value `v` can be any JSON type.
#[derive(Deserialize)]
pub struct VaultItemSectionField {
    #[serde(rename = "n")]
    pub id: Option<String>,
    #[serde(rename = "t")]
    pub name: Option<String>,
    #[serde(rename = "v")]
    pub value: Option<serde_json::Value>,
    #[serde(rename = "k")]
    pub kind: Option<String>,
    #[serde(rename = "a")]
    pub attributes: Option<VaultItemFieldAttributes>,
}

/// Extra attributes on a section field.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItemFieldAttributes {
    #[serde(rename = "sshKeyAttributes")]
    pub ssh_key: Option<SshKeyAttributes>,
}

/// The SSH key material carried on a `sshKey` field.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SshKeyAttributes {
    #[serde(rename = "privateKey")]
    pub private_key: Option<String>,
    #[serde(rename = "publicKey")]
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}

// The value of a section field can be any JSON type, which has no `Zeroize`, so this one is
// written by hand: strings are overwritten wherever they sit in the value.
impl Zeroize for VaultItemSectionField {
    fn zeroize(&mut self) {
        self.id.zeroize();
        self.name.zeroize();
        if let Some(value) = &mut self.value {
            zeroize_json(value);
        }
        self.value = None;
        self.kind.zeroize();
        self.attributes.zeroize();
    }
}

impl Drop for VaultItemSectionField {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultItemSectionField {}

/// Overwrites every string in a JSON value, object keys included, and leaves null behind.
fn zeroize_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => text.zeroize(),
        serde_json::Value::Array(items) => items.iter_mut().for_each(zeroize_json),
        serde_json::Value::Object(map) => {
            for (mut key, mut item) in std::mem::take(map) {
                key.zeroize();
                zeroize_json(&mut item);
            }
        }
        _ => {}
    }
    *value = serde_json::Value::Null;
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn a_section_field_is_emptied_including_its_json_value() {
        let mut field: VaultItemSectionField = serde_json::from_str(
            r#"{"n":"id","t":"Secret","v":{"concealed":"hunter2","list":["a",{"b":"c"}]},"k":"concealed"}"#,
        )
        .expect("a section field");
        assert!(field.value.is_some());

        field.zeroize();

        assert!(field.id.is_none());
        assert!(field.name.is_none());
        assert!(field.value.is_none());
        assert!(field.kind.is_none());
    }

    #[test]
    fn every_string_in_a_json_value_is_overwritten() {
        let mut value = serde_json::json!({"a": "secret", "b": ["x", {"c": "y"}], "n": 1});

        zeroize_json(&mut value);

        assert_eq!(value, serde_json::Value::Null);
    }

    #[test]
    fn details_are_emptied() {
        let mut details: VaultItemDetails = serde_json::from_str(
            r#"{"notesPlain":"note","password":"pw","fields":[{"value":"v"}]}"#,
        )
        .expect("item details");

        details.zeroize();

        assert!(details.note.is_none());
        assert!(details.password.is_none());
        assert!(details.fields.is_none());
    }
}
