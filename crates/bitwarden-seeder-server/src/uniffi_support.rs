//! UniFFI support for the SDK types that this crate exports.
//!
//! Most of these exports are temporary. The SDK crates already export the types with their `uniffi`
//! feature, but that feature uses the workspace version of UniFFI, which `uniffi-bindgen-cs` does
//! not support yet. See the README for when to remove them.
//!
//! Types from crates without a `uniffi` feature, such as `OrganizationKeyPair`, need their export
//! here with any version of UniFFI.
//!
//! The `remote` macros export the SDK types themselves, not copies. They need the definition of
//! each type again, and the compiler checks it against the SDK type.

use std::{num::NonZeroU32, str::FromStr};

use bitwarden_api_api::models::{
    CipherDetailsResponseModel, CipherRequestModel, CollectionDetailsResponseModel,
    FolderRequestModel, FolderResponseModel,
};
use bitwarden_collections::collection::{Collection, CollectionId, CollectionType, CollectionView};
use bitwarden_core::{
    OrganizationId, UserId,
    auth::AuthRequestResponse,
    key_management::{
        MasterPasswordAuthenticationData, MasterPasswordUnlockData, SignedSecurityState,
        account_cryptographic_state::WrappedAccountCryptographicState,
    },
};
use bitwarden_crypto::{
    CryptoError, EncString, EncodingError, Kdf, KeyId, PublicKey, SignedPublicKey,
    SymmetricCryptoKey, UnsignedSharedKey,
};
use bitwarden_encoding::B64;
use bitwarden_organization_crypto_management::OrganizationKeyPair;
use bitwarden_vault::{
    Attachment, AttachmentEncryptResult, AttachmentView, CipherView, FolderAddEditRequest,
    FolderId, FolderView, SshKeyView,
};

use crate::VaultCryptoError;

type DateTime = chrono::DateTime<chrono::Utc>;
uniffi::custom_type!(DateTime, std::time::SystemTime, { remote });

uniffi::custom_type!(NonZeroU32, u32, {
    remote,
    try_lift: |val| Ok(NonZeroU32::new(val).ok_or(CryptoError::ZeroNumber)?),
    lower: |obj| obj.get(),
});

uniffi::custom_type!(B64, String, {
    remote,
    try_lift: |val| Ok(B64::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(KeyId, String, {
    remote,
    try_lift: |val| Ok(KeyId::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(EncString, String, {
    remote,
    try_lift: |val| Ok(EncString::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(SymmetricCryptoKey, String, {
    remote,
    try_lift: |val| Ok(SymmetricCryptoKey::try_from(val)?),
    lower: |obj| obj.to_base64().to_string(),
});

uniffi::custom_type!(SignedPublicKey, String, {
    remote,
    try_lift: |val| Ok(SignedPublicKey::from_str(&val)?),
    lower: |obj| obj.into(),
});

uniffi::custom_type!(PublicKey, String, {
    remote,
    try_lift: |val| Ok(PublicKey::from_str(&val).map_err(|_| EncodingError::InvalidBase64Encoding)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(UnsignedSharedKey, String, {
    remote,
    try_lift: |val| Ok(UnsignedSharedKey::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(SignedSecurityState, String, {
    remote,
    try_lift: |val| Ok(SignedSecurityState::from_str(&val)?),
    lower: |obj| obj.into(),
});

uniffi::custom_type!(OrganizationId, String, {
    remote,
    try_lift: |val| Ok(OrganizationId::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(UserId, String, {
    remote,
    try_lift: |val| Ok(UserId::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

uniffi::custom_type!(CollectionId, String, {
    remote,
    try_lift: |val| Ok(CollectionId::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

// Ciphers cross the FFI boundary in the JSON format of the SDK types. The format of the request
// model is the body that a client sends to the server.
uniffi::custom_type!(CipherView, String, {
    remote,
    try_lift: |val| Ok(serde_json::from_str(&val)?),
    lower: |obj| serde_json::to_string(&obj).expect("The cipher view is serializable"),
});

uniffi::custom_type!(CipherRequestModel, String, {
    remote,
    try_lift: |val| Ok(serde_json::from_str(&val)?),
    lower: |obj| serde_json::to_string(&obj).expect("The request model is serializable"),
});

uniffi::custom_type!(FolderId, String, {
    remote,
    try_lift: |val| Ok(FolderId::from_str(&val)?),
    lower: |obj| obj.to_string(),
});

// Server responses cross the FFI boundary as the JSON body that the server sends to a client.
// UniFFI returns the conversion error to the caller, if it is the error type of the function.
uniffi::custom_type!(CipherDetailsResponseModel, String, {
    remote,
    try_lift: |val| {
        Ok(serde_json::from_str(&val).map_err(|_| VaultCryptoError::InvalidResponse)?)
    },
    lower: |obj| serde_json::to_string(&obj).expect("The response model is serializable"),
});

uniffi::custom_type!(FolderResponseModel, String, {
    remote,
    try_lift: |val| {
        Ok(serde_json::from_str(&val).map_err(|_| VaultCryptoError::InvalidResponse)?)
    },
    lower: |obj| serde_json::to_string(&obj).expect("The response model is serializable"),
});

uniffi::custom_type!(CollectionDetailsResponseModel, String, {
    remote,
    try_lift: |val| {
        Ok(serde_json::from_str(&val).map_err(|_| VaultCryptoError::InvalidResponse)?)
    },
    lower: |obj| serde_json::to_string(&obj).expect("The response model is serializable"),
});

#[uniffi::remote(Enum)]
pub enum WrappedAccountCryptographicState {
    V1 {
        private_key: EncString,
    },
    V2 {
        private_key: EncString,
        signed_public_key: SignedPublicKey,
        signing_key: EncString,
        security_state: SignedSecurityState,
    },
}

#[uniffi::remote(Enum)]
pub enum Kdf {
    PBKDF2 {
        iterations: NonZeroU32,
    },
    Argon2id {
        iterations: NonZeroU32,
        memory: NonZeroU32,
        parallelism: NonZeroU32,
    },
}

#[uniffi::remote(Record)]
pub struct MasterPasswordAuthenticationData {
    pub kdf: Kdf,
    pub salt: String,
    pub master_password_authentication_hash: B64,
}

#[uniffi::remote(Record)]
pub struct MasterPasswordUnlockData {
    pub kdf: Kdf,
    pub master_key_wrapped_user_key: EncString,
    pub salt: String,
    pub contained_key_id: Option<KeyId>,
}

#[uniffi::remote(Record)]
pub struct OrganizationKeyPair {
    pub public_key: PublicKey,
    pub wrapped_private_key: EncString,
}

#[uniffi::remote(Record)]
pub struct AuthRequestResponse {
    pub private_key: B64,
    pub public_key: B64,
    pub fingerprint: String,
    pub access_code: String,
}

#[uniffi::remote(Record)]
pub struct FolderAddEditRequest {
    pub name: String,
}

#[uniffi::remote(Record)]
pub struct FolderRequestModel {
    pub name: String,
}

#[uniffi::remote(Record)]
pub struct FolderView {
    pub id: Option<FolderId>,
    pub name: String,
    pub revision_date: DateTime,
}

#[uniffi::remote(Enum)]
pub enum CollectionType {
    SharedCollection,
    DefaultUserCollection,
}

#[uniffi::remote(Record)]
pub struct CollectionView {
    pub id: Option<CollectionId>,
    pub organization_id: OrganizationId,
    pub name: String,
    pub external_id: Option<String>,
    pub hide_passwords: bool,
    pub read_only: bool,
    pub manage: bool,
    pub r#type: CollectionType,
    #[uniffi(default = None)]
    pub has_enabled_access_rule: Option<bool>,
}

#[uniffi::remote(Record)]
pub struct Collection {
    pub id: Option<CollectionId>,
    pub organization_id: OrganizationId,
    pub name: EncString,
    pub external_id: Option<String>,
    pub hide_passwords: bool,
    pub read_only: bool,
    pub manage: bool,
    pub default_user_collection_email: Option<String>,
    pub r#type: CollectionType,
    pub has_enabled_access_rule: Option<bool>,
}

#[uniffi::remote(Record)]
pub struct Attachment {
    pub id: Option<String>,
    pub url: Option<String>,
    pub size: Option<String>,
    pub size_name: Option<String>,
    pub file_name: Option<EncString>,
    pub key: Option<EncString>,
}

#[uniffi::remote(Record)]
pub struct AttachmentView {
    pub id: Option<String>,
    pub url: Option<String>,
    pub size: Option<String>,
    pub size_name: Option<String>,
    pub file_name: Option<String>,
    pub key: Option<SymmetricCryptoKey>,
}

#[uniffi::remote(Record)]
pub struct AttachmentEncryptResult {
    pub attachment: Attachment,
    pub contents: Vec<u8>,
}

#[uniffi::remote(Record)]
pub struct SshKeyView {
    pub private_key: String,
    pub public_key: String,
    pub fingerprint: String,
}

#[cfg(feature = "bitwarden-license")]
mod secrets_manager {
    use bitwarden_api_api::models::{
        AccessTokenCreateRequestModel, ProjectCreateRequestModel, ProjectResponseModel,
        SecretCreateRequestModel, SecretResponseModel, ServiceAccountCreateRequestModel,
        ServiceAccountResponseModel,
    };
    use bitwarden_sm::{
        projects::{ProjectCreateRequest, ProjectResponse},
        secrets::{SecretCreateRequest, SecretResponse},
        service_accounts::{ServiceAccountCreateRequest, ServiceAccountResponse},
    };
    use uuid::Uuid;

    use super::DateTime;
    use crate::SecretsManagerCryptoError;

    uniffi::custom_type!(Uuid, String, {
        remote,
        try_lift: |val| Ok(Uuid::parse_str(&val)?),
        lower: |obj| obj.to_string(),
    });

    // Crosses the FFI boundary as the JSON body that a client sends to the server.
    uniffi::custom_type!(SecretCreateRequestModel, String, {
        remote,
        try_lift: |val| Ok(serde_json::from_str(&val)?),
        lower: |obj| serde_json::to_string(&obj).expect("The request model is serializable"),
    });

    // Server responses cross the FFI boundary as the JSON body that the server sends to a client.
    // UniFFI returns the conversion error to the caller, if it is the error type of the function.
    uniffi::custom_type!(SecretResponseModel, String, {
        remote,
        try_lift: |val| {
            Ok(serde_json::from_str(&val).map_err(|_| SecretsManagerCryptoError::InvalidResponse)?)
        },
        lower: |obj| serde_json::to_string(&obj).expect("The response model is serializable"),
    });

    uniffi::custom_type!(ProjectResponseModel, String, {
        remote,
        try_lift: |val| {
            Ok(serde_json::from_str(&val).map_err(|_| SecretsManagerCryptoError::InvalidResponse)?)
        },
        lower: |obj| serde_json::to_string(&obj).expect("The response model is serializable"),
    });

    uniffi::custom_type!(ServiceAccountResponseModel, String, {
        remote,
        try_lift: |val| {
            Ok(serde_json::from_str(&val).map_err(|_| SecretsManagerCryptoError::InvalidResponse)?)
        },
        lower: |obj| serde_json::to_string(&obj).expect("The response model is serializable"),
    });

    #[uniffi::remote(Record)]
    pub struct SecretResponse {
        pub id: Uuid,
        pub organization_id: Uuid,
        pub project_id: Option<Uuid>,
        pub key: String,
        pub value: String,
        pub note: String,
        pub creation_date: DateTime,
        pub revision_date: DateTime,
    }

    #[uniffi::remote(Record)]
    pub struct ProjectResponse {
        pub id: Uuid,
        pub organization_id: Uuid,
        pub name: String,
        pub creation_date: DateTime,
        pub revision_date: DateTime,
    }

    #[uniffi::remote(Record)]
    pub struct ServiceAccountResponse {
        pub id: Uuid,
        pub organization_id: Uuid,
        pub name: String,
        pub creation_date: DateTime,
        pub revision_date: DateTime,
    }

    #[uniffi::remote(Record)]
    pub struct SecretCreateRequest {
        pub organization_id: Uuid,
        pub key: String,
        pub value: String,
        pub note: String,
        pub project_ids: Option<Vec<Uuid>>,
    }

    #[uniffi::remote(Record)]
    pub struct ProjectCreateRequest {
        pub organization_id: Uuid,
        pub name: String,
    }

    #[uniffi::remote(Record)]
    pub struct ProjectCreateRequestModel {
        pub name: String,
    }

    #[uniffi::remote(Record)]
    pub struct ServiceAccountCreateRequest {
        pub organization_id: Uuid,
        pub name: String,
    }

    #[uniffi::remote(Record)]
    pub struct ServiceAccountCreateRequestModel {
        pub name: String,
    }

    #[uniffi::remote(Record)]
    pub struct AccessTokenCreateRequestModel {
        pub name: String,
        pub encrypted_payload: String,
        pub key: String,
        pub expire_at: Option<String>,
    }
}

#[cfg(test)]
mod tests {
    use uniffi::{Lift, LiftArgsError, Lower, LowerReturn, RustCallError};

    use super::*;

    #[test]
    fn malformed_response_json_returns_a_typed_error() {
        let json = <String as Lower<crate::UniFfiTag>>::lower("{".to_string());
        let error = <FolderResponseModel as Lift<crate::UniFfiTag>>::try_lift(json).unwrap_err();

        let result = <Result<FolderView, VaultCryptoError> as LowerReturn<
            crate::UniFfiTag,
        >>::handle_failed_lift(LiftArgsError {
            arg_name: "response",
            error,
        });

        assert!(matches!(result, Err(RustCallError::Error(_))));
    }
}
