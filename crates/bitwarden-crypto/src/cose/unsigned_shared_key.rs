//! COSE encoding of [`UnsignedSharedKey`](crate::UnsignedSharedKey) to a composite ML-KEM
//! recipient, in direct key agreement mode
//! ([draft-ietf-cose-pqc-kem-01 §6.1](https://datatracker.ietf.org/doc/html/draft-ietf-cose-pqc-kem-01#section-6.1)):
//!
//! ```text
//! COSE_Encrypt (tag 96) [
//!   protected: {
//!     1 (alg):               3 (A256GCM),
//!     3 (content type):      legacy key or COSE_Key,
//!     CONTAINED_KEY_ID:      key ID of the shared key     ; absent for Aes256CbcKey
//!     SAFE_OBJECT_NAMESPACE: UnsignedSharedKey,
//!     SAFE_CONTENT_NAMESPACE: UnsignedSharedKeyNamespace,
//!   },
//!   unprotected: { 5 (iv): 12-byte nonce },
//!   ciphertext:  AES-256-GCM(CEK, shared key),
//!   recipients: [[
//!     protected:   { 1 (alg): ALG_MLKEM1024_P384, 4 (kid): key ID of the recipient key },
//!     unprotected: { KEM_CIPHERTEXT: mlkemCT || tradCT },
//!     ciphertext:  nil,
//!   ]],
//! ]
//!
//! CEK              = KMAC256(K = composite shared secret, X = COSE_KDF_Context, L = 256, S = "")
//! COSE_KDF_Context = [3 (A256GCM), [256, bstr(recipient protected header)]]
//! ```
//!
//! COSE_KDF_Context is the [RFC 9053 §5.2](https://www.rfc-editor.org/rfc/rfc9053#section-5.2)
//! structure without PartyUInfo and PartyVInfo
//! ([draft-ietf-cose-pqc-kem-01 §5](https://datatracker.ietf.org/doc/html/draft-ietf-cose-pqc-kem-01#section-5)).

use bitwarden_crypto_primitives::kmac256::kmac256;
use ciborium::Value;
use coset::{
    Algorithm, CborSerializable, CoseEncrypt, CoseEncryptBuilder, CoseRecipientBuilder, Header,
    HeaderBuilder, ProtectedHeader, TaggedCborSerializable,
    iana::{self, EnumI64},
};
use zeroize::Zeroizing;

use crate::{
    ContentFormat, CryptoError, EncodedSymmetricKey, SymmetricCryptoKey,
    UnsignedSharedKeyNamespace,
    cose::{
        ALG_MLKEM1024_P384, KEM_CIPHERTEXT, SafeObjectNamespace, extract_bytes,
        symmetric::CoseEncryptCipher,
    },
    hazmat::{
        composite_kem::{
            CompositeDecapsulationKey, CompositeEncapsulationKey, CompositeKem, MlKem1024EcdhP384,
        },
        symmetric_encryption::aes_gcm::{Aes256Gcm, KEY_SIZE, NONCE_SIZE},
    },
    keys::KeyId,
    safe::{
        decode_sealed_symmetric_key, extract_key_id,
        helpers::{
            extract_safe_content_namespace, extract_safe_object_namespace, set_safe_namespaces,
        },
        set_contained_key_id,
    },
};

type Kem = CompositeKem<MlKem1024EcdhP384>;

/// Content encryption algorithm.
const CONTENT_ALGORITHM: iana::Algorithm = iana::Algorithm::A256GCM;

/// A structurally valid COSE [`UnsignedSharedKey`](crate::UnsignedSharedKey).
pub(crate) struct ParsedSharedKey {
    cose_encrypt: CoseEncrypt,
    namespace: UnsignedSharedKeyNamespace,
    contained_key_id: Option<KeyId>,
    recipient_key_id: KeyId,
    kem_ciphertext: Vec<u8>,
}

impl ParsedSharedKey {
    /// Key ID of the shared key. `Aes256CbcKey` has none.
    pub(crate) fn contained_key_id(&self) -> Option<KeyId> {
        self.contained_key_id.clone()
    }

    /// Key ID of the recipient key.
    pub(crate) fn recipient_key_id(&self) -> KeyId {
        self.recipient_key_id.clone()
    }
}

/// Encapsulates `shared_key` to `recipient_key`, returning the tagged COSE_Encrypt bytes.
pub(crate) fn encapsulate(
    shared_key: &SymmetricCryptoKey,
    recipient_key: &CompositeEncapsulationKey<MlKem1024EcdhP384>,
    recipient_key_id: &KeyId,
    namespace: UnsignedSharedKeyNamespace,
) -> Result<Vec<u8>, CryptoError> {
    let (kem_ciphertext, shared_secret) = Kem::encapsulate(recipient_key)?;

    let recipient_protected = recipient_protected_header(recipient_key_id);
    let cek = derive_cek(
        shared_secret.as_slice(),
        &recipient_protected.clone().to_vec().map_err(unparseable)?,
    )?;
    let recipient = CoseRecipientBuilder::new()
        .protected(recipient_protected)
        .unprotected(recipient_unprotected_header(kem_ciphertext))
        .build();

    let (content_format, key_bytes) = match shared_key.to_encoded_raw() {
        EncodedSymmetricKey::BitwardenLegacyKey(bytes) => (
            ContentFormat::BitwardenLegacyKey,
            Zeroizing::new(bytes.to_vec()),
        ),
        EncodedSymmetricKey::CoseKey(bytes) => {
            (ContentFormat::CoseKey, Zeroizing::new(bytes.to_vec()))
        }
    };
    let protected = content_protected_header(content_format, shared_key.key_id(), namespace);

    let cose_encrypt = Aes256Gcm::encrypt_cose(
        CoseEncryptBuilder::new().add_recipient(recipient),
        protected,
        &key_bytes,
        &cek,
    );

    cose_encrypt.to_tagged_vec().map_err(unparseable)
}

/// Decapsulates the shared key in `parsed` with `private_key`.
///
/// Fails if `namespace` or `private_key_id` do not match the headers, or authentication fails.
pub(crate) fn decapsulate(
    parsed: &ParsedSharedKey,
    private_key: &CompositeDecapsulationKey<MlKem1024EcdhP384>,
    private_key_id: &KeyId,
    namespace: UnsignedSharedKeyNamespace,
) -> Result<SymmetricCryptoKey, CryptoError> {
    if parsed.namespace != namespace {
        return Err(CryptoError::KeyDecrypt);
    }
    if parsed.recipient_key_id != *private_key_id {
        return Err(CryptoError::WrongCoseKeyId);
    }

    let recipient = &parsed.cose_encrypt.recipients[0];
    let recipient_protected = recipient
        .protected
        .original_data
        .as_ref()
        .ok_or(CryptoError::UnparseableEncString)?;

    let shared_secret = Kem::decapsulate(private_key, &parsed.kem_ciphertext)?;
    let cek = derive_cek(shared_secret.as_slice(), recipient_protected)?;
    let key_bytes = Zeroizing::new(Aes256Gcm::decrypt_cose(&parsed.cose_encrypt, &cek)?);

    let key =
        decode_sealed_symmetric_key(&parsed.cose_encrypt.protected.header, key_bytes.to_vec())
            .map_err(|_| CryptoError::KeyDecrypt)?;
    if key.key_id() != parsed.contained_key_id {
        return Err(CryptoError::KeyDecrypt);
    }

    Ok(key)
}

/// Parses tagged COSE_Encrypt bytes produced by [`encapsulate`].
///
/// Accepts only the exact header layout [`encapsulate`] produces, in canonical encoding, with
/// exactly one recipient and no trailing bytes.
pub(crate) fn parse(data: &[u8]) -> Result<ParsedSharedKey, CryptoError> {
    let cose_encrypt = CoseEncrypt::from_tagged_slice(data).map_err(unparseable)?;
    if cose_encrypt.clone().to_tagged_vec().map_err(unparseable)? != data {
        return Err(CryptoError::UnparseableEncString);
    }

    // Content layer
    require_canonical(&cose_encrypt.protected)?;
    let protected = &cose_encrypt.protected.header;
    let content_format = match ContentFormat::try_from(protected) {
        Ok(format @ (ContentFormat::BitwardenLegacyKey | ContentFormat::CoseKey)) => format,
        _ => return Err(CryptoError::UnparseableEncString),
    };
    let contained_key_id =
        extract_key_id(protected).map_err(|_| CryptoError::UnparseableEncString)?;
    let namespace = extract_safe_content_namespace::<UnsignedSharedKeyNamespace>(protected)
        .map_err(|_| CryptoError::UnparseableEncString)?;
    if extract_safe_object_namespace(protected).ok() != Some(SafeObjectNamespace::UnsignedSharedKey)
        || *protected
            != content_protected_header(content_format, contained_key_id.clone(), namespace)
    {
        return Err(CryptoError::UnparseableEncString);
    }

    let unprotected = &cose_encrypt.unprotected;
    if unprotected.iv.len() != NONCE_SIZE
        || *unprotected != HeaderBuilder::new().iv(unprotected.iv.clone()).build()
        || cose_encrypt.ciphertext.is_none()
    {
        return Err(CryptoError::UnparseableEncString);
    }

    // Recipient layer
    let [recipient] = cose_encrypt.recipients.as_slice() else {
        return Err(CryptoError::UnparseableEncString);
    };
    if recipient.ciphertext.is_some() || !recipient.recipients.is_empty() {
        return Err(CryptoError::UnparseableEncString);
    }

    require_canonical(&recipient.protected)?;
    let recipient_key_id = KeyId::try_from(recipient.protected.header.key_id.as_slice())
        .map_err(|_| CryptoError::UnparseableEncString)?;
    if recipient.protected.header != recipient_protected_header(&recipient_key_id) {
        return Err(CryptoError::UnparseableEncString);
    }

    let kem_ciphertext = extract_bytes(&recipient.unprotected, KEM_CIPHERTEXT, "KEM ciphertext")
        .map_err(|_| CryptoError::UnparseableEncString)?;
    if kem_ciphertext.len() != Kem::CIPHERTEXT_LEN
        || recipient.unprotected != recipient_unprotected_header(kem_ciphertext.clone())
    {
        return Err(CryptoError::UnparseableEncString);
    }

    Ok(ParsedSharedKey {
        cose_encrypt,
        namespace,
        contained_key_id,
        recipient_key_id,
        kem_ciphertext,
    })
}

/// Derives the content encryption key from the composite shared secret and the serialized
/// recipient protected header.
fn derive_cek(
    shared_secret: &[u8],
    recipient_protected: &[u8],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    let context = Value::Array(vec![
        Value::from(CONTENT_ALGORITHM.to_i64()),
        Value::Array(vec![
            Value::from(8 * KEY_SIZE as u64),
            Value::Bytes(recipient_protected.to_vec()),
        ]),
    ]);
    let mut context_bytes = Vec::new();
    ciborium::into_writer(&context, &mut context_bytes)
        .map_err(|_| CryptoError::UnparseableEncString)?;

    let mut cek = Zeroizing::new([0u8; KEY_SIZE]);
    kmac256(shared_secret, &context_bytes, b"", cek.as_mut_slice());

    Ok(cek)
}

fn content_protected_header(
    content_format: ContentFormat,
    contained_key_id: Option<KeyId>,
    namespace: UnsignedSharedKeyNamespace,
) -> Header {
    let mut header = HeaderBuilder::from(content_format)
        .algorithm(CONTENT_ALGORITHM)
        .build();
    set_contained_key_id(&mut header, contained_key_id);
    set_safe_namespaces(
        &mut header,
        SafeObjectNamespace::UnsignedSharedKey,
        namespace,
    );

    header
}

fn recipient_protected_header(recipient_key_id: &KeyId) -> Header {
    HeaderBuilder::new()
        .algorithm_label(Algorithm::PrivateUse(ALG_MLKEM1024_P384))
        .key_id(recipient_key_id.into())
        .build()
}

fn recipient_unprotected_header(kem_ciphertext: Vec<u8>) -> Header {
    HeaderBuilder::new()
        .value(KEM_CIPHERTEXT, Value::Bytes(kem_ciphertext))
        .build()
}

/// Rejects a protected header whose serialized bytes are not its canonical encoding.
fn require_canonical(protected: &ProtectedHeader) -> Result<(), CryptoError> {
    let canonical = protected.header.clone().to_vec().map_err(unparseable)?;
    if protected.original_data.as_deref() != Some(canonical.as_slice()) {
        return Err(CryptoError::UnparseableEncString);
    }

    Ok(())
}

fn unparseable<E>(_: E) -> CryptoError {
    CryptoError::UnparseableEncString
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_cek_known_answer() {
        const SHARED_SECRET: [u8; 32] = [0x42; 32];

        // {1: -72000, 4: h'11...11'}
        let protected = recipient_protected_header(&KeyId::from([0x11; 16]))
            .to_vec()
            .unwrap();
        assert_eq!(
            hex::encode(&protected),
            "a2013a0001193f045011111111111111111111111111111111"
        );

        // [3, [256, h'<protected>']]
        let context = hex::decode(format!("8203821901005819{}", hex::encode(&protected))).unwrap();
        let mut expected = [0u8; KEY_SIZE];
        kmac256(&SHARED_SECRET, &context, b"", &mut expected);

        let cek = derive_cek(&SHARED_SECRET, &protected).unwrap();
        assert_eq!(cek.as_slice(), expected);
        assert_eq!(
            hex::encode(cek.as_slice()),
            "ee064f765e1e82670d098777264fc58ae5fd77ce699e34b38b866c2856e692bb"
        );
    }
}
