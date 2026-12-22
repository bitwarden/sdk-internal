//! COSE encoding of [`UnsignedSharedKey`](crate::UnsignedSharedKey) to a composite ML-KEM
//! recipient, in direct key agreement mode
//! ([draft-ietf-cose-pqc-kem-01 §6.1](https://datatracker.ietf.org/doc/html/draft-ietf-cose-pqc-kem-01#section-6.1)):
//!
//! ```text
//! COSE_Encrypt (tag 96) [
//!   protected: {
//!     1 (alg):               3 (A256GCM),
//!     3 (content type):      COSE_Key,
//!     CONTAINED_KEY_ID:      key ID of the shared key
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
    ContentFormat, CryptoError, PrivateKey, PublicKey, RawPrivateKey, RawPublicKey,
    SymmetricCryptoKey, UnsignedSharedKeyNamespace,
    cose::{
        ALG_MLKEM1024_P384, KEM_CIPHERTEXT, SafeObjectNamespace, extract_bytes,
        symmetric::CoseEncryptCipher,
    },
    error::UnsupportedOperationError,
    hazmat::{
        composite_kem::{CompositeKem, MlKem1024EcdhP384},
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
const CONTENT_ENCRYPTION_ALGORITHM: iana::Algorithm = iana::Algorithm::A256GCM;

/// A structurally valid COSE [`UnsignedSharedKey`](crate::UnsignedSharedKey).
pub(crate) struct ParsedSharedKey {
    cose_encrypt: CoseEncrypt,
    namespace: UnsignedSharedKeyNamespace,
    contained_key_id: KeyId,
    recipient_key_id: KeyId,
    kem_ciphertext: Vec<u8>,
}

impl ParsedSharedKey {
    /// Key ID of the shared key.
    pub(crate) fn contained_key_id(&self) -> KeyId {
        self.contained_key_id.clone()
    }

    /// Key ID of the recipient key.
    pub(crate) fn recipient_key_id(&self) -> KeyId {
        self.recipient_key_id.clone()
    }
}

/// Encapsulates `shared_key` to `recipient_key`, returning the tagged COSE_Encrypt bytes.
///
/// Fails with [`CryptoError::OperationNotSupported`] for an RSA `recipient_key`, and with
/// [`CryptoError::WrongKeyType`] for `Aes256CbcKey`, which has no key ID.
pub(crate) fn encapsulate(
    shared_key: &SymmetricCryptoKey,
    recipient_key: &PublicKey,
    namespace: UnsignedSharedKeyNamespace,
) -> Result<Vec<u8>, CryptoError> {
    let RawPublicKey::MlKem1024EcdhP384(encapsulation_key) = recipient_key.inner() else {
        return Err(CryptoError::OperationNotSupported(
            UnsupportedOperationError::EncryptionNotImplementedForKey,
        ));
    };
    let Some(contained_key_id) = shared_key.key_id() else {
        return Err(CryptoError::WrongKeyType);
    };

    let (kem_ciphertext, shared_secret) = Kem::encapsulate(encapsulation_key)?;

    let recipient_protected = recipient_protected_header(&recipient_key.key_id());
    let cek = derive_cek(
        shared_secret.as_slice(),
        &recipient_protected.clone().to_vec().map_err(unparseable)?,
    )?;
    let recipient = CoseRecipientBuilder::new()
        .protected(recipient_protected)
        .unprotected(recipient_unprotected_header(kem_ciphertext))
        .build();

    let key_bytes = Zeroizing::new(shared_key.to_cose_key()?.to_vec());
    let protected = content_protected_header(contained_key_id, namespace);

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
/// Fails with [`CryptoError::OperationNotSupported`] for an RSA `private_key`. Fails if
/// `namespace` or the key ID of `private_key` do not match the headers, or authentication fails.
pub(crate) fn decapsulate(
    parsed: &ParsedSharedKey,
    private_key: &PrivateKey,
    namespace: UnsignedSharedKeyNamespace,
) -> Result<SymmetricCryptoKey, CryptoError> {
    let RawPrivateKey::MlKem1024EcdhP384(decapsulation_key) = private_key.inner() else {
        return Err(CryptoError::OperationNotSupported(
            UnsupportedOperationError::DecryptionNotImplementedForKey,
        ));
    };
    if parsed.namespace != namespace {
        return Err(CryptoError::KeyDecrypt);
    }
    if parsed.recipient_key_id != private_key.key_id() {
        return Err(CryptoError::WrongCoseKeyId);
    }

    let recipient = &parsed.cose_encrypt.recipients[0];
    let recipient_protected = recipient
        .protected
        .original_data
        .as_ref()
        .ok_or(CryptoError::UnparseableUnsignedSharedKey)?;

    let shared_secret = Kem::decapsulate(decapsulation_key, &parsed.kem_ciphertext)?;
    let cek = derive_cek(shared_secret.as_slice(), recipient_protected)?;
    let key_bytes = Zeroizing::new(Aes256Gcm::decrypt_cose(&parsed.cose_encrypt, &cek)?);

    let key =
        decode_sealed_symmetric_key(&parsed.cose_encrypt.protected.header, key_bytes.to_vec())
            .map_err(|_| CryptoError::KeyDecrypt)?;
    if key.key_id().as_ref() != Some(&parsed.contained_key_id) {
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
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    }

    // Content layer
    require_canonical(&cose_encrypt.protected)?;
    let protected = &cose_encrypt.protected.header;
    let Ok(Some(contained_key_id)) = extract_key_id(protected) else {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    };
    let namespace = extract_safe_content_namespace::<UnsignedSharedKeyNamespace>(protected)
        .map_err(|_| CryptoError::UnparseableUnsignedSharedKey)?;
    if extract_safe_object_namespace(protected).ok() != Some(SafeObjectNamespace::UnsignedSharedKey)
        || *protected != content_protected_header(contained_key_id.clone(), namespace)
    {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    }

    let unprotected = &cose_encrypt.unprotected;
    if unprotected.iv.len() != NONCE_SIZE
        || *unprotected != HeaderBuilder::new().iv(unprotected.iv.clone()).build()
        || cose_encrypt.ciphertext.is_none()
    {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    }

    // Recipient layer
    let [recipient] = cose_encrypt.recipients.as_slice() else {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    };
    if recipient.ciphertext.is_some() || !recipient.recipients.is_empty() {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    }

    require_canonical(&recipient.protected)?;
    let recipient_key_id = KeyId::try_from(recipient.protected.header.key_id.as_slice())
        .map_err(|_| CryptoError::UnparseableUnsignedSharedKey)?;
    if recipient.protected.header != recipient_protected_header(&recipient_key_id) {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    }

    let kem_ciphertext = extract_bytes(&recipient.unprotected, KEM_CIPHERTEXT, "KEM ciphertext")
        .map_err(|_| CryptoError::UnparseableUnsignedSharedKey)?;
    if kem_ciphertext.len() != Kem::CIPHERTEXT_LEN
        || recipient.unprotected != recipient_unprotected_header(kem_ciphertext.clone())
    {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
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
        Value::from(CONTENT_ENCRYPTION_ALGORITHM.to_i64()),
        Value::Array(vec![
            Value::from(8 * KEY_SIZE as u64),
            Value::Bytes(recipient_protected.to_vec()),
        ]),
    ]);
    let mut context_bytes = Vec::new();
    ciborium::into_writer(&context, &mut context_bytes)
        .map_err(|_| CryptoError::UnparseableUnsignedSharedKey)?;

    let mut cek = Zeroizing::new([0u8; KEY_SIZE]);
    kmac256(shared_secret, &context_bytes, b"", cek.as_mut_slice())
        .expect("KEY_SIZE is above the KMAC256 minimum output length");

    Ok(cek)
}

fn content_protected_header(
    contained_key_id: KeyId,
    namespace: UnsignedSharedKeyNamespace,
) -> Header {
    let mut header = HeaderBuilder::from(ContentFormat::CoseKey)
        .algorithm(CONTENT_ENCRYPTION_ALGORITHM)
        .build();
    set_contained_key_id(&mut header, Some(contained_key_id));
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
    // coset serializes with the shortest CBOR encoding and the standard labels in a fixed order.
    // Other labels keep their decoded order; callers compare the header with the expected one.
    let canonical = protected.header.clone().to_vec().map_err(unparseable)?;
    if protected.original_data.as_deref() != Some(canonical.as_slice()) {
        return Err(CryptoError::UnparseableUnsignedSharedKey);
    }

    Ok(())
}

fn unparseable<E>(_: E) -> CryptoError {
    CryptoError::UnparseableUnsignedSharedKey
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PublicKeyEncryptionAlgorithm, SymmetricKeyAlgorithm};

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
        kmac256(&SHARED_SECRET, &context, b"", &mut expected).unwrap();

        let cek = derive_cek(&SHARED_SECRET, &protected).unwrap();
        assert_eq!(cek.as_slice(), expected);
        assert_eq!(
            hex::encode(cek.as_slice()),
            "ee064f765e1e82670d098777264fc58ae5fd77ce699e34b38b866c2856e692bb"
        );
    }

    const NAMESPACE: UnsignedSharedKeyNamespace = UnsignedSharedKeyNamespace::OrganizationKey;

    #[test]
    fn decapsulate_rejects_wrong_key_id() {
        let shared_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256Gcm);
        let private_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);
        let other_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);

        let encapsulated =
            encapsulate(&shared_key, &private_key.to_public_key(), NAMESPACE).unwrap();
        let parsed = parse(&encapsulated).unwrap();

        assert!(decapsulate(&parsed, &private_key, NAMESPACE).is_ok());
        assert!(matches!(
            decapsulate(&parsed, &other_key, NAMESPACE),
            Err(CryptoError::WrongCoseKeyId)
        ));
    }

    #[test]
    fn rejects_rsa_keys() {
        let shared_key = SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256Gcm);
        let rsa_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let composite_key = PrivateKey::make(PublicKeyEncryptionAlgorithm::MlKem1024EcdhP384);

        assert!(matches!(
            encapsulate(&shared_key, &rsa_key.to_public_key(), NAMESPACE),
            Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::EncryptionNotImplementedForKey
            ))
        ));

        let encapsulated =
            encapsulate(&shared_key, &composite_key.to_public_key(), NAMESPACE).unwrap();
        let parsed = parse(&encapsulated).unwrap();
        assert!(matches!(
            decapsulate(&parsed, &rsa_key, NAMESPACE),
            Err(CryptoError::OperationNotSupported(
                UnsupportedOperationError::DecryptionNotImplementedForKey
            ))
        ));
    }
}
