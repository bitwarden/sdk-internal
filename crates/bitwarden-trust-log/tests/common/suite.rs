//! A suite with small, deterministic keys and signatures. They are not secure: whoever knows a
//! public key can sign with it.
//!
//! ```text
//!  key          kind (1 byte) || key id (16 bytes) || number (4 bytes, big endian)
//!  key id       first 16 bytes of HASH("test-suite-key-id\0" || number)
//!  thumbprint   HASH("test-suite-thumbprint\0" || kind || number)
//!  signature    key id || HASH("test-suite-signature\0" || key || purpose || digest)
//! ```
//!
//! The key id in a signature is the one the signer used. A signature is also valid for the same key
//! under another id.
//!
//! `HASH` is SHA-256. A key of kind 0 can sign trust logs, and one of kind 1 cannot. The purpose is
//! one byte: 0 for links and 1 for epochs.

use bitwarden_crypto_primitives::sha256;
use bitwarden_trust_log::protocol::{
    InvalidSignatureError, KeyAlgorithm, KeyId, KeyIdentity, Purpose, SignError, Signer, Suite,
    Thumbprint,
};

const KEY_ID_DOMAIN: &[u8] = b"test-suite-key-id\0";
const THUMBPRINT_DOMAIN: &[u8] = b"test-suite-thumbprint\0";
const SIGNATURE_DOMAIN: &[u8] = b"test-suite-signature\0";

const KEY_ID_SIZE: usize = 16;
const KEY_SIZE: usize = 1 + KEY_ID_SIZE + 4;
const SIGNATURE_SIZE: usize = KEY_ID_SIZE + 32;

/// Keys and signatures for tests.
#[derive(Clone, Debug, PartialEq)]
pub struct TestSuite;

/// Whether a key can sign trust logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Supported,
    Unsupported,
}

impl Kind {
    fn as_byte(self) -> u8 {
        match self {
            Kind::Supported => 0,
            Kind::Unsupported => 1,
        }
    }
}

/// A signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestKey(TestVerifyingKey);

/// A public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestVerifyingKey {
    kind: Kind,
    id: KeyId,
    number: u32,
}

/// The bytes of a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestSignature(pub [u8; SIGNATURE_SIZE]);

impl TestKey {
    /// Returns the key with this number.
    pub fn new(number: u32) -> Self {
        Self::with_kind(number, Kind::Supported)
    }

    pub fn with_kind(number: u32, kind: Kind) -> Self {
        let hash = sha256::digest(&[KEY_ID_DOMAIN, &number.to_be_bytes()].concat());
        let (id, _) = hash.split_first_chunk().unwrap();

        Self(TestVerifyingKey {
            kind,
            id: KeyId::from_bytes(*id),
            number,
        })
    }

    /// Returns the same key material under another id.
    pub fn with_id(self, id: KeyId) -> Self {
        Self(TestVerifyingKey { id, ..self.0 })
    }

    pub fn id(&self) -> KeyId {
        self.0.id
    }

    pub fn to_verifying_key(self) -> TestVerifyingKey {
        self.0
    }

    pub fn thumbprint(&self) -> Thumbprint {
        self.0.thumbprint()
    }

    pub fn sign(&self, purpose: Purpose, digest: &[u8; 32]) -> TestSignature {
        self.0.signature(purpose, digest)
    }
}

impl TestVerifyingKey {
    pub fn to_bytes(self) -> [u8; KEY_SIZE] {
        let mut bytes = [0; KEY_SIZE];
        bytes[0] = self.kind.as_byte();
        bytes[1..=KEY_ID_SIZE].copy_from_slice(self.id.as_bytes());
        bytes[1 + KEY_ID_SIZE..].copy_from_slice(&self.number.to_be_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let ([kind], rest) = bytes.split_first_chunk()?;
        let (id, number) = rest.split_first_chunk()?;

        Some(Self {
            kind: match kind {
                0 => Kind::Supported,
                1 => Kind::Unsupported,
                _ => return None,
            },
            id: KeyId::from_bytes(*id),
            number: u32::from_be_bytes(number.try_into().ok()?),
        })
    }

    fn thumbprint(&self) -> Thumbprint {
        let number = self.number.to_be_bytes();
        let hash = sha256::digest(&[THUMBPRINT_DOMAIN, &[self.kind.as_byte()], &number].concat());
        Thumbprint::from_bytes(hash)
    }

    fn signature(&self, purpose: Purpose, digest: &[u8; 32]) -> TestSignature {
        let purpose = match purpose {
            Purpose::TrustLogLink => 0,
            Purpose::CentralLogEpoch => 1,
        };
        let hash = sha256::digest(
            &[
                SIGNATURE_DOMAIN,
                self.to_bytes().as_slice(),
                &[purpose],
                digest,
            ]
            .concat(),
        );

        let mut signature = [0; SIGNATURE_SIZE];
        signature[..KEY_ID_SIZE].copy_from_slice(self.id.as_bytes());
        signature[KEY_ID_SIZE..].copy_from_slice(&hash);
        TestSignature(signature)
    }
}

impl Suite for TestSuite {
    type VerifyingKey = TestVerifyingKey;
    type Signature = TestSignature;

    // Other values than those of the Bitwarden suite.
    const SIGNATURE_ALGORITHM: KeyAlgorithm = KeyAlgorithm(10);
    const ENCRYPTION_ALGORITHM: KeyAlgorithm = KeyAlgorithm(11);

    fn hash(parts: &[&[u8]]) -> [u8; 32] {
        sha256::digest(&parts.concat())
    }

    fn identify(key: &TestVerifyingKey) -> Option<KeyIdentity> {
        if key.kind == Kind::Unsupported {
            return None;
        }

        Some(KeyIdentity {
            key_id: key.id,
            thumbprint: key.thumbprint(),
        })
    }

    fn encode_key(key: &TestVerifyingKey) -> Vec<u8> {
        key.to_bytes().to_vec()
    }

    fn decode_key(bytes: &[u8]) -> Option<TestVerifyingKey> {
        TestVerifyingKey::from_bytes(bytes)
    }

    fn signed_by(signature: &TestSignature) -> Option<KeyId> {
        let (id, _) = signature.0.split_first_chunk()?;
        Some(KeyId::from_bytes(*id))
    }

    fn verify(
        key: &TestVerifyingKey,
        signature: &TestSignature,
        purpose: Purpose,
        digest: &[u8; 32],
    ) -> Result<(), InvalidSignatureError> {
        let id = Self::signed_by(signature).ok_or(InvalidSignatureError)?;
        let signer = TestVerifyingKey { id, ..*key };
        if signer.signature(purpose, digest) != *signature {
            return Err(InvalidSignatureError);
        }
        Ok(())
    }
}

impl Signer<TestSuite> for TestKey {
    fn verifying_key(&self) -> Result<TestVerifyingKey, SignError> {
        Ok(self.0)
    }

    fn sign(&self, purpose: Purpose, digest: &[u8; 32]) -> Result<TestSignature, SignError> {
        Ok(self.0.signature(purpose, digest))
    }
}
