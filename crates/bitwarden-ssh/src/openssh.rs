//! OpenSSH private key encoding with ECDSA scalars as minimal `mpint`s.
//!
//! [RFC 4251 Section 5] forbids leading zero bytes in an `mpint`, and OpenSSH writes ECDSA scalars
//! that way, e.g. 31 bytes for a P-256 scalar whose first byte is zero. `ssh-key` 0.7.0 pads them
//! to the field size, changing the key's bytes on re-encoding. Backport of
//! <https://github.com/RustCrypto/SSH/pull/680>; remove once `ssh-key` ships it.
//!
//! ```text
//! "openssh-key-v1\0" | cipher | kdf | kdfoptions | nkeys | public key   <- `ssh-key` encoding
//! uint32 length
//! uint32 checkint | uint32 checkint                                      <- `ssh-key` encoding
//! string algorithm | string curve | string Q | mpint d                   <- minimal `mpint`
//! string comment | padding 1, 2, 3, ...
//! ```
//!
//! [RFC 4251 Section 5]: https://datatracker.ietf.org/doc/html/rfc4251#section-5

use ssh_key::{
    Comment, LineEnding, PrivateKey,
    encoding::{CheckedSum, Encode, EncodePem, MpintRef, Writer, pem::PemLabel},
    private::EcdsaKeypair,
    public::EcdsaPublicKey,
};

/// Magic bytes opening an OpenSSH private key ([PROTOCOL.key]).
///
/// [PROTOCOL.key]: https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.key
const AUTH_MAGIC: &[u8] = b"openssh-key-v1\0";

/// Block size of the `none` cipher, which the private section is padded to.
const BLOCK_SIZE: usize = 8;

/// Encoded size of a `uint32`.
const U32_LEN: usize = 4;

/// Padding bytes: 1, 2, 3, ... up to one block.
const PADDING_BYTES: [u8; BLOCK_SIZE] = [1, 2, 3, 4, 5, 6, 7, 8];

/// Encodes an unencrypted private key in OpenSSH format with `LF` line endings.
pub(crate) fn to_openssh(key: &PrivateKey) -> ssh_key::Result<String> {
    let (Some(keypair), false) = (key.key_data().ecdsa(), key.is_encrypted()) else {
        return Ok(key.to_openssh(LineEnding::LF)?.to_string());
    };

    // Reuse `ssh-key`'s header and checkint, which precede the scalar.
    let encoded = key.to_bytes()?;
    let header_len = [
        AUTH_MAGIC.len(),
        key.cipher().encoded_len()?,
        key.kdf().encoded_len()?,
        U32_LEN, // nkeys
        key.public_key().key_data().encoded_len_prefixed()?,
    ]
    .checked_sum()?;
    let checkint = read_checkint(&encoded, header_len + U32_LEN)?;

    let document = EcdsaDocument {
        header: &encoded[..header_len],
        checkint,
        keypair,
        comment: key.comment(),
    };

    Ok(document.encode_pem_string(LineEnding::LF)?)
}

/// Reads the checkint pair at `start`, failing unless both copies match.
fn read_checkint(encoded: &[u8], start: usize) -> ssh_key::encoding::Result<u32> {
    let read = |start: usize| {
        encoded
            .get(start..start.checked_add(U32_LEN)?)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u32::from_be_bytes)
    };

    let second = start.checked_add(U32_LEN).and_then(read);
    match (read(start), second) {
        (Some(first), Some(second)) if first == second => Ok(first),
        _ => Err(ssh_key::encoding::Error::Length),
    }
}

/// OpenSSH private key document holding an ECDSA keypair.
struct EcdsaDocument<'a> {
    header: &'a [u8],
    checkint: u32,
    keypair: &'a EcdsaKeypair,
    comment: &'a Comment,
}

impl EcdsaDocument<'_> {
    fn scalar(&self) -> ssh_key::encoding::Result<MpintRef<'_>> {
        let bytes = match self.keypair {
            EcdsaKeypair::NistP256 { private, .. } => private.as_slice(),
            EcdsaKeypair::NistP384 { private, .. } => private.as_slice(),
            EcdsaKeypair::NistP521 { private, .. } => private.as_slice(),
        };
        MpintRef::from_bytes(bytes)
    }

    /// Length of the private section before padding.
    fn unpadded_len(&self) -> ssh_key::encoding::Result<usize> {
        [
            2 * U32_LEN, // checkints
            self.keypair.algorithm().as_str().encoded_len()?,
            EcdsaPublicKey::from(self.keypair).encoded_len()?,
            self.scalar()?.encoded_len()?,
            self.comment.encoded_len()?,
        ]
        .checked_sum()
    }

    fn padding_len(&self) -> ssh_key::encoding::Result<usize> {
        Ok((BLOCK_SIZE - self.unpadded_len()? % BLOCK_SIZE) % BLOCK_SIZE)
    }
}

impl Encode for EcdsaDocument<'_> {
    fn encoded_len(&self) -> ssh_key::encoding::Result<usize> {
        [
            self.header.len(),
            U32_LEN, // private section length
            self.unpadded_len()?,
            self.padding_len()?,
        ]
        .checked_sum()
    }

    fn encode(&self, writer: &mut impl Writer) -> ssh_key::encoding::Result<()> {
        writer.write(self.header)?;
        [self.unpadded_len()?, self.padding_len()?]
            .checked_sum()?
            .encode(writer)?;

        self.checkint.encode(writer)?;
        self.checkint.encode(writer)?;
        self.keypair.algorithm().as_str().encode(writer)?;
        EcdsaPublicKey::from(self.keypair).encode(writer)?;
        self.scalar()?.encode(writer)?;
        self.comment.encode(writer)?;

        writer.write(&PADDING_BYTES[..self.padding_len()?])
    }
}

impl PemLabel for EcdsaDocument<'_> {
    const PEM_LABEL: &'static str = PrivateKey::PEM_LABEL;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ECDSA keys written by OpenSSH, by private scalar encoding:
    /// - sign byte: P-256 scalar with the high bit set (33 bytes)
    /// - full width: P-384 (48 bytes), P-521 (66 bytes)
    /// - short: leading zero byte stripped (P-256 31, P-384 47, P-521 65 bytes)
    const OPENSSH_ECDSA_KEYS: [&str; 7] = [
        include_str!("../resources/import/ecdsa_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p384_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p521_full_scalar_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p256_short_scalar_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p384_short_scalar_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p521_openssh_unencrypted"),
        include_str!("../resources/import/ecdsa_p521_short_scalar_openssh_unencrypted"),
    ];

    fn decode(pem: &str) -> PrivateKey {
        PrivateKey::from_openssh(pem).unwrap()
    }

    #[test]
    fn encodes_like_openssh() {
        for pem in OPENSSH_ECDSA_KEYS {
            let encoded = to_openssh(&decode(pem)).unwrap();
            assert_eq!(encoded, pem.replace("\r\n", "\n"));
        }
    }

    /// Comments of 0 to `BLOCK_SIZE` bytes hit every padding length. `ssh-key` rejects a
    /// misaligned private section or wrong padding bytes on decode.
    #[test]
    fn pads_every_length() {
        for pem in OPENSSH_ECDSA_KEYS {
            let mut key = decode(pem);

            for len in 0..=BLOCK_SIZE {
                key.set_comment("c".repeat(len));

                let decoded = decode(&to_openssh(&key).unwrap());
                assert_eq!(decoded, key);
                assert_eq!(decoded.comment(), key.comment());
            }
        }
    }

    #[test]
    fn keeps_non_ecdsa_keys() {
        let pems = [
            include_str!("../resources/import/ed25519_openssh_unencrypted"),
            include_str!("../resources/import/rsa_openssh_unencrypted"),
            include_str!("../resources/generator/mldsa87_p384_key"),
        ];

        for pem in pems {
            let key = decode(pem);
            let expected = key.to_openssh(LineEnding::LF).unwrap();
            assert_eq!(to_openssh(&key).unwrap(), expected.as_str());
        }
    }

    #[test]
    fn keeps_encrypted_ecdsa_keys() {
        let key = decode(include_str!(
            "../resources/import/ecdsa_p256_openssh_encrypted"
        ));
        assert!(key.is_encrypted());

        let expected = key.to_openssh(LineEnding::LF).unwrap();
        assert_eq!(to_openssh(&key).unwrap(), expected.as_str());
    }

    #[test]
    fn read_checkint_matching() {
        let encoded = [0xff, 0, 0, 0, 7, 0, 0, 0, 7];
        assert_eq!(read_checkint(&encoded, 1), Ok(7));
    }

    #[test]
    fn read_checkint_mismatch() {
        let encoded = [0, 0, 0, 7, 0, 0, 0, 8];
        assert!(read_checkint(&encoded, 0).is_err());
    }

    #[test]
    fn read_checkint_truncated() {
        let encoded = [0, 0, 0, 7, 0, 0, 0];
        assert!(read_checkint(&encoded, 0).is_err());
        assert!(read_checkint(&encoded, usize::MAX).is_err());
    }
}
