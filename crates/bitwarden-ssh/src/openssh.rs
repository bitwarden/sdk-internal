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
        4, // nkeys
        key.public_key().key_data().encoded_len_prefixed()?,
    ]
    .checked_sum()?;
    let checkint_start = header_len + 4;
    let checkint = encoded
        .get(checkint_start..checkint_start + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_be_bytes)
        .ok_or(ssh_key::encoding::Error::Length)?;

    let document = EcdsaDocument {
        header: &encoded[..header_len],
        checkint,
        keypair,
        comment: key.comment(),
    };

    Ok(document.encode_pem_string(LineEnding::LF)?)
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
            8, // 2 x checkint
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
            4, // private section length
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
