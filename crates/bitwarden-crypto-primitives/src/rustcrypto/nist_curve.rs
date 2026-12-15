//! Generates a NIST-curve backend over one RustCrypto curve crate.

/// Generates the `SecretKey` and `PublicKey` backend types for one curve.
///
/// `$curve_crate` supplies `SecretKey`, `PublicKey` and `ecdh`; `$curve` is the marker type that
/// carries the named-curve OID.
macro_rules! nist_curve_backend {
    ($curve_crate:ident, $curve:ty, $module:ident) => {
        use sec1::{EcParameters, EcPrivateKey, der::Encode};
        use $curve_crate::elliptic_curve::{
            Generate,
            pkcs8::{AssociatedOid, DecodePrivateKey, EncodePrivateKey},
            sec1::ToSec1Point,
        };
        use zeroize::Zeroizing;

        use crate::{
            Error,
            random::SystemRng,
            $module::{SCALAR_LEN, SEC1_UNCOMPRESSED_LEN},
        };

        #[derive(Clone)]
        pub(crate) struct SecretKey($curve_crate::SecretKey);

        // The wrapped key wipes itself on drop.
        impl zeroize::ZeroizeOnDrop for SecretKey {}
        const _: fn() = || {
            fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
            assert_zeroize_on_drop::<$curve_crate::SecretKey>();
        };

        impl SecretKey {
            pub(crate) fn generate() -> Self {
                Self($curve_crate::SecretKey::generate_from_rng(&mut SystemRng))
            }

            pub(crate) fn from_bytes(scalar: &[u8; SCALAR_LEN]) -> Result<Self, Error> {
                $curve_crate::SecretKey::from_slice(scalar)
                    .map(Self)
                    .map_err(|_| Error::InvalidKey)
            }

            pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; SCALAR_LEN]> {
                Zeroizing::new(self.0.to_bytes().into())
            }

            pub(crate) fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
                $curve_crate::SecretKey::from_pkcs8_der(der)
                    .map(Self)
                    .map_err(|_| Error::InvalidKey)
            }

            pub(crate) fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
                let doc = self.0.to_pkcs8_der().map_err(|_| Error::InvalidKey)?;
                Ok(Zeroizing::new(doc.as_bytes().to_vec()))
            }

            pub(crate) fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
                $curve_crate::SecretKey::from_sec1_der(der)
                    .map(Self)
                    .map_err(|_| Error::InvalidKey)
            }

            pub(crate) fn to_sec1_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
                let scalar = Zeroizing::new(self.0.to_bytes());

                let der = EcPrivateKey {
                    private_key: scalar.as_slice(),
                    parameters: Some(EcParameters::NamedCurve(<$curve as AssociatedOid>::OID)),
                    public_key: None,
                }
                .to_der()
                .map_err(|_| Error::InvalidKey)?;

                Ok(Zeroizing::new(der))
            }

            pub(crate) fn public_key(&self) -> PublicKey {
                PublicKey(self.0.public_key())
            }

            pub(crate) fn diffie_hellman(&self, peer: &PublicKey) -> Zeroizing<[u8; SCALAR_LEN]> {
                let shared = $curve_crate::ecdh::diffie_hellman(
                    self.0.to_nonzero_scalar(),
                    peer.0.as_affine(),
                );
                Zeroizing::new((*shared.raw_secret_bytes()).into())
            }
        }

        #[derive(Clone, PartialEq, Eq)]
        pub(crate) struct PublicKey($curve_crate::PublicKey);

        impl PublicKey {
            pub(crate) fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, Error> {
                $curve_crate::PublicKey::from_sec1_bytes(bytes)
                    .map(Self)
                    .map_err(|_| Error::InvalidKey)
            }

            pub(crate) fn to_sec1_uncompressed(&self) -> [u8; SEC1_UNCOMPRESSED_LEN] {
                self.0
                    .to_sec1_point(false)
                    .as_bytes()
                    .try_into()
                    .expect("uncompressed point has the curve's fixed length")
            }
        }
    };
}
