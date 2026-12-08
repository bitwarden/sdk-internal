use p384::{elliptic_curve::Generate, pkcs8::EncodePrivateKey};
use zeroize::Zeroizing;

use crate::{Error, random::SystemRng};

pub(crate) struct SecretKey(p384::SecretKey);

// The wrapped key wipes itself on drop.
impl zeroize::ZeroizeOnDrop for SecretKey {}
const _: fn() = || {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<p384::SecretKey>();
};

impl SecretKey {
    pub(crate) fn generate() -> Self {
        Self(p384::SecretKey::generate_from_rng(&mut SystemRng))
    }

    pub(crate) fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let doc = self.0.to_pkcs8_der().map_err(|_| Error::InvalidKey)?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }
}
