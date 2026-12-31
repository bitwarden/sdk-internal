//! ML-DSA-87 signatures (FIPS 204).

use zeroize::Zeroizing;

use crate::{Error, backend};

/// Seed length in bytes.
pub const SEED_LEN: usize = 32;

/// ML-DSA-87 signing key. Holds the seed and the expanded key; zeroized on drop.
#[derive(Clone)]
pub struct SigningKey(backend::ml_dsa_87::SigningKey);

impl zeroize::ZeroizeOnDrop for SigningKey where
    backend::ml_dsa_87::SigningKey: zeroize::ZeroizeOnDrop
{
}

impl SigningKey {
    /// Generates a fresh key.
    pub fn generate() -> Self {
        Self(backend::ml_dsa_87::SigningKey::generate())
    }

    /// Expands a key from its 32-byte seed.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self(backend::ml_dsa_87::SigningKey::from_seed(seed))
    }

    /// Parses a seed-only PKCS#8 `PrivateKeyInfo`.
    /// <https://www.rfc-editor.org/rfc/rfc9881#section-6>
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        backend::ml_dsa_87::SigningKey::from_pkcs8_der(der).map(Self)
    }

    /// Serializes as a seed-only PKCS#8 `PrivateKeyInfo`.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.to_pkcs8_der()
    }

    /// Returns the 32-byte seed.
    pub fn seed(&self) -> Zeroizing<[u8; SEED_LEN]> {
        self.0.seed()
    }

    /// Returns the matching verifying key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(self.0.verifying_key())
    }

    /// Signs `msg` with hedged randomness and an empty context.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign(msg)
    }
}

/// ML-DSA-87 verifying key.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(backend::ml_dsa_87::VerifyingKey);

impl VerifyingKey {
    /// Parses an encoded verifying key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        backend::ml_dsa_87::VerifyingKey::from_bytes(bytes).map(Self)
    }

    /// Returns the encoded verifying key.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    /// Serializes as `SubjectPublicKeyInfo`. <https://www.rfc-editor.org/rfc/rfc9881#section-4>
    pub fn to_spki_der(&self) -> Result<Vec<u8>, Error> {
        self.0.to_spki_der()
    }

    /// Verifies `sig` over `msg` with an empty context.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        self.0.verify(msg, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::{array, bytes};

    /// ML-DSA-87 encoded verifying key length (FIPS 204 Table 2).
    const PUBLIC_KEY_LEN: usize = 2592;
    /// ML-DSA-87 signature length (FIPS 204 Table 2).
    const SIGNATURE_LEN: usize = 4627;

    /// RFC 9881 example key: seed `00 01 … 1f`.
    /// <https://www.rfc-editor.org/rfc/rfc9881#appendix-C.1.3>
    const RFC9881_SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// RFC 9881 Appendix C.1.3.1: the example key's seed-only `PrivateKeyInfo`.
    const RFC9881_PKCS8: &str = "3034020100300b060960864801650304031304228020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// RFC 9881 Appendix C.2: the example key's `SubjectPublicKeyInfo`.
    const RFC9881_SPKI: &str = "\
        30820a32300b060960864801650304031303820a21009792bcec2f2430686a82\
        fccf3c2f5ff665e771d7ab41b90258cfa7e90ec97124a73b323b9ba21ab64d76\
        7c433f5a521effe18f86e46a188952c4467e048b729e7fc4d115e7e48da1896d\
        5fe119b10dcddef62cb307954074b42336e52836de61da941f8d37ea68ac8106\
        fabe19070679af6008537120f70793b8ea9cc0e6e7b7b4c9a5c7421c60f24451\
        ba1e933db1a2ee16c79559f21b3d1b8305850aa42afbb13f1f4d5b9f4835f9d8\
        7dfceb162d0ef4a7fdc4cba1743cd1c87bb4967da16cc8764b6569df8ee5bdcb\
        ffe9a4e05748e6fdf225af9e4eeb7773b62e8f85f9b56b548945551844fbd898\
        06a4ac369bed2d256100f688a6ad5e0a709826dc4449e91e23c5506e642361ef\
        5a313712f79bc4b3186861ca85a4bab17e7f943d1b8a333aa3ae7ce16b440d60\
        18f9e04daf5725c7f1a93fad1a5a27b67895bd249aa91685de20af32c8b7e268\
        c7f96877d0c85001135a4f0a8f1b8264fa6ebe5a349d8aecad1a16299ccf2fd9\
        c7b85bace2ced3aa1276ba61ee78ed7e5ca5b67cdd458a9354030e6abbbabf56\
        a0a2316fec9dba83b51d42fd3167f1e0f90855d5c66509b210265dc1e54ec44b\
        43ba7cf9aef118b44d80912ce75166a6651e116cebe49229a7062c09931f71ab\
        d2293f76f7efc3215ba97800037e58e470bdbbb43c1b0439eaf79c54d93b44aa\
        c9efe9fbe151874cfb2a64cbee28cc4c0fe7775e5d870f1c02e5b2e3c5004c99\
        5f24c9b779cb753a277d0e71fd425eb6bc2ca56ce129db51f70740f31e63976b\
        50c7312e9797d78c5b1ac24a5fa347cc916e0a83f5c3b675cd30b81e3fa10b93\
        444e07397571cce98b28da51db9056bc728c5b0b1181e2fbd387b4c79ab1a5fe\
        fece37167af772ddad14eb4c3982da5a59d0e9eb173ec6315091170027a3ab5e\
        f6aa129cb8585727b9358a28501d713a72f3f1db31714286f9b6408013af0604\
        5d75592fc0b7dd47c73ed9c75b11e9d7c69f7cadfc3280a9062c5273c43be1c3\
        4f87448864cea7b5c97d6d32f59bd5f25384653bb5c4faa45bea8b89402843e6\
        45b6b9269e2bd988ddacb033328ffb060450f7df080053e6969b251e875ecec3\
        2cfc592840d69ab69a75e06b379c535d95266b082f4f09c93162b33b0d9f7307\
        a4eaaa52104437fed66f8ee3eabbd45d67b25a8133f496468b52baffdbfad93e\
        ef1a9818b5e42ec722788a3d8d3529fc777d2ba570801dfae01ec88302837c1f\
        b9e0355727645ee1046c3f915f6ae82dad4fb6b0356a46518ffc834155c3b4fe\
        6dafa6cc8a5ccf53c73a0849d8d44f7dcf72754e70e1b7dfb447bb4ef49d1a71\
        8f6171bbce200950e0ce926106b151a3e871d5ce49731bd6650a9b0ca972da1c\
        5f136d44820ea6383c08f3b384cf2338e789c513f618cc5694a6f0cee104511e\
        1ed7c5f23a1ebfd8a0db8424553240156dbf622831b0c643d1c551b6f3f7a98d\
        29b85c2de05a65fa615eee16495bd90737672115b53e91c5d90028cf3f1a9395\
        3a153de53b44084e9ccff6b736693926daefebb2d77aa5ad689b92f31686669d\
        f16d1715cc58f7a2cfb72dd1a51e92f825993a74022be7e9eb6054654457094d\
        14928f20215e7b222ac56b51adbec8d8bdb6983979a7e3a21b44b5d1518ca97d\
        0b5195f51ed6a24350c89747e1edea51b448e3e9147054ce927873c90db394d8\
        6888e07dff177593d6f79e152302204aeb03be2386af3e24078bd028b1689f5e\
        147c9f452c8ceb02ec59cc9db63a03576ceeafe98239023897da0236630a53c0\
        de7f435a19869792fab36e7b9e635760f09069e6432e700035ac2a02879fff0a\
        1e1bec522047193d94eb5df1efd53eea1144ca78940852f5ec9727904b366ede\
        4f5e2d331fad5fc282ea2c47e923142771c3dd75a87357487def99e5f18e9d9e\
        d623c175d02888c51f82c07a80d54716b3c3c2bdbe2e9f0a9bbaaebeb4d52936\
        876406f5c00e8e4bbd0a5ec05797e6207c5ab6c88f1a688421bd05a114f4d7de\
        2ac241fa0e8bedff47f762ddcbeaa91004f8d31e85095c81054994ad3826e344\
        ba96040810fc0b2ad1de48cfade002c62e5a49a0731ab38344bc1636df16bf60\
        7d56855e56d684003c718e4bad9e5a099979fcddeeb1c4a7776cd37a3417cb0e\
        184e29ef9bc0e87475ba663be09e00ab562eb7c0f7165f969a9b42414198ccf1\
        bff2a2c8d689a414ece7662927665689e94db961ebaec5615cbc1a7895c6851a\
        c961432ff1118d4607d32ef9dc732d51333be4b4d0e30ddea784eca8be47e741\
        be9c19631dc470a52ef4dc13a4f3633fd434d787c170977b417df598e1d0dde5\
        06bb71d6f0bc17ec70e3b03cdc1965cb36993f633b0472e50d0923ac6c66fdf1\
        d3e6459cc121f0f5f94d09e9dbcf5d690e23233838a0bacb7c638d1b2650a430\
        8cd171b6855126d1da672a6ed85a8d78c286fb56f4ab3d21497528045c63262c\
        8a42af2f9802c53b7bb8be28e78fe0b5ce45fbb7a1af1a3b28a8d94b7890e3c8\
        82e39bc98e9f0ad76025bf0dd2f00298e7141a226b3d7cee414f604d1e0ba54d\
        11d5fe58bccea6ad77ad2e8c1caacf32459014b7b91001b1efa8ad172a523fb8\
        e365b577121bf9fd88a2c60c21e821d7b6acb47a5a995e40caced5c223b8fe6d\
        e5e18e9d2e5893aefebb7aae7ff1a146260e2f110e939528213a0025a38ec79a\
        abc861b25ebc509a4674c132aaacb7e0146f14efd11cfcaf4caa4f775a716ce3\
        25e0a435a4d349d720bcf137450afc45046fc1a1f83a9d329777a7084e4aadae\
        7122ce97005930528eb3c7f7f1129b372887a371155a3ba201a25cbf1dcb64e7\
        cdee092c3141fb5550fe3d0dd82e870e578b2b46500818113b8f6569773c6773\
        85b69a42b77dcba7acffd95fd4452e23aaa1d37e1da2151ea658d40a3596b27a\
        c9f8129dc6cf0643772624b59f4f461230df471ca26087c3942d5c6687df6082\
        835935a3f87cb762b0c3b1d0dda4a6533965bef1b7b8292e254c014d090fed85\
        7c44c1839c694c0a64e3fad90a11f534722b6ee1574f2e149d55d744de488702\
        4e08511431c062750e16c74ab9f3242f2db3ffb12a8d6107faa229d6f6373b07\
        f36d3932b3bdb04c19dd64eadd7f93c3c564c358a1c81dcf1c9c31e5b06568f9\
        7544c17dc15698c5cb38983a9afc42783faa773a52c9d8260690be9e3156aa5b\
        c1509dea3f69587695cd6ff172ba83e6a6d8a7d6bbebbbcda3672731983f89bc\
        5831dc37c3f3c5c56facc697f3cb20bd5dbadbd702e54844ac2f626901fe159d\
        b93dfd4773d8fe73562b846c1fc856d1802762840ebc72d7988bde75cbca70d3\
        19d32ce0cc0253bb2ad455723ee0c7f4736ce6e6665c5aca32a481c53839bc25\
        9167b013d0423395eeb9aaaee3206149a7d550d67fc5fdfe4a8a5c35d2510b66\
        4379ab8f72855a2af47abce2a632048eaf89e5cb4a88debc53a595103acce4f1\
        cff18acff07afe1eb5716aa1e40b63134c3a3ae9579fa87f515be093c2d29db6\
        d6b65c93661e00636b592704d093cc6716c2342eb1853d48c85c63ac8a285446\
        2c7b77e7e3bd1eac5bca28ffaa00b5d349f8a547ad875b96a8c2b2910c930130\
        9a3f9138a5693111f55b3c009ca947c39dfc82d98eb1caa4a9cbe885f786fa86\
        e55be062222f8ba90a974073326b31212aece0a34a60";

    #[test]
    fn sign_verify_roundtrip() {
        let key = SigningKey::generate();
        let sig = key.sign(b"msg");
        assert_eq!(sig.len(), SIGNATURE_LEN);

        let vk = key.verifying_key();
        assert_eq!(vk.to_bytes().len(), PUBLIC_KEY_LEN);
        assert_eq!(vk.verify(b"msg", &sig), Ok(()));
        assert_eq!(vk.verify(b"other", &sig), Err(Error::InvalidSignature));
    }

    #[test]
    fn pkcs8_der_matches_rfc9881() {
        let der = SigningKey::from_seed(&array(RFC9881_SEED))
            .to_pkcs8_der()
            .expect("encodes");

        assert_eq!(der.as_slice(), bytes(RFC9881_PKCS8));
    }

    #[test]
    fn from_pkcs8_der_parses_rfc9881() {
        let key = SigningKey::from_pkcs8_der(&bytes(RFC9881_PKCS8)).expect("parses");

        assert_eq!(*key.seed(), array(RFC9881_SEED));
        assert_eq!(
            key.verifying_key().to_spki_der().expect("encodes"),
            bytes(RFC9881_SPKI)
        );
    }

    #[test]
    fn from_pkcs8_der_rejects_ml_dsa_44() {
        let der = crate::ml_dsa_44::SigningKey::generate()
            .to_pkcs8_der()
            .expect("encodes");

        assert!(matches!(
            SigningKey::from_pkcs8_der(&der),
            Err(Error::InvalidKey)
        ));
    }

    #[test]
    fn from_pkcs8_der_rejects_ml_dsa_65() {
        let der = crate::ml_dsa_65::SigningKey::generate()
            .to_pkcs8_der()
            .expect("encodes");

        assert!(matches!(
            SigningKey::from_pkcs8_der(&der),
            Err(Error::InvalidKey)
        ));
    }
}
