//! ML-DSA-65 signatures (FIPS 204).

use zeroize::Zeroizing;

use crate::{Error, backend};

/// Seed length in bytes.
pub const SEED_LEN: usize = 32;

/// ML-DSA-65 signing key. Holds the seed and the expanded key; zeroized on drop.
#[derive(Clone)]
pub struct SigningKey(backend::ml_dsa_65::SigningKey);

impl zeroize::ZeroizeOnDrop for SigningKey where
    backend::ml_dsa_65::SigningKey: zeroize::ZeroizeOnDrop
{
}

impl SigningKey {
    /// Generates a fresh key.
    pub fn generate() -> Self {
        Self(backend::ml_dsa_65::SigningKey::generate())
    }

    /// Expands a key from its 32-byte seed.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self(backend::ml_dsa_65::SigningKey::from_seed(seed))
    }

    /// Parses a seed-only PKCS#8 `PrivateKeyInfo`.
    /// <https://www.rfc-editor.org/rfc/rfc9881#section-6>
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        backend::ml_dsa_65::SigningKey::from_pkcs8_der(der).map(Self)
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

/// ML-DSA-65 verifying key.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(backend::ml_dsa_65::VerifyingKey);

impl VerifyingKey {
    /// Parses an encoded verifying key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        backend::ml_dsa_65::VerifyingKey::from_bytes(bytes).map(Self)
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

    /// ML-DSA-65 encoded verifying key length (FIPS 204 Table 2).
    const PUBLIC_KEY_LEN: usize = 1952;
    /// ML-DSA-65 signature length (FIPS 204 Table 2).
    const SIGNATURE_LEN: usize = 3309;

    /// RFC 9881 example key: seed `00 01 … 1f`.
    /// <https://www.rfc-editor.org/rfc/rfc9881#appendix-C.1.2>
    const RFC9881_SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// RFC 9881 Appendix C.1.2.1: the example key's seed-only `PrivateKeyInfo`.
    const RFC9881_PKCS8: &str = "3034020100300b060960864801650304031204228020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /// RFC 9881 Appendix C.2: the example key's `SubjectPublicKeyInfo`.
    const RFC9881_SPKI: &str = "308207b2300b0609608648016503040312038207a10048683d91978e31eb3ddd\
        b8b0473482d2b88a5f625949fd8f58a561e696bd4c27d05b38dbb2edf01e664e\
        fd81be1ea893688ce68aa2d51c5958f8bbc6eb4e89ee67d2c0320954d57212ca\
        c7229ff1d6eaf03928bd51511f8d88d847736c7de2730d5978e5410713160978\
        867711bf5539a0bfc4c350c2be572baf0ee2e2fb16ccfea08028d99ac49aebb7\
        5937ddce111cdab62fff3cea8ba2233d1e56fbc5c5a1e726de63fadd2af016b1\
        19177fa3d971a2d9277173fce55b67745af0b7c21d597dbeb93e6a32f341c49a\
        5a8be9e825088d1f2aa45155d6c8ae15367e4eb003b8fdf7851071949739f9ff\
        f09023eaf45104d2a84a45906eed4671a44dc28d27987bb55df69e9e8561f61a\
        80a72699503865fed9b7ee72a8e17a19c408144f4b29afef7031c3a6d8571610\
        b42c9f421245a88f197e16812b031159b65b9687e5b3e934c5225ae98a79ba73\
        d2b399d73510effad19e53b8450f0ba8fce1012fd98d260a74aaaa13fae249a0\
        06b1c34f5ba0b882f26378222fb36f2283c243f0ffeb5f1bb414a0a70d55e3d4\
        0a56b6cbc88ae1f03b7b2882d98deea28e145c9dedfd8eaf1cef2ed94a8b050f\
        8964f46d1ea0d0c2a43e0dda6182adbf4f6ed175b6742257859bf22f3a417ecf\
        1f9d89317b5e539d587af16b9e1313e04514ffa64ba8b3ff2b8321f8811cb3fb\
        022c8f644e70a4b80a2fbfee604abb7379091ea8e6c5c74dfc0283666b40c079\
        3870028204a136bf5da9568eb798d349038bdb0c11e03445e7847cb5069c75cf\
        28ac601c7799d958210ddbcb226e51afef9f1de47b073873d6d3f97456bede08\
        5082e74a298b2cd48f4b3093155f366c8fa601c6af858dfa32c08491b2a29887\
        f90335949a5d6edaa679882a3a95d6bf6d970a221f4b9d3d8cbf384af81aac95\
        e2b3294e04789ac83727a5dc04559f96af41d8a053516feeeebc52746eb6ab28\
        19e09108710d835f011fa63065872ad334d5cdffb2b2310507e92fc993ae317d\
        a97f4f309cdaf0f67ed99d90215576083849f953b246d7fedb3fdb67679850a5\
        ad404e64147fb7cf4f6aeddd05afb4b834968d1fe88014960dce5d942236526e\
        12a478d69e5fbe6970310b308c06845018cfc7b2ab430a13a6b1ac7bb02cccbb\
        3d911ac2f11068613fbe029bfdce02cf5cd38950ed72c83944edfbc75615af87\
        f864c051f3c55456c5412863a40c06d1dab562bdff0571b8d3c3917bbd300880\
        bba5e998239b95fa91b7d6416d4f398b3adbcd30983ed3592b4d9ef7d4236fd0\
        0f50d98aa53a235ac4172720f77d96172672980cfe8ff7a5a702783edc2ba31b\
        2259015a112fc7f468a9c2f9464039002d30ef678b4cb798bc116216bf7a9a7c\
        18ba03b7b58fd07515d3115049d3614be7a07e744300750df1d2c58753389059\
        eafc3d785ccdd31c07648bedc03a5c3b8ad46d064d59c13d57374729fc4e2953\
        62e2a5191204530428bc1522afa28ff5fe1655e304ca5bc8c27ad0e0c6a39dd4\
        df28956c14b38cc93682cefe402bbd5e82d29c464e44eb5d37b48fc568dfe0cc\
        6e8e16baea05e5135590f19294e73e8367b0216dbb815030b9de55913f08039c\
        42351c59e5515dd5af8e089a15e625e8f6dee639386c46497d7a263288774de5\
        81a7de9629b41b4424141f978fb8331208efdec3c6e0de39bc57063f3dcd6c47\
        0373c08891ea29cbc7cc6d6483b8889083ace86aa7b51b1c2cfe6e2ad18d97ce\
        36fbc56ea42fae97e6a7ac114864478c366df1ebb1e7b11a9098504fd5975bdf\
        1f49dc70002b63c1739a9d263fbad4073f6a9f6c2b8af4b4c332a103a0cffa5d\
        eeb2d062ca3c215fd360026be7c5164f4a4424ef74948804d66f46487732c820\
        2c795478647b4ea71d627c086024cca354a41f0877b38f19b3774ad2095c8da5\
        3b069e21c76ae2d2007e16719ed40080d334f7da52e9f5a5990439caf083a95b\
        833f02ad10a08c1a6d0f260c007285bd4a2f47703a5aef465287d253b18ac225\
        14316210ff566814b10f87a293d6f199d3c3959990d0c1268b4f50d5f9fcefbb\
        f237bd0c28b80182d6659741f14f10bfbb21bba12ab620aa2396f56c0686b4ea\
        9017990224216b2fe8ad76c4a9148eef9a86a3635a6aa77bc1dcfb6fba59a77d\
        fda9b7530dc0ca8648c8d973738e01bab8f08b4905e84aa4641bd602410cd975\
        20265f2f231f2b35e15eb2fa04d2bd94d5a77abaf1e0e161010a990087f5b46e\
        a988b2bc0512fda0fa923dadd6c45c5301d09483673265b5ab2e10f4ba520f6b\
        bad564a5c3d5e27bdb080f7d20e13296a3181954c39c649c943ebe17df5c1f7a\
        ae0a8fe126c477585a5d4d648a0d008b6af5e8cd31be69a9296d4f3fd25ed86f\
        221e4b93f65f5929967533624b9235750c30707550b58536d109a7131c5a5bbe\
        4a5715567c12534aec7660761eebb9fae2891c774589b80e566ad557ddef7367\
        196b7227ea9870ef09ddfec79d6b9319a6879b5205d76bf7aba5acf33afb59d1\
        7fc54e68383d6be5a08e9b66da53dcde008bb294b8582bd132cdcc49959fdbc2\
        1e52721880c8ad0352c79f03a43bbd84c4cdfdc6c529005e1e7cd9a349a7168a\
        35569ba5dea818968d5a91466bd6e64e20bf62417198afc4e81c28dd77ed4028\
        232398b52fbde86bc84f475b9016710ce2aabc11a06b4dbac901ec16cf365ca3\
        f2d53813948a693a0f93e79c46ca5d5a6dca3d28ca50ad18bd13fca55059dd9b\
        185f79f9c47196a4e81b2104bc460a051e02f2e8444f";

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
}
