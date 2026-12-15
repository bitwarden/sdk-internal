use ciborium::value::Integer;
use coset::{CborSerializable, CoseSign1, iana::CoapContentFormat};
use serde::Serialize;

use super::{
    SigningNamespace, VerifyingKey, content_type, message::SerializedMessage, namespace,
    signing_key::SigningKey,
};
use crate::{
    CoseSign1Bytes, CryptoError,
    content_format::CoseSign1ContentFormat,
    cose::{CoseSerializable, SIGNING_NAMESPACE},
    error::{EncodingError, SignatureError},
};

/// A signature cryptographically attests to a (namespace, data) pair. The namespace is included in
/// the signature object, the data is not. One data object can be signed multiple times, with
/// different namespaces / by different signers, depending on the application needs.
pub struct Signature(CoseSign1);

impl From<CoseSign1> for Signature {
    fn from(cose_sign1: CoseSign1) -> Self {
        Signature(cose_sign1)
    }
}

impl Signature {
    fn inner(&self) -> &CoseSign1 {
        &self.0
    }

    fn namespace(&self) -> Result<SigningNamespace, CryptoError> {
        namespace(&self.0.protected)
    }

    /// Parses the signature headers and returns the content type of the signed data. The content
    /// type indicates how the serialized message that was signed was encoded.
    pub fn content_type(&self) -> Result<CoapContentFormat, CryptoError> {
        content_type(&self.0.protected)
    }

    /// Verifies the signature of the given serialized message bytes, created by
    /// [`SigningKey::sign_detached`], for the given namespace. The namespace must match the one
    /// used to create the signature.
    ///
    /// The first anticipated consumer will be signed org memberships / emergency access:
    /// <https://bitwarden.atlassian.net/browse/PM-17458>
    pub fn verify(
        &self,
        serialized_message_bytes: &[u8],
        verifying_key: &VerifyingKey,
        namespace: &SigningNamespace,
    ) -> bool {
        if self.inner().protected.header.alg.is_none() {
            return false;
        }

        if self.namespace().ok().as_ref() != Some(namespace) {
            return false;
        }

        self.inner()
            .verify_detached_signature(serialized_message_bytes, &[], |sig, data| {
                verifying_key.verify_raw(sig, data)
            })
            .is_ok()
    }
}

impl SigningKey {
    /// Signs the given payload with the signing key, under a given [`SigningNamespace`].
    /// This returns a [`Signature`] object, that does not contain the payload.
    /// The payload must be stored separately, and needs to be provided when verifying the
    /// signature.
    ///
    /// This should be used when multiple signers are required, or when signatures need to be
    /// replaceable without re-uploading the object, or if the signed object should be parseable
    /// by the server side, without the use of COSE on the server.
    /// ```
    /// use bitwarden_crypto::{SigningNamespace, SignatureAlgorithm, SigningKey};
    /// use serde::{Serialize, Deserialize};
    ///
    /// const EXAMPLE_NAMESPACE: SigningNamespace = SigningNamespace::SignedPublicKey;
    ///
    /// #[derive(Serialize, Deserialize, Debug, PartialEq)]
    /// struct TestMessage {
    ///  field1: String,
    /// }
    ///
    /// let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    /// let message = TestMessage {
    ///  field1: "Test message".to_string(),
    /// };
    /// let namespace = EXAMPLE_NAMESPACE;
    /// let (signature, serialized_message) = signing_key.sign_detached(&message, &namespace).unwrap();
    /// // Verification
    /// let verifying_key = signing_key.to_verifying_key();
    /// assert!(signature.verify(&serialized_message.as_bytes(), &verifying_key, &namespace));
    /// ```
    pub fn sign_detached<Message: Serialize>(
        &self,
        message: &Message,
        namespace: &SigningNamespace,
    ) -> Result<(Signature, SerializedMessage), CryptoError> {
        let serialized_message = SerializedMessage::encode(message)?;
        Ok((
            self.sign_detached_bytes(&serialized_message, namespace),
            serialized_message,
        ))
    }

    /// Given a serialized message, signature, this counter-signs the message. That is, if multiple
    /// parties want to sign the same message, one party creates the initial message, and the
    /// other parties then counter-sign it, and submit their signatures. This can be done as
    /// follows: ```
    /// let alice_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    /// let bob_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    ///
    /// let message = TestMessage {
    ///    field1: "Test message".to_string(),
    /// };
    /// let namespace = SigningNamespace::ExampleNamespace;
    /// let (signature, serialized_message) = alice_key.sign_detached(&message,
    /// &namespace).unwrap();\ // Alice shares (signature, serialized_message) with Bob.
    /// // Bob verifies the contents of serialized_message using application logic, then signs it:
    /// let (bob_signature, serialized_message) = bob_key.counter_sign(&serialized_message,
    /// &signature, &namespace).unwrap(); ```
    pub fn counter_sign_detached(
        &self,
        serialized_message_bytes: Vec<u8>,
        initial_signature: &Signature,
        namespace: &SigningNamespace,
    ) -> Result<Signature, CryptoError> {
        // The namespace should be passed in to make sure the namespace the counter-signer is
        // expecting to sign for is the same as the one that the signer used
        if initial_signature.namespace()? != *namespace {
            return Err(SignatureError::InvalidNamespace.into());
        }

        Ok(self.sign_detached_bytes(
            &SerializedMessage::from_bytes(
                serialized_message_bytes,
                initial_signature.content_type()?,
            ),
            namespace,
        ))
    }

    /// Signs the given payload with the signing key, under a given namespace.
    /// This is is the underlying implementation of the `sign_detached` method, and takes
    /// a raw byte array as input.
    fn sign_detached_bytes(
        &self,
        message: &SerializedMessage,
        namespace: &SigningNamespace,
    ) -> Signature {
        Signature::from(
            coset::CoseSign1Builder::new()
                .protected(
                    coset::HeaderBuilder::new()
                        .algorithm(self.cose_algorithm())
                        .key_id((&self.id).into())
                        .content_format(message.content_type())
                        .value(
                            SIGNING_NAMESPACE,
                            ciborium::Value::Integer(Integer::from(namespace.as_i64())),
                        )
                        .build(),
                )
                .create_detached_signature(message.as_bytes(), &[], |pt| self.sign_raw(pt))
                .build(),
        )
    }
}

impl CoseSerializable<CoseSign1ContentFormat> for Signature {
    fn from_cose(bytes: &CoseSign1Bytes) -> Result<Self, EncodingError> {
        let cose_sign1 = CoseSign1::from_slice(bytes.as_ref())
            .map_err(|_| EncodingError::InvalidCoseEncoding)?;
        Ok(Signature(cose_sign1))
    }

    fn to_cose(&self) -> CoseSign1Bytes {
        self.0
            .clone()
            .to_vec()
            .expect("Signature is always serializable")
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CoseKeyBytes, SignatureAlgorithm};

    const VERIFYING_KEY: &str = "a5010702500f1bf29938603187fe8c3c23b2f7108903382f048102205905207efe64c2ee173941c85ec7a7a4bee1cff11f79a3dc12523bd9b56b2d34c274baf61ec619d50af0026d101a835f6ae0b1b7783166e68ced10ddaa03e36f985ada866d240fd66226f13f71a42aeb759f34be3515728518160eec84656f9d5168efc792695644f2eb5f71c048b54087a43386eb86b58739725c16b5fa95ad6d991991c1a5b52f220678e0f0a8b91806f3cb0fddafa18ec3b65227696ddeceda7635af008e69369e019f40e38c9145680b9b10fbd4d3e4769150842916e34f5f700ce5731188e4664ae7c3b19f7eef373177571948d07603979110f71eb42116ca827da63f99a909da359bd43ff981ca981bc1e3a583f5b69481cd50e36d90e43b3590d135c4fa717159f55345f688e246a78ae6836e428fa58d7007d03e973840837f11866ef092c38a995828da941638a5b031d88b4cfd11ae3c0097b4f1795c2fa3a6efee6750888932474960f689bd701a9beefe40f2221bdaff4336f16bd67858218b2b57653fc858129d67a91fa9efe2e0c83517052a83a6e918f893860d124e25309a6c429e59a9aaa58762f279f529e4fa1610d92638186eaa0b85b420f698142c7940a23e4ded8efc4005d8c1999588dc8faa7d1060b2b2710fc33434683b07873fb26704f4b9d65b2c43b33eab8a1ea1c42922a2320fb1a0d052d73368aadec63a957a313eb178079730949746b36557c8c69976c2473ebc10e250112514721c170d1c189fa8940767c080d16f542f2c5fe130896f67ff1e52f2d5e881c6a9b53c3eee55b433efcb63767ff65fda8279b33938f1033579ba945fe9f635413d65f82ac5fb1c6e415144eec4dadddaef8c3679e1082c1bad8e2158ec38618717d7fd61a453f7445d5e5919c8a2bfea1ac74e911d04060b31d8bdfd0714520f1162165f70e576e203a9988ada4f28cd9cda50d0d47141a8e6654cf5c617bedba58666fbded60304d66581429c56d30c822dfb33a2ff72572084beb3f525092fec88f2d77021726341695d71bbd0924354e66b755dbc400af9709fdfb6d04774a79f2944acbae1d32a4b90600d31328345f0c2933b1ebc10a7189f18e05bb1c8f3ef0e9819bf6f0d73c9a1c14232c4a2519d7d113c5319b0d63dfc807dda10e98814a90add0ed5b26d1da39fa7862b88ee07e75249aa5518ce18d18b93fe7e3794e300737f5713e280a2e4b2fe3316ef4ab2d78175ecec4bc04452a054d783d1f1008ab51fd004a1ababe3bb4f2ec4369a2760b87039b6dd802ffdf51289ab274a6fdeeb6253d388a1335a1848d58cfae4744970b67e6129060b4194306b01421f1594b2f42c536037c68bb708d5f6be3f894969c3cdb73296311acc251ac5c134f9a0e8ca326211c0fb99e74737d794cf4febfc373aa2c82f6f43cfc28a535498aceb176a6186e499295ece872b3f6a968369353637ce90762a369baeb781fc5147f1e527c9dd10a681ce142bc8c7cc32eb175005027470945972c624a5dbeac31ae33483478c11194b4004027aa8f3960be1b8d6e8f2b2bd91da6596e873f1c622cad3db744b9cb5b24fb1f84aae5616d138539df8c176c0dad4d633d7f6fbee5f3aca52872895b129b605620e0732d4896c33b8dcc79eba098f22c0cd838b859a85eeaf19a2f42f5c132eb90d47b0033da330217cafdc5c88c527b4d731f02588d97cff14f3e8ba577bb788b9586b4d156e78efcead3c8d74dd7cedd3b2bbf11ad85d44ea34daf639bbb71158606492f7eff28d25eaa5f6e27e7ca4cfdb0c1a30daca8cb1b353efcc8219e3aade8833846bb423209784cba0c4f3c40bf688e6742058f687ae22bda7fd3461657942f167c9d297f65f7a0cb2b6cfd7a622";
    const SIGNATURE: &str = "84581fa401382f03183c04500f1bf29938603187fe8c3c23b2f710893a0001387f20a0f6590974451d0915ab2e336fa776a96b9d21c4f284b18b24afb6f6fa1d81ef3a4fc21dabe1919db767d0374a20f96d9a8f9744fd84e8255228ec5cea3907f499959b5315c0aac1d7d7e24da6d6e48f67818f459cc99f6bd2449e5038367879377288a37a5f01a565fd1d14e0d99bef8f11987d2b7c0448576994b8b538dfec7a42af337b245038bce68e2c69869ead1b900271ef86c474d66e51f684bb1fa57f4a9038863ac6db47b0406d9cfb8dbc272e39bfbebf011d5deeabf6766ee48ee42e096fb22f3a6cc2fb5150d4002a13e31d5e4bc37efae27e42a701a127f56de73803a3c316a9e83ef799359a840e133e1fb6509e0453bb793fd819ad93bff4f35f56692b347b459a33779b61ebfc266ddaef7340d1378fc0a9c2bcd42bb98a8370c0a329cec66229519762880fb2c3c85360af02a477db2d6b01190fd73828144bb24a36b2dcdcb152c777049134998b5f5e69f15900cbbcac48d220708c6038cc63ec70bf1cfe62c890d3110fd75c44156a478489aee34e3902adc288aa4a95951b394b839c926f0244e343bc00ea035322999cdc333e3dadef36e59f82789f6be2d3681c3733577a151ebda13394212ac79f9e9dd5a04c4bb996063deac9a67cffb264448ca97bbb01095fee8dbe0760320924d7dac0885ad7aa99c48941356b07587ff25be81fd02f44bfe8bda02e50a86628c75886343198c8289ec3cbfd539ae3736c829d9c1771102b57a3a7232ef86fe59960e78fecc683daea5afab60935ae33b561009eb3edb0f622e1cc08c2b9eb6663bfe5b07ad4405498cd5669f6111f7e56505436eecb5b1aef7eec2763e3b2ca1f609b70679cb915f4b049796d323e33668db05cb43bc75c435a120df0c5e9002277bc894d9c976d94ef65d88f9c490bdd6d90bc6febe7cd2f4c90fe97b8f1b6e1372db628122ba3880f57931df763de66aad552bcb34dae1069cac793528c34aa97f0e2fa37960f77b8812d18e304022de22d1dc57b853d498b5025977381e0c94e62a5fe95c41fcbb1601b726a1282d4b4e0cd61189106a4a9f82bda44b6aaa3ab4d686b4d3e41754f138cea56dbc324637dbb783f77be8726dee2658158d9a6f4a3e8232da8aff36442933c8c415ccd59ca5a44ae3bfc271c1c5263b4edf62d16f3f80e781f6453832703cca790de04626386cb5d4d49a62c6c6589ffa70f917abc95a089cbe9acf869a1a7515c03aebd1533bd0be09dbc08a44b5b3a7dc80642753d7e577aaa85ab7caf3a51cc525ac170998462727aa4e36a19ea619724c3a6c8b2fac02b4de65f1148454ffe790566a84c4c8ca652d8df5f0767a45c4d6d78949ee904a608635372a6a810b2dbb4cbf2f9a9a08143613d4a37822f7c4b7a780f27bf64bea2be81137b4dd51b82ab3e3fb50f1e85b399729a5f06a7c314b36ed4474a2674417a43b877d69e33b0d82588fe23f648ddb1a2c38782ad66e4ce3697e56f505899fcdf3cc4b65f827ce30dc6f42f9d8c44420c2d724a932c02b4f00dd9d83c576ded44a88e5540a08075505821979d7a04a6577afb85521db4d07c0327bbfed28ea3510f056483e9d585c6454a093b14ac8ba498e8adcb4723d922f5f61a46074b9e9673694915fb5a96ac3a4ec1e20836d6758244502898f7926daa8fbcfffd9a9ef34b1a166f9e117d23acbe361d23c93ad9e2baa447890835ea37c2fd3a10fc855d14878088768de1fa2c9a2c9560c7e436081cc24f8735d03c12ad8af428729681fc784c23be7645fce74193737ba11df3630307a06475727df39d6df5126955ce4a3f9a20e0514d4b45a06e05189e3a048a80917c23b383906d206aa64cb8e8ee0fbcbf37a3c1d27f0b8d25c0d30c6eda2fd984af0674e88c0e200b20955ba43fa414ad64053aad33d640d05669494d53ab961620bd4a2c487ea870aea4d46c55e13c1388c00a27a7b9a67175a2167e6c52019b3f1ca5a95215e89f136aa18303d4e99668c5a5912e6815f42b6a4169dcbbc22556f0c46384125b9afa2338a2ffdc5ce3d54b9b8b3b9e2e4a93e9688c8741ed83cd653ba80105c3e098138003da289f0128eea9e9c81142a242e412797cc8c7151e299aead60ee093c2a52028e0daffa53e675acb98af88a52d5fabcb9d6bd4136412959c7ac03351cc87afa9fe0ae95c8c6f8a949ebb6ed0fc0c02186b17e9adfc812e3d1626ba89a33b3a694e6303c3f436da4ee528c85846b0ce16214f206bb41b6992b1578d6e0bb61feefdb3626c1095beee3e4ecfd4651309ddb16293792bdf48f85796d7f52f7488bb9f167c621cd5ebc137b769856a9a850f74b949810f73d654b03d835388c4ac359eb3e97b89efceb2a9e7d812ee8895b2633f963d6e2e9e61ad21da9d4de8ddf8b7501e11b48f3d15fee41ba899cb242d67320566bbea11e76e71df036ded0fea8aec586a2e41e351fdb521bd0dff43303fa23ed853e936e5f768b26ae833d12be262aab756bf226e852b1a836a7230a3e1067ded6c1747d5f5a700587bd54ae2eb40eb99d9ab1507abd8aa3e8ac385a9f6c7af006a17b418b6f63c235124ffa4bb9f57cee244cc5de162096da09dc7d92c75a4c2b6790e3ae3a4c72563fd879055fcaa7fc692812ffff8da0d08e37c7ba2c72eebc12db318906b3f635398418e06ce21dcdd047f2bfdfb3cd4d1d33852ae852e212a5c3e11f393edf1baeac48cb1fb5500c3f7e98d1ff68acfab568527f8dcd950ed5affbb0047406d73b67d301dc4a44eeb8240b2c386cdc0714186859cfe8106a44bfa7c305c845efab529cdc90d2a810fca8a16165cf98388faea6036a6dfebc1330a007ab86a57d2ca33aef904925c4c9bd02f85da60c1b905ca6ad5f27e5268c02d2d0785573d3bcdfcd25fa403a28b64500459e2233dff858a633d353bd3a1c4df5ad88e440de09175513ab95b15c50cbdecb9a39266f8468a6f816c68d18c3de73e0112d8d452db00c7fe4a005558fbef587e83995cdf976ec93dc7a4672f13d3f3e24725a2a56b82ecadc028bc1c19a95782505da573c09cbe89877e7c5da481a8cdb57aed092292aeafbdd4b433d33506c9f4a5ee29c5d786521dd8e7360c0f17881773425b439dc1c0a2a708853f90b329889ed018c05d82ff648c7627067a809d05cb9d0960b27d21c8ebb8077dec0b5ae146d2c05eda64dbfec48b8ebbfdfbbd58b04b5c09f6f2d2547cadf3b086b6334c9ee1ffbb146a28fdd213986c6cdf267d06f0b2c188b9cd3aec25802fc66360d9b8e7313df891847dea3f7cd111ccaac70dbdf1c14fb9ef1d60203a8f1601080a1227384954566b6e737c9496989aecf1f40f141a2333535a62697c8fa3aeb5ebf5f8fb03172e3b6b738a8c91a8abb2e2e9fc1f2736474b555b758b99a0cefdfe0000000000000000000000000014263543";
    const SERIALIZED_MESSAGE: &str = "a1666669656c64316c54657374206d657373616765";

    #[test]
    fn test_cose_roundtrip_encode_signature() {
        let signature =
            Signature::from_cose(&CoseSign1Bytes::from(hex::decode(SIGNATURE).unwrap())).unwrap();
        let cose_bytes = signature.to_cose();
        let decoded_signature = Signature::from_cose(&cose_bytes).unwrap();
        assert_eq!(signature.inner(), decoded_signature.inner());
    }

    #[test]
    fn test_verify_testvector() {
        let verifying_key =
            VerifyingKey::from_cose(&CoseKeyBytes::from(hex::decode(VERIFYING_KEY).unwrap()))
                .unwrap();
        let signature =
            Signature::from_cose(&CoseSign1Bytes::from(hex::decode(SIGNATURE).unwrap())).unwrap();
        let serialized_message = SerializedMessage::from_bytes(
            hex::decode(SERIALIZED_MESSAGE).unwrap(),
            CoapContentFormat::Cbor,
        );

        let namespace = SigningNamespace::ExampleNamespace;

        assert!(signature.verify(serialized_message.as_ref(), &verifying_key, &namespace));
    }

    #[test]
    fn test_sign_detached_roundtrip() {
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let message = "Test message";
        let namespace = SigningNamespace::ExampleNamespace;

        let (signature, serialized_message) =
            signing_key.sign_detached(&message, &namespace).unwrap();

        let verifying_key = signing_key.to_verifying_key();
        assert!(signature.verify(serialized_message.as_ref(), &verifying_key, &namespace));
    }

    #[test]
    fn test_countersign_detatched() {
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let message = "Test message";
        let namespace = SigningNamespace::ExampleNamespace;

        let (signature, serialized_message) =
            signing_key.sign_detached(&message, &namespace).unwrap();

        let countersignature = signing_key
            .counter_sign_detached(
                serialized_message.as_bytes().to_vec(),
                &signature,
                &namespace,
            )
            .unwrap();

        let verifying_key = signing_key.to_verifying_key();
        assert!(countersignature.verify(serialized_message.as_ref(), &verifying_key, &namespace));
    }

    #[test]
    fn test_fail_namespace_changed() {
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let message = "Test message";
        let namespace = SigningNamespace::ExampleNamespace;

        let (signature, serialized_message) =
            signing_key.sign_detached(&message, &namespace).unwrap();

        let different_namespace = SigningNamespace::ExampleNamespace2;
        let verifying_key = signing_key.to_verifying_key();

        assert!(!signature.verify(
            serialized_message.as_ref(),
            &verifying_key,
            &different_namespace
        ));
    }
}
