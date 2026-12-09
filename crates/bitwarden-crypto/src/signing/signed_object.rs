use ciborium::value::Integer;
use coset::{CborSerializable, CoseSign1, iana::CoapContentFormat};
use serde::{Serialize, de::DeserializeOwned};

use super::{
    SigningNamespace, content_type, message::SerializedMessage, namespace, signing_key::SigningKey,
    verifying_key::VerifyingKey,
};
use crate::{
    CoseSign1Bytes, CryptoError, KEY_ID_SIZE,
    content_format::CoseSign1ContentFormat,
    cose::{CoseSerializable, SIGNING_NAMESPACE},
    error::{EncodingError, SignatureError},
    keys::KeyId,
};

/// A signed object is a message containing a payload and signature that attests the payload's
/// integrity and authenticity for a specific namespace and signature key. In order to gain access
/// to the payload, the caller must provide the correct namespace and verifying key, ensuring that
/// the caller cannot forget to validate the signature before using the payload.
#[derive(Clone, Debug)]
pub struct SignedObject(pub(crate) CoseSign1);

impl From<CoseSign1> for SignedObject {
    fn from(cose_sign1: CoseSign1) -> Self {
        SignedObject(cose_sign1)
    }
}

impl PartialEq for SignedObject {
    fn eq(&self, other: &Self) -> bool {
        self.to_cose() == other.to_cose()
    }
}

impl SignedObject {
    /// Parses the signature headers and returns the content type of the signed data. The content
    /// type indicates how the serialized message that was signed was encoded.
    pub fn content_type(&self) -> Result<CoapContentFormat, CryptoError> {
        content_type(&self.0.protected)
    }

    /// Returns the signing key ID from the COSE protected header.
    pub fn signed_by_id(&self) -> Result<KeyId, CryptoError> {
        let key_id_bytes = &self.0.protected.header.key_id;
        let key_id: [u8; KEY_ID_SIZE] = key_id_bytes
            .clone()
            .try_into()
            .map_err(|_| SignatureError::InvalidSignature)?;
        Ok(KeyId::from(key_id))
    }

    /// Deserializes the payload without verifying the signature.
    /// This is intended for debug logging only, to debug structs without having to explicitly
    /// verify their signature first. WARNING: YOU MUST NOT USE THIS EXCEPT FOR DEBUG LOGGING.
    #[doc(hidden)]
    pub fn dangerous_unverified_decode_do_not_use_except_for_debug_logs<
        Message: DeserializeOwned,
    >(
        &self,
    ) -> Option<Message> {
        let payload = self.0.payload.as_deref()?;
        let content_type = self.content_type().ok()?;
        SerializedMessage::from_bytes(payload.to_vec(), content_type)
            .decode()
            .ok()
    }

    fn inner(&self) -> &CoseSign1 {
        &self.0
    }

    /// Returns the signing namespace from the COSE protected header, without verifying the
    /// signature.
    pub fn namespace(&self) -> Result<SigningNamespace, CryptoError> {
        namespace(&self.0.protected)
    }

    fn payload(&self) -> Result<Vec<u8>, CryptoError> {
        self.0
            .payload
            .as_ref()
            .ok_or(SignatureError::InvalidSignature.into())
            .map(|payload| payload.to_vec())
    }

    /// Verifies the signature of the signed object and returns the payload, if the signature is
    /// valid.
    pub fn verify_and_unwrap<Message: DeserializeOwned>(
        &self,
        verifying_key: &VerifyingKey,
        namespace: &SigningNamespace,
    ) -> Result<Message, CryptoError> {
        SerializedMessage::from_bytes(
            self.verify_and_unwrap_bytes(verifying_key, namespace)?,
            self.content_type()?,
        )
        .decode()
        .map_err(Into::into)
    }

    /// Verifies the signature of the signed object and returns the payload as raw bytes, if the
    /// signature is valid.
    fn verify_and_unwrap_bytes(
        &self,
        verifying_key: &VerifyingKey,
        namespace: &SigningNamespace,
    ) -> Result<Vec<u8>, CryptoError> {
        if self.inner().protected.header.alg.is_none() {
            return Err(SignatureError::InvalidSignature.into());
        }

        if self.namespace()? != *namespace {
            return Err(SignatureError::InvalidNamespace.into());
        }

        self.inner()
            .verify_signature(&[], |sig, data| verifying_key.verify_raw(sig, data))?;
        self.payload()
    }
}

impl SigningKey {
    /// Signs the given payload with the signing key, under a given namespace.
    /// This is is the underlying implementation of the `sign` method, and takes
    /// a raw byte array as input.
    fn sign_bytes(
        &self,
        serialized_message: &SerializedMessage,
        namespace: &SigningNamespace,
    ) -> Result<SignedObject, CryptoError> {
        let cose_sign1 = coset::CoseSign1Builder::new()
            .protected(
                coset::HeaderBuilder::new()
                    .algorithm(self.cose_algorithm())
                    .key_id((&self.id).into())
                    .content_format(serialized_message.content_type())
                    .value(
                        SIGNING_NAMESPACE,
                        ciborium::Value::Integer(Integer::from(namespace.as_i64())),
                    )
                    .build(),
            )
            .payload(serialized_message.as_bytes().to_vec())
            .create_signature(&[], |pt| self.sign_raw(pt))
            .build();
        Ok(SignedObject(cose_sign1))
    }

    /// Signs the given payload with the signing key, under a given namespace.
    /// This returns a [`SignedObject`] object, that contains the payload.
    /// The payload is included in the signature, and does not need to be provided when verifying
    /// the signature.
    ///
    /// This should be used when only one signer is required, so that only one object needs to be
    /// kept track of.
    /// ```
    /// use bitwarden_crypto::{SigningNamespace, SignatureAlgorithm, SigningKey};
    /// use serde::{Serialize, Deserialize};
    ///
    /// const EXAMPLE_NAMESPACE: SigningNamespace = SigningNamespace::SignedPublicKey;
    ///
    /// #[derive(Serialize, Deserialize, Debug, PartialEq)]
    /// struct TestMessage {
    ///   field1: String,
    /// }
    ///
    /// let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
    /// let message = TestMessage {
    ///   field1: "Test message".to_string(),
    /// };
    /// let namespace = EXAMPLE_NAMESPACE;
    /// let signed_object = signing_key.sign(&message, &namespace).unwrap();
    /// // The signed object can be verified using the verifying key:
    /// let verifying_key = signing_key.to_verifying_key();
    /// let payload: TestMessage = signed_object.verify_and_unwrap(&verifying_key, &namespace).unwrap();
    /// assert_eq!(payload, message);
    /// ```
    pub fn sign<Message: Serialize>(
        &self,
        message: &Message,
        namespace: &SigningNamespace,
    ) -> Result<SignedObject, CryptoError> {
        self.sign_bytes(&SerializedMessage::encode(message)?, namespace)
    }
}

impl CoseSerializable<CoseSign1ContentFormat> for SignedObject {
    fn from_cose(bytes: &CoseSign1Bytes) -> Result<Self, EncodingError> {
        Ok(SignedObject(
            CoseSign1::from_slice(bytes.as_ref())
                .map_err(|_| EncodingError::InvalidCoseEncoding)?,
        ))
    }

    fn to_cose(&self) -> CoseSign1Bytes {
        self.0
            .clone()
            .to_vec()
            .expect("SignedObject is always serializable")
            .into()
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use crate::{
        CoseKeyBytes, CoseSerializable, CoseSign1Bytes, CryptoError, SignatureAlgorithm,
        SignedObject, SigningKey, SigningNamespace, VerifyingKey,
    };

    const VERIFYING_KEY: &str = "a5010702500f1bf29938603187fe8c3c23b2f7108903382f048102205905207efe64c2ee173941c85ec7a7a4bee1cff11f79a3dc12523bd9b56b2d34c274baf61ec619d50af0026d101a835f6ae0b1b7783166e68ced10ddaa03e36f985ada866d240fd66226f13f71a42aeb759f34be3515728518160eec84656f9d5168efc792695644f2eb5f71c048b54087a43386eb86b58739725c16b5fa95ad6d991991c1a5b52f220678e0f0a8b91806f3cb0fddafa18ec3b65227696ddeceda7635af008e69369e019f40e38c9145680b9b10fbd4d3e4769150842916e34f5f700ce5731188e4664ae7c3b19f7eef373177571948d07603979110f71eb42116ca827da63f99a909da359bd43ff981ca981bc1e3a583f5b69481cd50e36d90e43b3590d135c4fa717159f55345f688e246a78ae6836e428fa58d7007d03e973840837f11866ef092c38a995828da941638a5b031d88b4cfd11ae3c0097b4f1795c2fa3a6efee6750888932474960f689bd701a9beefe40f2221bdaff4336f16bd67858218b2b57653fc858129d67a91fa9efe2e0c83517052a83a6e918f893860d124e25309a6c429e59a9aaa58762f279f529e4fa1610d92638186eaa0b85b420f698142c7940a23e4ded8efc4005d8c1999588dc8faa7d1060b2b2710fc33434683b07873fb26704f4b9d65b2c43b33eab8a1ea1c42922a2320fb1a0d052d73368aadec63a957a313eb178079730949746b36557c8c69976c2473ebc10e250112514721c170d1c189fa8940767c080d16f542f2c5fe130896f67ff1e52f2d5e881c6a9b53c3eee55b433efcb63767ff65fda8279b33938f1033579ba945fe9f635413d65f82ac5fb1c6e415144eec4dadddaef8c3679e1082c1bad8e2158ec38618717d7fd61a453f7445d5e5919c8a2bfea1ac74e911d04060b31d8bdfd0714520f1162165f70e576e203a9988ada4f28cd9cda50d0d47141a8e6654cf5c617bedba58666fbded60304d66581429c56d30c822dfb33a2ff72572084beb3f525092fec88f2d77021726341695d71bbd0924354e66b755dbc400af9709fdfb6d04774a79f2944acbae1d32a4b90600d31328345f0c2933b1ebc10a7189f18e05bb1c8f3ef0e9819bf6f0d73c9a1c14232c4a2519d7d113c5319b0d63dfc807dda10e98814a90add0ed5b26d1da39fa7862b88ee07e75249aa5518ce18d18b93fe7e3794e300737f5713e280a2e4b2fe3316ef4ab2d78175ecec4bc04452a054d783d1f1008ab51fd004a1ababe3bb4f2ec4369a2760b87039b6dd802ffdf51289ab274a6fdeeb6253d388a1335a1848d58cfae4744970b67e6129060b4194306b01421f1594b2f42c536037c68bb708d5f6be3f894969c3cdb73296311acc251ac5c134f9a0e8ca326211c0fb99e74737d794cf4febfc373aa2c82f6f43cfc28a535498aceb176a6186e499295ece872b3f6a968369353637ce90762a369baeb781fc5147f1e527c9dd10a681ce142bc8c7cc32eb175005027470945972c624a5dbeac31ae33483478c11194b4004027aa8f3960be1b8d6e8f2b2bd91da6596e873f1c622cad3db744b9cb5b24fb1f84aae5616d138539df8c176c0dad4d633d7f6fbee5f3aca52872895b129b605620e0732d4896c33b8dcc79eba098f22c0cd838b859a85eeaf19a2f42f5c132eb90d47b0033da330217cafdc5c88c527b4d731f02588d97cff14f3e8ba577bb788b9586b4d156e78efcead3c8d74dd7cedd3b2bbf11ad85d44ea34daf639bbb71158606492f7eff28d25eaa5f6e27e7ca4cfdb0c1a30daca8cb1b353efcc8219e3aade8833846bb423209784cba0c4f3c40bf688e6742058f687ae22bda7fd3461657942f167c9d297f65f7a0cb2b6cfd7a622";
    const SIGNED_OBJECT: &str = "84581fa401382f03183c04500f1bf29938603187fe8c3c23b2f710893a0001387f20a055a1666669656c64316c54657374206d65737361676559097471d84ec819b9bfd0a2931d631645c18d7539e2a5ebb5501bbb3b5b1adb29a5b625fc52d3513b63060793cd02b140159a04cf0d518af2b67eb7f4a6e2dbcb4fc0cd7538dbc8240126da8163631e2cc502741577fc300ff55f9c6d09af10b0f97e2d0c05fb5f5c31357daf0ebf05d1ac4bf9e29e55c61165fb4ef9ae6109f357436707a0c9cc8f0c29c7be69ab316e3ae9516bcc3e75fdeee7aca978febf115cb3003608b93155a9ced11629490c1c939c84714268a3edac81c9e858566e973404d5c97bca6faa6d2c7c14b76c445ca500e9a41320264e3f88bdd041f7b6de4dcb8245efa37a463997f7ee8ae690327388c50a0e3e8953a616564c292362c42a459b13b69a7772b2fda671072eb122a80c1cbb9543ca07b5e7ac113aa08087fe3b71dbcf9dc3e9fade6756c0bcfceb91ab576bccf823be02648d224827d9631ea35033205171a392fe5e81fbb375e982fe3cfbe880ba8d996887ff0e073da2836997d1b1a9ef9da7e81151164d7114f19280463317c7d78dc19df6144bc4d3c1841aa7e4702c998020c53efe94689cf0144e17e8059621f20cac144b3a1ce9ae88b2f633e796734c26666c0e670ddb8a5a81e4557cfacccfec3d6f3e6e8c660053f6d2e0da1b24a95d8d692d38896c68dd3326d533578f15a12b600774be0f42516748825425e11dba33b090ae4f9b4cb4ccb2da4ea2e3f32ade02dc78af8eb187a914fba64c2b398a678052e8370a558ad83e9e769e5a44aa07f995721b3963c60f8c8256cb7b06ef32e111ac8d33480feaee24a562618352dbfdaceaa64f153d50a330d306860a110c28cf0979fa5d97851daf2ceacd0b32f0a953d74588ebbdf0f9205f2bd931654fbb7fab5ab4d4fb1b305414003dc601f923a731b23e1f2af7511d92ae970cfb7ffff343c08257eb356ae8cb84a6e628c4f0c43ccd7757066db80708465f3ca31aedfa4c140eaf197fe1d26a96fc52742e40aa9a47021bd9eee5697e5e58eb73d76f636b503c27d2a1f75f406e4312e8e432469bbb442b69c9ff466e558d09dc23a65bc05fd197fae1371c8e4723d24bddfa0f94c1596581714ad8ef39d2e579d014217e098e926bc69c6db47b3ec096eb2cc16832e7e35911328e73ee55a011fe2274c497ff14920e0da7d58e65b06a1be5252ebfb14539b2bffac0fbcee0f498bbeb7c7142e100fc47dfe46a7886e9bfadb9b6ac622669fa87b0b06291291a2b28bf1af9a7add004435d643da2de1906801adf1e8b91230ae8efe1f0da86310d99c4b53aaab6fb64223daa9a6906f8f17c051720856b568d852d06e36694636537113a238ca86422dae98d9b216e4c170f0cf6af3503365995818c8fa0c2ed454fcae3b25bccb71d50653dac435a84c6de26e6741d1d1671d3a58639a1fd59e76ad3836bdcc7f0ac46ea48760c27d944c28738587e06ddb64a078cb68813c2a3aac4d4c6ec850a47f1670bd54e45101af8ae70f6d4932ff86dba8196919fe18180da3b8909af0a758c9623be18c2ea36c45df077aa81443a346c6a18f5e53a96858e43253aeb943569d3cc24184022fd2af0e679ac4935404b9d666b4bfc11bdf928bbded0e440a7dbb5b0e59c3e8e64fba24cd33498b55eb93e3e1261fd26f930dac0d981c7089915df07af3c4cf02d58513a8a6f0a12e1bf04d47ee301bfe49b07a116d663010b9f6dad4f9f3f77d0c15ce1d5c46df04cec8b84cb88381adfac91b280f87d83358cf36a24be9ec0ffe939bc62af3d3a7a5cdde3388de9c7f7557f2829f04e394184adea4c52f0b6b4fb6893f1772f1c124e7a742b38d1d1f90b5036c1c47950ed65081cea722b1c454e96847038cbbd3fd1fbf8427d43988da5172ab9aaf183c8f145961ed81ea3c3bfc2f6a85859b7e954fc3040e6f675e4642029889fcd2443798e03d139058b13817645749a7cd12054fd6091566424fcf73831faaa33437355d313c18c705749cf827575c61f6012310e59a14ddfc538458c23c1859fb858b893a547d15f862e7e917d6e56f4e5f755565a9931907c137a89f7750771b285f375a806859bd98cade828d280f577e1a754fd5d16603a8ed0332269053b432c57cbfddae6311f975bb317db8437655a0a5dd5eeb5d6421de89dac69ad4fd833bd87f508a252e98f522337e74cb34fa36a58f3ae0e2e527835e52d307f6481a20966afc580f9bca73f77bdebdb8e589411aa53080e35737c6ed48a02f91baa278d28d0a351ed369ce0833fa5937e492544349ebdb1944c1b8e1eaa80f5da572d73ec0ed3bd83efd450656e9e53b018b547f642346b57d928d2b7ffe554013602a7dd530634b671fa8f4f7aa8843b893d441c0cdb3cd2c4dfea01038c649efce83daf3749d398d81cff0258eadee607bbabb6102bf9eebc3e0bd04acb0c8b8d5f530b3f5b7cd70a3cdee01e6a2d27d8ab5fd9f05608682fe9edb97a1fb861a9e08054aee8c15a8bbd5eb332de4835ba5241117736960cb9802682efab81fd94a150173cc1ecd05b979ff096423e59c96df1d8382bf7a486ed9662187651b07407af0fec25da87bfbd71b371b18fffcf8df528841fb97d6f09faf7d10900caa2743f74b665694d6dd40bf603583a43f883ebdfd065776660be37250d0d74b8094532b4037c9e604afa7d54f347e2d22b94740c4edfdb0d51d2dbcd79627137041d1d68177071a5e3d900c66514e0b234562ec5b24bd078ef7760cbf4c0e3c4c9162db5de305961b53a27c535546d3e9d150e198d6d66afcbdbc9ea775646290d12ec4b2369fe2582715a9e432e588ffc4caae2304444f965d40dcfa222981968a1b0cce1c9d74674b970d24d9ba434017d4e3c58a499bbdf4d0fe8c064dad01ca456f66daf576ffb5906a904ebddb3124e79bb25400384ad1cff8f61c5ac8004acbd36e081976cf71691d1854f713e186013d060ef6c692c6b98cf9dcb1ee66302180795aec9c90c1bb2be36fa9ad226a017c3775b7f000f49e9bf260293e65365932d170d4aca40cc7b0d8d6ff06e3fb2da36749adb4f4e39e8a9d7ce22e5faa4493d98cca85553949b317f97ed1d7a0e32cdf1c558fcc00c0783f24f4619a884ab12e95fcdaab2d618bbe36a83a9abcb9f9b81fc1e6f0aa2a261f883229a727500e681bfbf3c89c2035a5d72d1a9b6124465023d20245aaa8abeb312e9e46b4f8bf123c80575a22fe4b80245b2f505217d66d550db9396efd9856bada27e20001f55c337c4398e4384518d74d890e87c53f45ba055608ff16a1b9a243c96c04fab0874d6de2f619c6127599ffecc8805134a4f8c959aa0a6afb9c0e4e5eb4b5359698f91acbdc5f6040514162d3e516673858e979d9fa0b1d0e4e7ea13215c636f788592969a9da5a9b3c7cdd0d2d3dbf700000000000000000000000000000f192d42";

    #[derive(Deserialize, Debug, PartialEq, Serialize)]
    struct TestMessage {
        field1: String,
    }

    #[test]
    fn test_roundtrip_cose() {
        let signed_object =
            SignedObject::from_cose(&<CoseSign1Bytes>::from(hex::decode(SIGNED_OBJECT).unwrap()))
                .unwrap();
        assert_eq!(
            signed_object.content_type().unwrap(),
            coset::iana::CoapContentFormat::Cbor
        );
        let cose_bytes = signed_object.to_cose();
        assert_eq!(
            cose_bytes,
            CoseSign1Bytes::from(hex::decode(SIGNED_OBJECT).unwrap())
        );
    }

    #[test]
    fn test_verify_and_unwrap_testvector() {
        let test_message = TestMessage {
            field1: "Test message".to_string(),
        };
        let signed_object =
            SignedObject::from_cose(&<CoseSign1Bytes>::from(hex::decode(SIGNED_OBJECT).unwrap()))
                .unwrap();
        let verifying_key =
            VerifyingKey::from_cose(&<CoseKeyBytes>::from(hex::decode(VERIFYING_KEY).unwrap()))
                .unwrap();
        let namespace = SigningNamespace::ExampleNamespace;
        let payload: TestMessage = signed_object
            .verify_and_unwrap(&verifying_key, &namespace)
            .unwrap();
        assert_eq!(payload, test_message);
    }

    #[test]
    fn test_sign_verify_and_unwrap_roundtrip() {
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let test_message = TestMessage {
            field1: "Test message".to_string(),
        };
        let namespace = SigningNamespace::ExampleNamespace;
        let signed_object = signing_key.sign(&test_message, &namespace).unwrap();
        let verifying_key = signing_key.to_verifying_key();
        let payload: TestMessage = signed_object
            .verify_and_unwrap(&verifying_key, &namespace)
            .unwrap();
        assert_eq!(payload, test_message);
    }

    #[test]
    fn test_fail_namespace_changed() {
        let signing_key = SigningKey::make(SignatureAlgorithm::MlDsa44);
        let test_message = TestMessage {
            field1: "Test message".to_string(),
        };
        let namespace = SigningNamespace::ExampleNamespace;
        let signed_object = signing_key.sign(&test_message, &namespace).unwrap();
        let verifying_key = signing_key.to_verifying_key();

        let different_namespace = SigningNamespace::ExampleNamespace2;
        let result: Result<TestMessage, CryptoError> =
            signed_object.verify_and_unwrap(&verifying_key, &different_namespace);
        assert!(result.is_err());
    }
}
