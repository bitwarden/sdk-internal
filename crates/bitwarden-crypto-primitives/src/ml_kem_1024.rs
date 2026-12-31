//! ML-KEM-1024 key encapsulation (FIPS 203).

ml_kem_module!(ml_kem_1024, 1568, 1568);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decapsulation_recovers_the_encapsulated_secret() {
        let key = DecapsulationKey::generate();

        let (ciphertext, sender_secret) = key.encapsulation_key().encapsulate();
        assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);
        assert_eq!(
            *key.decapsulate(&ciphertext).expect("valid"),
            *sender_secret
        );
    }

    #[test]
    fn encodings_roundtrip() {
        let key = DecapsulationKey::generate();

        assert_eq!(
            *DecapsulationKey::from_seed(&key.seed()).seed(),
            *key.seed()
        );

        let encoded = key.encapsulation_key().to_bytes();
        assert_eq!(encoded.len(), ENCAPSULATION_KEY_LEN);
        assert!(EncapsulationKey::from_bytes(&encoded).expect("valid") == key.encapsulation_key());
    }

    /// A mangled ciphertext decapsulates to a different secret rather than failing.
    #[test]
    fn rejects_implicitly() {
        let key = DecapsulationKey::generate();
        let (mut ciphertext, sender_secret) = key.encapsulation_key().encapsulate();
        ciphertext[0] ^= 0x01;

        assert_ne!(
            *key.decapsulate(&ciphertext).expect("valid"),
            *sender_secret
        );
    }

    #[test]
    fn rejects_a_ciphertext_of_the_wrong_length() {
        assert_eq!(
            DecapsulationKey::generate()
                .decapsulate(&vec![0u8; CIPHERTEXT_LEN - 1])
                .err(),
            Some(Error::InvalidParameters)
        );
    }

    /// A malformed encapsulation key is an invalid key, whatever its defect.
    #[test]
    fn rejects_an_encapsulation_key_of_the_wrong_length() {
        assert_eq!(
            EncapsulationKey::from_bytes(&vec![0u8; ENCAPSULATION_KEY_LEN - 1]).err(),
            Some(Error::InvalidKey)
        );
    }
}
