//! SHA3-256 (FIPS 202).

hash_module!(Sha3_256, 32);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answer_abc() {
        assert_eq!(
            hex::encode(digest(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
    }

    #[test]
    fn known_answer_empty() {
        assert_eq!(
            hex::encode(digest(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    /// 1 600 bits of `0xa3`, the FIPS 202 long message.
    #[test]
    fn known_answer_200_a3() {
        assert_eq!(
            hex::encode(digest(&[0xa3u8; 200])),
            "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"
        );
    }

    #[test]
    fn incremental_matches_one_shot() {
        let mut hasher = Sha3_256::new();
        hasher.update(b"a");
        hasher.update(b"bc");
        assert_eq!(hasher.finalize(), digest(b"abc"));
    }
}
