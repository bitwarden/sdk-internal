//! Wycheproof vectors for the signature primitives.

use bitwarden_crypto_primitives::ml_dsa_44;
use serde::Deserialize;

use crate::{CaseInfo, Hex, Runner, load};

/// `mldsa_verify_schema.json`.
#[derive(Deserialize)]
struct MlDsaGroup {
    #[serde(rename = "publicKey")]
    public_key: Hex,
    tests: Vec<MlDsaCase>,
}

#[derive(Deserialize)]
struct MlDsaCase {
    #[serde(flatten)]
    case: CaseInfo,
    msg: Hex,
    sig: Hex,
    /// FIPS 204 context string. The facade signs and verifies with an empty context only.
    #[serde(default)]
    ctx: Option<Hex>,
}

#[test]
fn ml_dsa_44_verify() {
    const NAME: &str = "mldsa_44_verify";

    let file = load::<MlDsaGroup>(NAME);
    let mut runner = Runner::new(NAME);

    for group in &file.groups {
        let key = ml_dsa_44::VerifyingKey::from_bytes(&group.public_key).ok();

        for case in &group.tests {
            if case.ctx.as_deref().is_some_and(|ctx| !ctx.is_empty()) {
                runner.skip();
                continue;
            }

            let accepted = key
                .as_ref()
                .is_some_and(|key| key.verify(&case.msg, &case.sig).is_ok());

            runner.check_accepted(&case.case, accepted);
        }
    }

    runner.finish(&file, 1);
}
