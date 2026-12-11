//! Instantiates the composite ML-KEM algorithms over P-384 and P-521 ([§6]) with a declarative
//! macro.
//!
//! [§6]: https://datatracker.ietf.org/doc/html/draft-ietf-lamps-pq-composite-kem-23#section-6

use super::{
    CompositeMlKem,
    ecdh::{EcdhP384, EcdhP521},
    mlkem::{MlKem768, MlKem1024},
};

/// Declares one composite algorithm from its components and label.
macro_rules! composite_ml_kem {
    ($name:ident, $pq:ty, $classical:ty, $label:expr, $doc:expr) => {
        #[doc = $doc]
        pub(crate) struct $name;

        impl CompositeMlKem for $name {
            type Pq = $pq;
            type Classical = $classical;

            const LABEL: &'static [u8] = $label;
        }
    };
}

composite_ml_kem!(
    MlKem768EcdhP384,
    MlKem768,
    EcdhP384,
    b"MLKEM768-P384",
    "id-MLKEM768-ECDH-P384-SHA3-256 (1.3.6.1.5.5.7.6.60)."
);

composite_ml_kem!(
    MlKem1024EcdhP384,
    MlKem1024,
    EcdhP384,
    b"MLKEM1024-P384",
    "id-MLKEM1024-ECDH-P384-SHA3-256 (1.3.6.1.5.5.7.6.63)."
);

composite_ml_kem!(
    MlKem1024EcdhP521,
    MlKem1024,
    EcdhP521,
    b"MLKEM1024-P521",
    "id-MLKEM1024-ECDH-P521-SHA3-256 (1.3.6.1.5.5.7.6.66)."
);
