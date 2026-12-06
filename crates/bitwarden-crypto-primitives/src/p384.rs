//! NIST P-384 keys and ECDH.

nist_curve_module!(
    p384,
    48,
    "0000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000",
    // P-384 group order `n` (SEC 2 §2.4.2).
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
    581a0db248b0a77aecec196accc52973"
);
