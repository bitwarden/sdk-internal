use super::ml_dsa;

pub(crate) type SigningKey = ml_dsa::SigningKey<::ml_dsa::MlDsa65>;
pub(crate) type VerifyingKey = ml_dsa::VerifyingKey<::ml_dsa::MlDsa65>;
