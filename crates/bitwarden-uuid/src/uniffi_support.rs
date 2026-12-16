//! This module contains custom type converters for Uniffi.

use bitwarden_uniffi_error::convert_result;
use uuid::Uuid;

uniffi::custom_type!(Uuid, String, {
    remote,
    try_lift: |val| convert_result(Uuid::parse_str(&val)),
    lower: |obj| obj.to_string(),
});
