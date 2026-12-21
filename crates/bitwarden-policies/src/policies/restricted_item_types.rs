use bitwarden_api_api::models::CipherType as ApiCipherType;
use bitwarden_organizations::OrganizationUserType;
use serde::{Deserialize, Deserializer, Serialize};

use crate::{PolicyDefinition, PolicyType, policy_type::PolicyDataType};

/// Restricted Item Types policy.
pub struct RestrictedItemTypesPolicy;

impl PolicyDefinition for RestrictedItemTypesPolicy {
    type Data = RestrictedItemTypesPolicyData;

    fn policy_type(&self) -> PolicyType {
        PolicyType::RestrictedItemTypes
    }

    fn to_erased(&self, data: Self::Data) -> PolicyDataType {
        PolicyDataType::RestrictedItemTypes(data)
    }

    fn exempt_roles(&self) -> &[OrganizationUserType] {
        &[]
    }
}

/// The wire value of `CipherType::Card`, which a Restricted Item Types policy restricts when it
/// carries no `restrictedTypes` list.
const CARD_CIPHER_TYPE: u8 = 3;

/// Configuration data for the Restricted Item Types policy.
///
/// Policies created before the `restrictedTypes` field existed carry no data (or data without
/// that field) and always restrict cards. This matches the legacy client behavior, so the
/// [`Default`] restricts `[Card]`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[bitwarden_ffi::wasm_record]
pub struct RestrictedItemTypesPolicyData {
    /// The restricted cipher types, as their numeric `CipherType` wire values.
    ///
    /// Stored as raw numbers rather than `bitwarden_vault::CipherType` because this crate sits
    /// below `bitwarden-vault` and cannot depend on it. Unknown values are dropped and duplicates
    /// removed during deserialization. An empty list restricts nothing.
    #[serde(
        default = "default_restricted_types",
        deserialize_with = "deserialize_restricted_types"
    )]
    pub restricted_types: Vec<u8>,
}

impl Default for RestrictedItemTypesPolicyData {
    fn default() -> Self {
        Self {
            restricted_types: default_restricted_types(),
        }
    }
}

impl RestrictedItemTypesPolicyData {
    /// Parses the raw `data` of a Restricted Item Types [`Policy`](crate::Policy) record.
    ///
    /// Missing, `null`, malformed, or non-object data falls back to [`Default`] (`[Card]`),
    /// mirroring the legacy client's `getRestrictedItemTypes`.
    pub fn from_policy_data(data: Option<&str>) -> Self {
        data.and_then(|raw| serde_json::from_str(raw).ok())
            .unwrap_or_default()
    }
}

fn default_restricted_types() -> Vec<u8> {
    vec![CARD_CIPHER_TYPE]
}

/// Lenient deserializer for `restrictedTypes`, matching the legacy client: a non-array value
/// (including `null`) means `[Card]`; otherwise unknown or non-numeric entries are dropped and
/// duplicates removed, preserving first-seen order.
fn deserialize_restricted_types<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: Deserializer<'de>,
{
    let serde_json::Value::Array(values) = serde_json::Value::deserialize(deserializer)? else {
        return Ok(default_restricted_types());
    };

    let mut restricted_types = Vec::new();
    for value in values {
        let Some(number) = value.as_i64() else {
            continue;
        };
        if matches!(ApiCipherType::from_i64(number), ApiCipherType::__Unknown(_)) {
            continue;
        }
        let Ok(number) = u8::try_from(number) else {
            continue;
        };
        if !restricted_types.contains(&number) {
            restricted_types.push(number);
        }
    }
    Ok(restricted_types)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: Option<&str>) -> Vec<u8> {
        RestrictedItemTypesPolicyData::from_policy_data(data).restricted_types
    }

    #[test]
    fn default_restricts_cards() {
        assert_eq!(
            RestrictedItemTypesPolicyData::default().restricted_types,
            vec![CARD_CIPHER_TYPE]
        );
    }

    #[test]
    fn missing_data_restricts_cards() {
        assert_eq!(parse(None), vec![CARD_CIPHER_TYPE]);
    }

    #[test]
    fn null_data_restricts_cards() {
        assert_eq!(parse(Some("null")), vec![CARD_CIPHER_TYPE]);
    }

    #[test]
    fn invalid_json_restricts_cards() {
        assert_eq!(parse(Some("not json")), vec![CARD_CIPHER_TYPE]);
    }

    #[test]
    fn non_object_data_restricts_cards() {
        assert_eq!(parse(Some("[1, 2]")), vec![CARD_CIPHER_TYPE]);
        assert_eq!(parse(Some("42")), vec![CARD_CIPHER_TYPE]);
    }

    #[test]
    fn object_without_restricted_types_restricts_cards() {
        assert_eq!(parse(Some("{}")), vec![CARD_CIPHER_TYPE]);
        assert_eq!(parse(Some(r#"{"other":true}"#)), vec![CARD_CIPHER_TYPE]);
    }

    #[test]
    fn non_array_restricted_types_restricts_cards() {
        assert_eq!(
            parse(Some(r#"{"restrictedTypes":null}"#)),
            vec![CARD_CIPHER_TYPE]
        );
        assert_eq!(
            parse(Some(r#"{"restrictedTypes":"3"}"#)),
            vec![CARD_CIPHER_TYPE]
        );
    }

    #[test]
    fn explicit_types_are_parsed() {
        assert_eq!(parse(Some(r#"{"restrictedTypes":[1,4]}"#)), vec![1, 4]);
    }

    #[test]
    fn empty_list_restricts_nothing() {
        assert_eq!(parse(Some(r#"{"restrictedTypes":[]}"#)), Vec::<u8>::new());
    }

    #[test]
    fn unknown_and_non_numeric_values_are_dropped() {
        assert_eq!(
            parse(Some(
                r#"{"restrictedTypes":[0,2,99,-1,300,"4",null,1.5,5]}"#
            )),
            vec![2, 5]
        );
    }

    #[test]
    fn duplicates_are_removed_preserving_order() {
        assert_eq!(
            parse(Some(r#"{"restrictedTypes":[4,3,4,3,1]}"#)),
            vec![4, 3, 1]
        );
    }

    #[test]
    fn round_trips() {
        let data = RestrictedItemTypesPolicyData {
            restricted_types: vec![3, 5],
        };
        let json = serde_json::to_string(&data).unwrap();
        assert_eq!(json, r#"{"restrictedTypes":[3,5]}"#);
        assert_eq!(
            serde_json::from_str::<RestrictedItemTypesPolicyData>(&json).unwrap(),
            data
        );
    }
}
