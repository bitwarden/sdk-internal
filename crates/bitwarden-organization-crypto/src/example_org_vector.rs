//! Checks the sealed keys that `test-vectors/organizations/example-org.json` records for its
//! trusted-device member, and generates them.

use bitwarden_crypto::{
    KeyStore, KeyStoreContext, Pkcs8PrivateKeyBytes, PrivateKey, PublicKey, SpkiPublicKeyBytes,
};
use bitwarden_encoding::B64;
use serde_json::Value;

use crate::{
    account_recovery::AccountRecovery,
    organization_private_key::OrganizationPrivateKey,
    organization_shared_key::OrganizationSharedKey,
    test_support::{TestIds, TestPrivateKey, TestSymmKey, add_symmetric_key},
};

const ORGANIZATION_VECTOR: &str =
    include_str!("../../../test-vectors/organizations/example-org.json");
const MEMBER_VECTOR: &str = include_str!("../../../test-vectors/users/v1-argon2id-tde.json");
const MEMBER_VECTOR_NAME: &str = "v1-argon2id-tde";

/// The keys the two vectors record, loaded into a key store context.
struct VectorKeys {
    organization_key: TestSymmKey,
    organization_private_key: OrganizationPrivateKey<TestIds>,
    organization_public_key: PublicKey,
    member_user_key: TestSymmKey,
    member_private_key: TestPrivateKey,
    member_public_key: PublicKey,
}

fn string_at<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("the vector has no string at {pointer}"))
}

fn public_key(base64_spki: &str) -> PublicKey {
    let bytes = B64::try_from(base64_spki).unwrap();
    PublicKey::from_der(&SpkiPublicKeyBytes::from(&bytes)).unwrap()
}

fn load_vector_keys(
    organization: &Value,
    member: &Value,
    ctx: &mut KeyStoreContext<'_, TestIds>,
) -> VectorKeys {
    let organization_key = add_symmetric_key(string_at(organization, "/organizationKey"), ctx);
    let organization_private_key = OrganizationPrivateKey::unwrap_with_organization_key(
        organization_key,
        &string_at(organization, "/wrappedPrivateKey")
            .parse()
            .unwrap(),
        ctx,
    )
    .unwrap();

    let member_private_key =
        B64::try_from(string_at(member, "/rawCryptographicState/privateKey")).unwrap();
    let member_private_key = ctx.add_local_private_key(
        PrivateKey::from_der(&Pkcs8PrivateKeyBytes::from(member_private_key.as_bytes())).unwrap(),
    );

    VectorKeys {
        organization_key,
        organization_private_key,
        organization_public_key: public_key(string_at(organization, "/publicKey")),
        member_user_key: add_symmetric_key(
            string_at(member, "/rawCryptographicState/userKey"),
            ctx,
        ),
        member_private_key,
        member_public_key: public_key(string_at(member, "/rawCryptographicState/publicKey")),
    }
}

#[test]
fn v1_argon2id_tde_member_keys_open() {
    let organization: Value = serde_json::from_str(ORGANIZATION_VECTOR).unwrap();
    let member: Value = serde_json::from_str(MEMBER_VECTOR).unwrap();
    let key_store = KeyStore::<TestIds>::default();
    let mut ctx = key_store.context_mut();
    let keys = load_vector_keys(&organization, &member, &mut ctx);

    let membership = organization["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["userVectorName"] == MEMBER_VECTOR_NAME)
        .unwrap_or_else(|| panic!("example-org has no member named {MEMBER_VECTOR_NAME}"));

    let shared_key: OrganizationSharedKey = string_at(membership, "/organizationKeySealedToMember")
        .parse()
        .unwrap();
    let unsealed_organization_key = shared_key
        .unseal(keys.member_private_key, &mut ctx)
        .unwrap();
    ctx.assert_symmetric_keys_equal(keys.organization_key, unsealed_organization_key);

    let account_recovery: AccountRecovery = string_at(membership, "/accountRecoveryKey")
        .parse()
        .unwrap();
    let unsealed_user_key = account_recovery
        .unseal_member_user_key(&keys.organization_private_key, &mut ctx)
        .unwrap();
    ctx.assert_symmetric_keys_equal(keys.member_user_key, unsealed_user_key);
}

#[test]
#[ignore = "Manual test to generate test vectors"]
fn generate_example_org_tde_member() {
    let organization: Value = serde_json::from_str(ORGANIZATION_VECTOR).unwrap();
    let member: Value = serde_json::from_str(MEMBER_VECTOR).unwrap();
    let key_store = KeyStore::<TestIds>::default();
    let mut ctx = key_store.context_mut();
    let keys = load_vector_keys(&organization, &member, &mut ctx);

    let shared_key =
        OrganizationSharedKey::make_untrusted(keys.organization_key, &keys.member_public_key, &ctx)
            .unwrap();
    let account_recovery =
        AccountRecovery::make_untrusted(keys.member_user_key, &keys.organization_public_key, &ctx)
            .unwrap();

    println!(
        "organizationKeySealedToMember: {}",
        String::from(&shared_key)
    );
    println!("accountRecoveryKey: {}", String::from(&account_recovery));
}
