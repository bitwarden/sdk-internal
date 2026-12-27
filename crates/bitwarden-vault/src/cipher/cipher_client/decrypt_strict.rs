use bitwarden_core::key_management::KeySlotIds;
use bitwarden_crypto::{CryptoError, Decryptable, EncString, IdentifyKey, KeyStore};

use crate::{
    Cipher, CipherView, PasswordHistory,
    cipher::{
        bank_account::BankAccount, cipher::StrictDecrypt, drivers_license::DriversLicense,
        passport::Passport,
    },
};

/// Decrypts a cipher, and returns an error if any of its fields or attachments does not decrypt.
///
/// Only test data tools use this. The clients show a cipher with the parts that decrypt. Their
/// strict decryption also accepts unreadable attachments, bank accounts, driver's licenses,
/// passports and password history.
pub fn decrypt_cipher_strict(
    key_store: &KeyStore<KeySlotIds>,
    cipher: Cipher,
) -> Result<CipherView, CryptoError> {
    {
        let mut ctx = key_store.context();
        let cipher_key =
            Cipher::decrypt_cipher_key(&mut ctx, cipher.key_identifier(), &cipher.key)?;
        for field in lenient_fields(&cipher) {
            let _: String = field.decrypt(&mut ctx, cipher_key)?;
        }
    }

    let view: CipherView = key_store.decrypt(&StrictDecrypt(cipher))?;
    if view
        .attachment_decryption_failures
        .as_ref()
        .is_some_and(|failures| !failures.is_empty())
    {
        return Err(CryptoError::Decrypt);
    }
    Ok(view)
}

/// The fields that [`StrictDecrypt`] leaves empty when they do not decrypt.
fn lenient_fields(cipher: &Cipher) -> Vec<&EncString> {
    let mut fields = Vec::new();

    if let Some(bank_account) = &cipher.bank_account {
        let BankAccount {
            bank_name,
            name_on_account,
            account_type,
            account_number,
            routing_number,
            branch_number,
            pin,
            swift_code,
            iban,
            bank_contact_phone,
        } = bank_account;
        fields.extend(
            [
                bank_name,
                name_on_account,
                account_type,
                account_number,
                routing_number,
                branch_number,
                pin,
                swift_code,
                iban,
                bank_contact_phone,
            ]
            .into_iter()
            .flatten(),
        );
    }

    if let Some(drivers_license) = &cipher.drivers_license {
        let DriversLicense {
            first_name,
            middle_name,
            last_name,
            date_of_birth,
            license_number,
            issuing_country,
            issuing_state,
            issue_date,
            expiration_date,
            issuing_authority,
            license_class,
        } = drivers_license;
        fields.extend(
            [
                first_name,
                middle_name,
                last_name,
                date_of_birth,
                license_number,
                issuing_country,
                issuing_state,
                issue_date,
                expiration_date,
                issuing_authority,
                license_class,
            ]
            .into_iter()
            .flatten(),
        );
    }

    if let Some(passport) = &cipher.passport {
        let Passport {
            surname,
            given_name,
            date_of_birth,
            sex,
            birth_place,
            nationality,
            issuing_country,
            passport_number,
            passport_type,
            national_identification_number,
            issuing_authority,
            issue_date,
            expiration_date,
        } = passport;
        fields.extend(
            [
                surname,
                given_name,
                date_of_birth,
                sex,
                birth_place,
                nationality,
                issuing_country,
                passport_number,
                passport_type,
                national_identification_number,
                issuing_authority,
                issue_date,
                expiration_date,
            ]
            .into_iter()
            .flatten(),
        );
    }

    fields.extend(cipher.password_history.iter().flatten().map(
        |PasswordHistory {
             password,
             last_used_date: _,
         }| password,
    ));

    fields
}

#[cfg(test)]
mod tests {
    use bitwarden_core::key_management::{SymmetricKeySlotId, create_test_crypto_with_user_key};
    use bitwarden_crypto::{PrimitiveEncryptable, SymmetricCryptoKey, SymmetricKeyAlgorithm};
    use serde_json::{Value, json};

    use super::*;

    /// Returns a cipher whose name decrypts with the user key, with `extra` set on top.
    fn cipher_with(name: &EncString, extra: Value) -> Cipher {
        let mut cipher = json!({
            "collectionIds": [],
            "name": name,
            "type": 2,
            "secureNote": { "type": 0 },
            "favorite": false,
            "reprompt": 0,
            "organizationUseTotp": false,
            "edit": true,
            "viewPassword": true,
            "creationDate": "2026-01-01T00:00:00Z",
            "revisionDate": "2026-01-01T00:00:00Z",
        });
        cipher
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(cipher).unwrap()
    }

    fn extras(value: &EncString) -> [Value; 5] {
        [
            json!({ "bankAccount": { "pin": value } }),
            json!({ "driversLicense": { "licenseNumber": value } }),
            json!({ "passport": { "passportNumber": value } }),
            json!({ "passwordHistory": [
                { "password": value, "lastUsedDate": "2026-01-01T00:00:00Z" }
            ] }),
            json!({ "attachments": [{ "id": "attachment", "fileName": value }] }),
        ]
    }

    #[test]
    fn test_decrypt_cipher_strict_rejects_each_unreadable_part() {
        let make_key = || SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let key_store = create_test_crypto_with_user_key(make_key());
        let (readable, unreadable) = {
            let mut ctx = key_store.context();
            let other_key = ctx.add_local_symmetric_key(make_key());
            (
                "value".encrypt(&mut ctx, SymmetricKeySlotId::User).unwrap(),
                "value".encrypt(&mut ctx, other_key).unwrap(),
            )
        };

        for extra in extras(&readable) {
            assert!(decrypt_cipher_strict(&key_store, cipher_with(&readable, extra)).is_ok());
        }
        for extra in extras(&unreadable) {
            let cipher = cipher_with(&readable, extra.clone());

            // The clients still get the cipher with the parts that decrypt.
            let client_view: Result<CipherView, _> =
                key_store.decrypt(&StrictDecrypt(cipher.clone()));
            assert!(client_view.is_ok(), "{extra}");

            let result = decrypt_cipher_strict(&key_store, cipher);
            assert!(matches!(result, Err(CryptoError::Decrypt)), "{extra}");
        }
    }

    #[test]
    fn test_decrypt_cipher_strict_rejects_wrong_user_key() {
        let make_key = || SymmetricCryptoKey::make(SymmetricKeyAlgorithm::Aes256CbcHmac);
        let name = "name"
            .encrypt(
                &mut create_test_crypto_with_user_key(make_key()).context(),
                SymmetricKeySlotId::User,
            )
            .unwrap();

        let result = decrypt_cipher_strict(
            &create_test_crypto_with_user_key(make_key()),
            cipher_with(&name, json!({})),
        );

        assert!(matches!(result, Err(CryptoError::Decrypt)));
    }
}
