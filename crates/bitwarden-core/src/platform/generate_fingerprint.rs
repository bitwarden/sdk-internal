//! Fingerprint generation.
//!
//! This module contains the logic for generating fingerprints.

use bitwarden_crypto::{SpkiPublicKeyBytes, fingerprint};
use bitwarden_encoding::B64;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{MissingPrivateKeyError, key_management::PrivateKeySlotId};

/// Request to generate a fingerprint.
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct FingerprintRequest {
    /// The input material, used in the fingerprint generation process.
    pub fingerprint_material: String,
    /// The user's public key encoded with base64.
    pub public_key: B64,
}

/// Response containing a generated fingerprint.
///
/// TODO: We should attempt to remove this and just return a string.
#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FingerprintResponse {
    /// The generated fingerprint.
    pub fingerprint: String,
}

/// Errors that can occur when computing a fingerprint.
#[allow(missing_docs)]
#[derive(Debug, Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum FingerprintError {
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
}

pub(crate) fn generate_fingerprint(input: &FingerprintRequest) -> Result<String, FingerprintError> {
    Ok(fingerprint(
        &input.fingerprint_material,
        &SpkiPublicKeyBytes::from(&input.public_key),
    )?)
}

/// Errors that can occur when computing a fingerprint.
#[allow(missing_docs)]
#[derive(Debug, Error)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error), uniffi(flat_error))]
pub enum UserFingerprintError {
    #[error(transparent)]
    Crypto(#[from] bitwarden_crypto::CryptoError),
    #[error(transparent)]
    MissingPrivateKey(#[from] MissingPrivateKeyError),
}

pub(crate) fn generate_user_fingerprint(
    client: &crate::Client,
    fingerprint_material: String,
) -> Result<String, UserFingerprintError> {
    let key_store = client.internal.get_key_store();
    let ctx = key_store.context();
    // FIXME: [PM-18110] This should be removed once the key store can handle public keys and
    // fingerprints
    #[allow(deprecated)]
    let private_key = ctx.dangerous_get_private_key(PrivateKeySlotId::UserPrivateKey)?;

    let public_key = private_key.to_public_key().to_encoded()?;
    let fingerprint = fingerprint(
        &fingerprint_material,
        &SpkiPublicKeyBytes::from(public_key.as_slice()),
    )?;

    Ok(fingerprint)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use bitwarden_crypto::{Kdf, SymmetricCryptoKey};

    use super::*;
    use crate::{
        Client,
        key_management::{
            MasterPasswordUnlockData, account_cryptographic_state::WrappedAccountCryptographicState,
        },
    };

    #[test]
    fn test_generate_user_fingerprint() {
        let user_key = "2.oZg5RYpU2HjUAKI1DUQCkg==|PyRzI9kZpt66P2OedH8CHOeU0/lgKLkhIJiKDijdyFqIemBSIBoslhfQh/P1TK9xgZp0smgD6+5+yNbZfOpBaCVrsT3WWAO78xOWizduRe4=|xfDLDZSJ+yZAdh388flVg7SMDBJuMs0+CHTjutKs4uQ=";
        let private_key = "2.tY6WsWKUbBwNU8wROuipiQ==|DNFL1d19xVojUKTTy2gxT+9J1VXbMQLcbMnx1HSeA6U3yZhsLR6DPaGibb3Bp8doIHtrsxzL/JeLb4gLDZ8RnDhFfE4iLRaPakX14kbBXrKH9/uW/zc7TqIVciWhI1PaeFlu8wnVuGt3e5Ysx6Y7Uw7RS8pRT5aE3sX3aDPGZTAdTutLn1VUfkShS5OK5HJl9CdiwV2wOcrf4w/WqtaNUUqGdsJ8C4ELlpBzHxqs+lEm+8pGPYmuGQIjVc0eOR9Tza9GTk3ih1XGc1znOCoKUZbtA29RfbwfmJy/yGi/3RLWZFQGCCij4cLC5OpldiX4JWL5Dhox44p/5IVF3rfxTVz3GCyDOoHevRG/06sUBq6nhbdCQf3lJvxwcQJhoQg4rsapM3rgol+u+TbXRiwWPbfswuLkRlvGFKtKUWMa4S57gj0CFYgSBPdTyhZTB44D7JQ2bd901Ur1dYWcDe4Kn3ZawpxL0cX2ZPlE3v8FXFJf2s8DJytL8yu73GasDzVmaGHxueWWVz7EHjh+pmB4oaAHARcY8d3LActAyl/+bcFRPYQJ68ae6DJhYYJGHIBWMImf2BifGgUX8vUFfUAYjne3D82lRyZQHs3xbl+ZxEPgWiPYRWUtxGXLLP4f9mbl+LeJdehtHNjC8kOduBL0CsP4gmugzNNUXI+Izc/9svno6kFr6SU0LA3MGrOU8ao7UCQbf/Pj/RKnG1gRmBDQqf7IMm6jOyTwdde9NpfQb32iH11PkuAKBvEtUuq9BeAKWjoZku+ycsN2jZH0hzd/QrU2c+E4+yHwX3wSxxorNOXt5EZkJbEDBlpRyE1zWoyy0wIYfcChYLvFN8QFHchlw5wmHxL+OOgdgndAtV/2DCx+NB6caY31qLictME+1GPPlQ7QvicMLgmpSWq83rs4ex/My6p3hCRSrJJiLvjEDZLYWKHHLd5tsPRAjX8ADNWB1VeIeiJrj1wpOCc1PbWpbljbbTsBmVPo6iKm/UDGAHBdQ//0j3FQg8f5w/j+McsoaMpDNHNTiLvjWERR+RBmsEA0lEL00wZz/DHlzOAYHLYYqFMT7GBCQD+Wk/l1TL+X2agUy7Irlk7QbZ4ivfdNIpSW8Ct9MGE6o4wV+nIpXURojgBBTcP85RTBLXXGrIprnK1G/VE8ONag3+nkqIyChjYyk5QMsxqOqSHsbiOxhCdXypbCbY4g9yKJtBJ/ADjxmELj0X7pqsTFqC0eRT7rk9qTBcYBBu6rwlAfq8AKjDB7WjNjzLaMi6lBoe4petBn1xcLkXD5hHra0TULxcYrq8MIb+Vk4CBZZdwwyVm/28SwSjHBIBpRysPAonDDsp3KlahwXEFvRDQR/oFww172GI7cx8SoPn93Qh0JfpTAAowsO3meR8bzUSyd7v3rmtaBPsWHE9zUXye/6nloMU5joEcD6uJaxd0kdaWWIoKLH++zHW1R776wJrS6u+TIWZgHqiIJoCd9fV25BnQcbZRKd6mnfNQkchJ6c6ozXKrFaa8DLdERdfh84+isw5mzW2zMJwHEwtKt6LUTyieC2exzPAwPxJT1+IMjuzuwiLnvGKOq+kwE/LWBSB0ZfGuCP/3jMM8OCfe7Hbpt1TfXcUxUzj6sSjkjQB6qBt+TINRdOFA=|fppguME86utsAOKrBYn6XU95q7daVbZ+3dD9OVkQlAw=";
        let fingerprint_material = "a09726a0-9590-49d1-a5f5-afe300b6a515";

        let client = Client::new(None);

        client
            .internal
            .initialize_user_crypto_master_password_unlock(
                "asdfasdfasdf".to_string(),
                MasterPasswordUnlockData {
                    kdf: Kdf::PBKDF2 {
                        iterations: NonZeroU32::new(600_000).unwrap(),
                    },
                    master_key_wrapped_user_key: user_key.parse().unwrap(),
                    salt: "robb@stark.com".to_string(),
                    contained_key_id: None,
                },
                WrappedAccountCryptographicState::V1 {
                    private_key: private_key.parse().unwrap(),
                },
                &None,
            )
            .unwrap();

        let fingerprint =
            generate_user_fingerprint(&client, fingerprint_material.to_string()).unwrap();

        assert_eq!(fingerprint, "turban-deftly-anime-chatroom-unselfish");
    }

    // Composite ML-KEM user from `test-vectors/users/v2-argon2id-pq.json`.
    const PQ_USER_KEY: &str = "pQEEAlDKfczRb72W77UmKGrUsc5gAzoAARF5BIQDBAUGIFggMbtt2qg14MuHs4gy8L9L9KlZ/5/uS8pQWVjj5PZeD/YB";
    const PQ_PRIVATE_KEY: &str = "7.g1gcowE6AAEReQMYZQRQyn3M0W+9lu+1Jihq1LHOYKEFWBhiz2WIqa6SbRr1YiDW5o/VdScCdfBiiEpZBzb9pCMIsC6KA0ImvzkQqqB2/VKF4w0RQjeAwjEOLgqsEVokj4xylFRF+rlP9lVoWzOONL/cfVZNSGXS+qNexSbIH5knVNN35k28vGjKCismNXcGCZbdrmoCgoa+ULrLltR6gPUMDqNPlv/uK2KgX/oHAiM7UeFXldBVs6R1avk6eAjILpcEVJ+OUsMgzavfr4ze1LN0hsChITs++arYkg6uTMDS5rJO++tMzNp84zdzNAARuT77jg3sngcRkKqWYMrqRmMWmVhrr1iYnBHfq+NfJuMRNvJPfP8q/hBscQCx+u9bzpx6kgk8qLTWjS8Fvgh0liYg0ibPUQJZ2F0HdAY5Va6821o4YNdHKW0Ke8K+0jJhZ4YE5I3Lmk80+essJou5EPvinYAezSVgtY5typinWyTy8nRrMVF/435q0ZSGDmHNFW0ODUS3cZYEl/Gcf2RE03p2h7iGx1I09qj02hGMfRgqQvjGRk0sOFmnRTszBLMjt4BhDBtkJsN+Rob6I+z73wV61O1SL7v/zOsIFj3A9CQ0L5u0yNp2vq/WMbFHK/ocIyEdBbWtRaagAi7hmrm06AGw3oWqx9NHrV59tcXicvZB/suVaCcuGkaTDUYueaLMEx6RPBvMa2x9Q1Jkiidis4p8Y7Cp9J1T3YfpjyHze52dYgwh8yXyCLY5Kst70Tmw69wzuDE3hmJLgkK6+yJaJFAjJno0gwUu0IoKsGnog918v7kwewHPz4UzEXU6SoVSX+4zh6DdHm8EdhCZF4HxE+LwvbLkNVHFoKLwZnK1UYjHUUrLgWOYeS9xxMzcumLJ6+JVKYEkQAK8cJvrHd89TIugLmAnZi8eQnxnZkf2AJYMbkkM2lULZOFcPfY/hjMceRorTpNJW7dVxhGWBQyU7+4sRct6E+6vTvQyU7S/OlaLX9HPiZ+HSYWrTdCGYeYRFB+wMQ/53eZ8vFBPrq21wcqP3LMayKWkrvwxdCPPhPOKgKN8Fo6qL+OB7oumdtWfNfbSatC136wRPCaxrWvpuvg5339gXGvTs1rgfgziqOInjyycWbaPuRgI0tDrOhtnHJsT2vuRwjb/GAV67k6foblTjDZK4jmyHAKE29sRlAylz06M4AqnqwzAxH3GfJjMqOIugo+0n/iYU6+g8SjUYrjcD7kRNLeAZbFM0ePUk9jh9NPfm5UvGe6j83Uw+mq/4F+Y+XyRD4mbQFwAvnYlmVUEeL/1i4TBxY5K04W7KrqLPOC754oJVRIU+Hg96Vgui1cOfqggBhSDzxaHaCTwLQjLNxDITQEPWU5bBchoHdA5HW0uATmqLn4byB+jshBnqZNgDJH23xkjBVoZLPURX+/lJzlv10FWGQIDUSWU7PRRg26aUPi2+lGQ2MRaRTyubfeKDkILfkpq5lZMqNmLummrpIAqwQ4e4YhFhp4b6BjNdGSjtwkEioT4V8HLCmKwD0IUH/S9+X+wChbbg4vS44Wjg5vcgWIIm7pKpOs2ElxIQ82RGzi9X7yxIRT0iuSieeyeNj3gcotcKHGfrNnSwUhrIY3xWyo+O2P9e5HQYkNs3VSuvd+vVBIZZj7NSEleX97DKGa4293+VJVQYHh/U1AFBLHToQ9dL4zGTp9iX5nrcnvZF6+A0lc78v9EfEiRCg+KbiRCjGsL+hRqc2O3dUOGeKV9Q8D8bfP+6tH8gP9DDh2snrPRIpUB/lHf19LU4BZb0aNj/OOyqGXF7Pg7SZFwahjaKn3MGRZv6+JGpew5LmU08d7w7wf6FmJl+qYJfhGlkwXF61HmgOnSuWhTCgGE0qg4WwTbT+BRpYwE7Vcdw7WmYPk+m4+nPHifTm+J3VKd9X2jRD2JFb8FtnttVu//lLT1U56DXcoMsSghaHlknQw+V4VArsqo7bjXozokCUMCmoTx+Gr1XH+lJq39ldAj0D/ey0Hs6q5oN8/hNBMATtXTEIjyP+FUIDAhUGh4GXNZVxas/zq6pzH7xZn5dRscAWyO0dfGHH691AQws8rYQmoFEB9+HQpWEVexrXHA73GMmau89nSvVf2lam4S0q/hTW48EF6RGCKG5iAE+6Pi5aeCYtA6UeUQR4Rnq1gnCoO2JAZSCxSUAA3yQ3DURiNl0wnPxq4lwfN0JkAd0yk4kfuqYcPQA8D9ldUBA5dHlDbZH/iiaoCiEGqG9Y3Sycv0ZbMWIkGRnywaNloe1FekRF+tJnPnutaQQiMhF500CUR9Z+tRu2HY9FpeJhZhMmIPtw0CHIUVXW9gbyYgfpTeg8+dIiNxF9fvSC/DDNCykZp0sS0yW07aLBBUczok9akAjZB+JXVgN++baAmOFLcxxNjL5G8wjdlArVV7CWkgDnFeNWLb3HDrrHM/hqtRjZO7Lt/a/uxgBiGzkpqXSTh6LWZ2g9S36EzsKqLJW6aadnfCm2YkW0Pk4RXSuh3aDhTgk/uBK8GNljQBia3Wzk0xOYAn";
    const PQ_SIGNING_KEY: &str = "7.g1gcowE6AAEReQMYZQRQyn3M0W+9lu+1Jihq1LHOYKEFWBh0uAXwBUVPrlSQWTbrHuZCUD++AJiabHBZBXIYOJCfxANgD7K3c/y26g1Sq3nJDov0B1uD47m+bDNZBPG6KXwzXFekTfDSD2ZlKqCHKa5CPIDwAO4lGMqJYN+WPRfoJDNJ23zpQeF0qCVWYZ0YR51qa+ukLbRj4x4w1+b1tAHqMJcHqKKA65meDLCdb8Qv0LPToUfnIQxJWPAnC1I96fyAnHy+FVQig978EPbstEhcXvyIY1DaYMQKlQiCRpb+UfLL2sR2+CqZjBTJDiPoWF+nnnbcjeV0tcBh5VVgTviqCm5HqIbu7T2lgY9oYlJrHEDDQg2qQDCAICRCZVCrelw257SfaC5yb25c5KDn9QFs+5Y3KBQa1x6xKAs0bZy2zO181MzNEnxcW5wr2++FQb8pm03F4f5Fzqzh9zUHaHdvrk5FeoDbwZjxXKgiBLIIG4nnvoRIzlE3/yZixn4CpUlqQTXSY8xkk0cpphZm33Ynqv9VxngBK38OAIJG3CznynvuAARzRrXOEfl3Z+FMDef35q/oZmalybe19ZitCY05PD7/4hycGRrQ/PbHxIkXSagvM0IJuNfkgVURi/uZHre/PwqnWXXFRFIKPFDps7hz7VoSGKSEAuGti476Nd3tcTP+TJlbGuFhqJ5VyjlN0hJuCgG3LZFHE7QHPTq/uZtU/ZceOz09SY4Lx4OUtsNNwGav1tM2X52+cn5j+jOPyJ1F3oRnACaDiXiCbCOPaoUOppW2/cQbv9v6KLH6/GBV1mlsUF5Gic25oSi4eDYcwf6L+kpuZPdVXAQ9SYRgTupX+A0m63ZZmwluPEtstY+DuFbD4eig6i7IuKKAOx0ksFruTJkHbOjXDymoT64OV8CIFEhhhghMnaxf8B1nbozwzVUhKhtsxO2TD66EFLOW7Kadtu1A699eppZ4u5du0ks99FFGz+dTHF9MNlUIMCcBt1+sUITYlQwCgar9FCMmY2R54Qrq8lEm7kPxbJgN0pUssMVoZUmRo3ciFvX15hkeJbIYDZzQuP4eYXef39mib+UjwPnGqZu9E7DwYJJJur1H3AaPHXZszOxxPjgy9g2nHKbjldI2zRoe0XidddpFiAHNyvsjBipmD45o+8LGWUlE6CGZgCZHed1msOjJQK97VgPV+sbmEF/pgEpIc/t24RXstVRd6zTGssB12f64mfKmyZOFXNfBnHjmcLyBRur4M6g9NHsL4/4BjB2Wqo4MEGg0alksbKvQYnVU/jpfNsEnL+ZJjQmzBlevtz7mCIfA8MU0hvL/uBkXSV0aiNGwmxpijUGC9pkHfOUjp0olG5lty6A6kWCR4vyv2Ovj30qOxVqu335KlHpIA/vYqDHaqpTge749aw81sHaaMG7fhQf+xjJBrjP6nE3rK/CZ9W2iSl+odjcI/vM/BCfklwMKt9OUejLLgLUits2VylU8DjV5u6H1IEMzmOSeG5CGjZup4o5F+jLqHY5c5rkM4dXEwN2gxDQRKHoeyYoL3V+ucLzPVgyUuD78Vs+zrN5QmEtMwyKZSLvxBligMpREb4kQqR6H2imr+TqPrYBpxyHHbjqAK6NgiEf2OsGXjRAF6LQEDM/ozuO5Ke1nX0cZL73+DEn4QylAN5TYDhqoccxpeK63fvhZpYpjuhYMZwPXxcj000wMKzNVenfsgirCCW54XSOAQeNqJp2cH3HwQ46elUYUZRD3ClElD05NOAS22OUPhfgfl5WbbdDM+folGaVQ5cFhOt1miAi17YYp6kFxmj71V1uSKDKDNZDBnX+kTRmlr1E23mjw/DHWZL/UtKdRcNY8+QgLOPFADZoHs0+9KoyXi6XfLM/PJTPIjvbwtCRHXS7lqUPaMwii4FaQfD05GLj35Lxmyc2Tc0fFKN4dbA==";
    const PQ_SIGNED_PUBLIC_KEY: &str = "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";
    const PQ_SECURITY_STATE: &str = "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";
    const PQ_USER_ID: &str = "bc010a00-0000-4000-8000-000000000000";
    const PQ_FINGERPRINT: &str = "taco-urchin-underhand-severity-upright";

    #[test]
    fn test_generate_user_fingerprint_composite_key() {
        let client = Client::new(None);
        client
            .internal
            .initialize_user_crypto_decrypted_key(
                SymmetricCryptoKey::try_from(PQ_USER_KEY.to_string()).unwrap(),
                WrappedAccountCryptographicState::V2 {
                    private_key: PQ_PRIVATE_KEY.parse().unwrap(),
                    signing_key: PQ_SIGNING_KEY.parse().unwrap(),
                    security_state: PQ_SECURITY_STATE.parse().unwrap(),
                    signed_public_key: PQ_SIGNED_PUBLIC_KEY.parse().unwrap(),
                },
                &None,
            )
            .unwrap();

        let fingerprint = generate_user_fingerprint(&client, PQ_USER_ID.to_string()).unwrap();

        assert_eq!(fingerprint, PQ_FINGERPRINT);
    }
}
