//! The integers that stand for the variants of enums.

use crate::protocol::log::{
    ActorKind, KeyAlgorithm, KeyScope, KeyType, RevocationReason, Visibility,
};

/// Converts a field-less enum to and from its integer value.
macro_rules! int_enum {
    ($name:ident { $($variant:ident = $value:literal),+ $(,)? }) => {
        impl From<$name> for u8 {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$variant => $value,)+
                }
            }
        }

        impl TryFrom<u8> for $name {
            type Error = &'static str;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                match value {
                    $($value => Ok($name::$variant),)+
                    _ => Err(concat!("unknown ", stringify!($name))),
                }
            }
        }
    };
}
int_enum!(ActorKind { User = 0, Organization = 1, Provider = 2 });
int_enum!(KeyAlgorithm { MlDsa = 0, Rsa = 1 });
int_enum!(KeyScope { Default = 0, InviteLink = 1 });
int_enum!(KeyType { PublicKeyEncryption = 0, Signature = 1 });
int_enum!(RevocationReason { Rotation = 0, Compromise = 1 });
int_enum!(Visibility { Public = 0, Privileged = 1, Private = 2 });
