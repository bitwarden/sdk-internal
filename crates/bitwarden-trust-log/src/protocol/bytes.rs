/// The size of every hash of the protocol.
pub(crate) const HASH_SIZE: usize = 32;

/// Defines a fixed-size byte string.
macro_rules! bytes_type {
    ($(#[$doc:meta])* $visibility:vis $name:ident, $size:expr) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        $visibility struct $name([u8; $size]);

        impl $name {
            /// Constructs the value from its raw bytes.
            pub const fn from_bytes(bytes: [u8; $size]) -> Self {
                Self(bytes)
            }

            /// Returns the raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $size] {
                &self.0
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), hex::encode(self.0))
            }
        }
    };
}

pub(crate) use bytes_type;
