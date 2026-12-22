use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{MessageType, RegistryError, encoding::int_enum};

/// Who may read an inner message, ordered from least to most confidential.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(into = "u8", try_from = "u8")]
pub enum Visibility {
    /// Anyone who may read the outer chain.
    Public,
    /// The account holder, and principals sharing the scope of the message.
    Privileged,
    /// The account holder.
    Private,
}

int_enum!(Visibility { Public = 0, Privileged = 1, Private = 2 });

/// The message types an application understands, and the visibility of each.
#[derive(Clone, Debug)]
pub struct Registry(BTreeMap<MessageType, Visibility>);

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// Creates a registry with the built-in `add_key` and `revoke_key` types.
    pub fn new() -> Self {
        Self(BTreeMap::from([
            (MessageType::ADD_KEY, Visibility::Public),
            (MessageType::REVOKE_KEY, Visibility::Public),
        ]))
    }

    /// Adds an application message type.
    pub fn register(
        mut self,
        message_type: MessageType,
        visibility: Visibility,
    ) -> Result<Self, RegistryError> {
        if self.0.contains_key(&message_type) {
            return Err(RegistryError::AlreadyRegistered(message_type));
        }

        self.0.insert(message_type, visibility);
        Ok(self)
    }

    pub(crate) fn visibility(&self, message_type: MessageType) -> Option<Visibility> {
        self.0.get(&message_type).copied()
    }
}
