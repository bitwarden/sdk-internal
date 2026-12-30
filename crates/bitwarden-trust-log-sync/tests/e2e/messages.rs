//! Application messages, one for each visibility.

use bitwarden_trust_log::{Message, MessageType, Registry, Visibility};

pub const PUBLIC: MessageType = MessageType(1000);
pub const PRIVILEGED: MessageType = MessageType(1001);
pub const PRIVATE: MessageType = MessageType(1002);

pub fn registry() -> Registry {
    Registry::new()
        .register(PUBLIC, Visibility::Public)
        .and_then(|registry| registry.register(PRIVILEGED, Visibility::Privileged))
        .and_then(|registry| registry.register(PRIVATE, Visibility::Private))
        .unwrap()
}

pub fn message(message_type: MessageType, content: u8) -> Message {
    Message::Application {
        message_type,
        body: vec![content],
    }
}
