//! Stand-ins for the messages of organizations. Only their sizes are realistic.

use bitwarden_trust_log::protocol::log::{Message, MessageType, Registry, Visibility};

pub const JOIN_TEAM: MessageType = MessageType(2000);
pub const LEAVE_TEAM: MessageType = MessageType(2001);
pub const ADD_MEMBER: MessageType = MessageType(2002);
pub const REMOVE_MEMBER: MessageType = MessageType(2003);
pub const SET_SECURITY_FLAG: MessageType = MessageType(2004);
pub const SHARE_KEY: MessageType = MessageType(2005);

/// Type, visibility and body size.
const MESSAGES: [(MessageType, Visibility, usize); 6] = [
    // An id and the hash of a link.
    (JOIN_TEAM, Visibility::Privileged, 50),
    (LEAVE_TEAM, Visibility::Privileged, 50),
    (ADD_MEMBER, Visibility::Privileged, 60),
    (REMOVE_MEMBER, Visibility::Privileged, 20),
    (SET_SECURITY_FLAG, Visibility::Public, 10),
    // A key encapsulated with ML-KEM-768 and X25519, and its signature.
    (SHARE_KEY, Visibility::Privileged, 3_000),
];

pub fn registry() -> Registry {
    MESSAGES.into_iter().fold(
        Registry::new(),
        |registry, (message_type, visibility, _)| {
            registry.register(message_type, visibility).unwrap()
        },
    )
}

/// Returns a message about `subject`.
pub fn message(message_type: MessageType, subject: u64) -> Message {
    let (_, _, size) = MESSAGES
        .into_iter()
        .find(|(registered, ..)| *registered == message_type)
        .unwrap();
    let mut body = subject.to_be_bytes().to_vec();
    body.resize(size, 0);

    Message::Application { message_type, body }
}
