//! The rules of the peers, and the projection that they read.
//!
//! This file depends only on the projection type. So the rules stay the same when the peer,
//! the environment parts, or the world change, and both peer versions are checked against the
//! same rules.

use std::collections::HashSet;

use bitwarden_test::model_check::rules;

/// What the app and the receiver see. A test of the real system can read the same data.
#[derive(Debug, PartialEq)]
pub struct AppProjection {
    /// The messages that the app asks the peers to send, in order.
    pub messages: Vec<u8>,
    /// The messages that the peers gave to the app, in order.
    pub delivered: Vec<u8>,
    /// The number of data frames that a peer got for a message that it got before.
    pub copies_received: u8,
    /// The messages of the sends that a peer rejected, in order.
    pub rejected: Vec<u8>,
    /// The messages that a peer stopped sending, because no acknowledgement came, in order.
    pub gave_up: Vec<u8>,
}

rules! {
    /// The rules of the peers. `message_delivered_twice` fails for [`Peer`], because
    /// a peer sends a message again when the acknowledgement is late or lost, and the other
    /// peer gives it to the app again.
    ///
    /// [`Peer`]: crate::peer::Peer
    pub AppRules for AppProjection;
    /// The app gets no message twice.
    never message_delivered_twice: |s| s.delivered.iter().collect::<HashSet<_>>().len() < s.delivered.len();
    /// A resent copy of a message can reach the receiver. Without this, `message_delivered_twice`
    /// could hold only because the receiver never sees a copy.
    sometimes copy_reaches_receiver: |s| s.copies_received > 0;
    /// Every message that the app sends can reach the app at the other peer. Without this, a
    /// duplicate check that drops too much passes the test, for example a check that drops every
    /// frame after the first.
    sometimes all_messages_delivered: |s| s.delivered == s.messages;
    /// The app gets no message whose send a peer rejected. A rejected send has no effect.
    never rejected_message_delivered: |s| s.rejected.iter().any(|message| s.delivered.contains(message));
    /// A peer can reject a send, because it still waits for an acknowledgement. Without this,
    /// `rejected_message_delivered` could hold only because no peer rejects a send.
    sometimes send_rejected: |s| !s.rejected.is_empty();
    /// When everything has settled, each message reached the app, or a peer rejected its send,
    /// or the peer gave up.
    at_end every_send_has_an_outcome: |s| s.messages.iter().all(|message| {
        s.delivered.contains(message) || s.rejected.contains(message) || s.gave_up.contains(message)
    });
}
