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
    /// The messages of the sends that the other peer acknowledged, in order.
    pub acknowledged: Vec<u8>,
    /// The messages of the sends that a peer gave up, because no acknowledgement came, in order.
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
    /// A send that returns `Ok` delivered its message: the other peer acknowledges only a message
    /// that it gave to the app.
    always acknowledged_means_delivered: |s| s.acknowledged.iter().all(|message| s.delivered.contains(message));
    /// The other peer can acknowledge a send. Without this, `acknowledged_means_delivered` could
    /// hold only because no send ends with an acknowledgement.
    sometimes send_acknowledged: |s| !s.acknowledged.is_empty();
    /// A peer can give up a send after `MAX_ATTEMPTS` attempts. Without this,
    /// `every_send_has_an_outcome` could hold only because every send ends with an
    /// acknowledgement or a rejection.
    sometimes send_gave_up: |s| !s.gave_up.is_empty();
    /// When everything has settled, every send has an outcome: the other peer acknowledged it, or
    /// a peer rejected it, or the peer gave it up. So no caller of `send` waits forever.
    at_end every_send_has_an_outcome: |s| s.messages.iter().all(|message| {
        s.acknowledged.contains(message) || s.rejected.contains(message) || s.gave_up.contains(message)
    });
}
