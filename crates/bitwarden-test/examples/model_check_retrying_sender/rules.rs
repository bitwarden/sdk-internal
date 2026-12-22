//! The rules of the endpoints, and the projection that they read.
//!
//! This file depends only on the projection type. So the rules stay the same when the endpoint,
//! the environment parts, or the world change, and both endpoint versions are checked against the
//! same rules.

use std::collections::HashSet;

use bitwarden_test::model_check::rules;

/// What the app and the receiver see. A test of the real system can read the same data.
#[derive(Debug)]
pub struct AppProjection {
    /// The messages that the app asks the endpoints to send, in order.
    pub messages: Vec<u8>,
    /// The messages that the endpoints gave to the app, in order.
    pub delivered: Vec<u8>,
    /// The number of data frames that an endpoint got for a message that it got before.
    pub copies_received: u8,
}

rules! {
    /// The rules of the endpoints. `no_message_delivered_twice` fails for [`Endpoint`], because
    /// an endpoint sends a message again when the acknowledgement is late or lost, and the other
    /// endpoint gives it to the app again.
    ///
    /// [`Endpoint`]: crate::production::Endpoint
    pub AppRules for AppProjection;
    /// The app gets no message twice.
    always no_message_delivered_twice: |s| s.delivered.iter().collect::<HashSet<_>>().len() == s.delivered.len();
    /// A resent copy of a message can reach the receiver. Without this,
    /// `no_message_delivered_twice` could hold only because the receiver never sees a copy.
    sometimes copy_reaches_receiver: |s| s.copies_received > 0;
    /// Every message that the app sends can reach the app at the other endpoint. Without this, a
    /// duplicate check that drops too much passes the test, for example a check that drops every
    /// frame after the first.
    sometimes all_messages_delivered: |s| s.delivered == s.messages;
}
