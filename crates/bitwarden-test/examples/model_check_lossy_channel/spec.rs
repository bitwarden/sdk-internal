//! The spec of the channel: the projection that the rules read, and the rules.
//!
//! The spec uses only the rule types of the harness. It does not use the model, the sender, or the
//! receiver.

use bitwarden_test::model_check::{Rule, rules};

/// What an observer sees of the sender, the channel, and the receiver.
#[derive(Debug)]
pub struct ChannelProjection {
    /// The number of messages that the app sends.
    pub messages: u8,
    /// The number of messages that left the sender.
    pub sent: u8,
    /// The messages in the channel, first in front.
    pub in_flight: Vec<u8>,
    /// The messages that arrived at the receiver, in the order that they arrived.
    pub delivered: Vec<u8>,
}

/// The rules of the channel. `no_lost_message` fails, because the channel can drop a frame.
pub fn channel_rules() -> Vec<Rule<ChannelProjection>> {
    rules! { for ChannelProjection;
        /// Every message that left the sender is in flight or delivered.
        always no_lost_message: |s| s.in_flight.len() + s.delivered.len() == usize::from(s.sent);
        /// The receiver gets messages in the order they were sent.
        always delivered_in_order: |s| s.delivered.windows(2).all(|pair| pair[0] < pair[1]);
        /// Every message can reach the receiver.
        sometimes all_delivered: |s| s.delivered.len() == usize::from(s.messages);
    }
}
