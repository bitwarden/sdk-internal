//! The sender and the receiver: two plain state machines, each with one step function.
//!
//! In a real crate, this file is production code. It knows nothing about the harness or the tests.

/// Sends numbered messages in order. The first message is 1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Sender {
    sent: u8,
}

impl Sender {
    /// The number of messages that the sender sent.
    pub fn sent(&self) -> u8 {
        self.sent
    }

    /// The step function of the sender. Returns the next state and the message to send.
    pub fn send(&self) -> (Sender, u8) {
        let message = self.sent + 1;
        (Sender { sent: message }, message)
    }
}

/// Keeps the messages that arrive, in the order that they arrive.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Receiver {
    delivered: Vec<u8>,
}

impl Receiver {
    /// The messages that arrived, in the order that they arrived.
    pub fn delivered(&self) -> &[u8] {
        &self.delivered
    }

    /// The step function of the receiver. Returns the next state after `message` arrives.
    pub fn receive(&self, message: u8) -> Receiver {
        let mut delivered = self.delivered.clone();
        delivered.push(message);
        Receiver { delivered }
    }
}
