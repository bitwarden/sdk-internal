//! The test setup of the channel: the model that the checker explores.
//!
//! The model contains only the environment: the app that sends messages, and a channel that
//! delivers or drops frames. For the logic of the sender and the receiver, the model calls the step
//! functions in `production.rs`.

use bitwarden_test::model_check::{Finite, Model};

use crate::{
    production::{Receiver, Sender},
    spec::ChannelSnapshot,
};

/// The model of a sender and a receiver on a channel that can drop frames. The app sends
/// `messages` messages.
pub struct LossyChannel {
    pub messages: u8,
}

/// The state of the sender, the channel, and the receiver.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChannelState {
    sender: Sender,
    in_flight: Vec<u8>,
    receiver: Receiver,
}

/// One thing that can happen next. This type describes the environment, so it belongs to the
/// harness and can derive `Finite`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
pub enum ChannelChoice {
    /// The app asks the sender to send the next message.
    Send,
    /// The channel delivers its first frame to the receiver.
    Deliver,
    /// The channel drops its first frame.
    Drop,
}

impl Model for LossyChannel {
    type State = ChannelState;
    type Choice = ChannelChoice;
    type Snapshot = ChannelSnapshot;

    fn initial_states(&self) -> Vec<ChannelState> {
        vec![ChannelState {
            sender: Sender::default(),
            in_flight: Vec::new(),
            receiver: Receiver::default(),
        }]
    }

    fn choices(&self, _state: &ChannelState, choices: &mut Vec<ChannelChoice>) {
        choices.extend(ChannelChoice::all());
    }

    fn apply(&self, state: &ChannelState, choice: &ChannelChoice) -> Option<ChannelState> {
        let mut next = state.clone();
        match choice {
            ChannelChoice::Send => {
                if state.sender.sent() == self.messages {
                    return None;
                }
                let (sender, message) = state.sender.send();
                next.sender = sender;
                next.in_flight.push(message);
            }
            ChannelChoice::Deliver => {
                let (message, rest) = state.in_flight.split_first()?;
                next.in_flight = rest.to_vec();
                next.receiver = state.receiver.receive(*message);
            }
            ChannelChoice::Drop => {
                let (_, rest) = state.in_flight.split_first()?;
                next.in_flight = rest.to_vec();
            }
        }
        Some(next)
    }

    fn snapshot(&self, state: &ChannelState) -> ChannelSnapshot {
        ChannelSnapshot {
            messages: self.messages,
            sent: state.sender.sent(),
            in_flight: state.in_flight.clone(),
            delivered: state.receiver.delivered().to_vec(),
        }
    }

    /// The text for each step of a path in the report.
    fn describe(&self, choice: &ChannelChoice) -> String {
        match choice {
            ChannelChoice::Send => "the sender sends the next message",
            ChannelChoice::Deliver => "the channel delivers its first frame",
            ChannelChoice::Drop => "the channel drops its first frame",
        }
        .to_owned()
    }
}
