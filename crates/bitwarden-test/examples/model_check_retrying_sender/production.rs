//! The endpoint: a plain state machine with one step function. It sends one message at a time,
//! and sends it again until the other endpoint acknowledges it.
//!
//! `DedupEndpoint` is a second version. It gives each message to the app only once.
//!
//! In a real crate, this file is production code. It knows nothing about the harness or the tests.

use std::collections::BTreeSet;

/// The address of an endpoint.
pub type Address = &'static str;

/// The content of a message.
pub type Message = u8;

/// The number of times an endpoint sends a message before it gives up.
pub const MAX_ATTEMPTS: u8 = 3;

/// A frame between two endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Frame {
    /// A message.
    Data(Message),
    /// The receiver got this message.
    Ack(Message),
}

/// An input to an endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    /// The app asks the endpoint to send `message` to the endpoint `to`.
    Send { to: Address, message: Message },
    /// A frame from the endpoint `from` arrives.
    Receive { from: Address, frame: Frame },
    /// The retry timer fires.
    Timeout,
}

/// An output of an endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Send `frame` to the endpoint `to`.
    SendFrame { to: Address, frame: Frame },
    /// Start the retry timer.
    StartTimer,
    /// Stop the retry timer.
    StopTimer,
    /// Give `message` to the app.
    Deliver(Message),
    /// Tell the app that `message` did not arrive after `MAX_ATTEMPTS` attempts.
    GiveUp(Message),
}

/// An endpoint. It always takes frames from other endpoints. It sends one message at a time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// The endpoint sends nothing.
    #[default]
    Idle,
    /// The endpoint sent `message` to `to` `attempts` times, and waits for the acknowledgement.
    Waiting {
        to: Address,
        message: Message,
        attempts: u8,
    },
}

impl Endpoint {
    /// The step function of the endpoint. Returns the next state and the actions, or `None` when
    /// the endpoint cannot take `event` in this state.
    pub fn handle(&self, event: &Event) -> Option<(Endpoint, Vec<Action>)> {
        match (self, event) {
            (Endpoint::Idle, Event::Send { to, message }) => Some((
                Endpoint::Waiting {
                    to,
                    message: *message,
                    attempts: 1,
                },
                vec![send_data(to, *message), Action::StartTimer],
            )),
            // The endpoint sends one message at a time.
            (Endpoint::Waiting { .. }, Event::Send { .. }) => None,
            (
                _,
                Event::Receive {
                    from,
                    frame: Frame::Data(message),
                },
            ) => Some((
                self.clone(),
                vec![
                    Action::SendFrame {
                        to: from,
                        frame: Frame::Ack(*message),
                    },
                    Action::Deliver(*message),
                ],
            )),
            (
                Endpoint::Waiting { message, .. },
                Event::Receive {
                    frame: Frame::Ack(acknowledged),
                    ..
                },
            ) if acknowledged == message => Some((Endpoint::Idle, vec![Action::StopTimer])),
            // An acknowledgement of a message that the endpoint does not wait for.
            (
                _,
                Event::Receive {
                    frame: Frame::Ack(_),
                    ..
                },
            ) => Some((self.clone(), Vec::new())),
            (
                Endpoint::Waiting {
                    to,
                    message,
                    attempts,
                },
                Event::Timeout,
            ) if *attempts < MAX_ATTEMPTS => Some((
                Endpoint::Waiting {
                    to,
                    message: *message,
                    attempts: attempts + 1,
                },
                vec![send_data(to, *message), Action::StartTimer],
            )),
            (Endpoint::Waiting { message, .. }, Event::Timeout) => {
                Some((Endpoint::Idle, vec![Action::GiveUp(*message)]))
            }
            (Endpoint::Idle, Event::Timeout) => None,
        }
    }
}

fn send_data(to: Address, message: Message) -> Action {
    Action::SendFrame {
        to,
        frame: Frame::Data(message),
    }
}

/// An endpoint that gives each message to the app only once. It sends like [`Endpoint`], and it
/// keeps each message that it gave to the app, with the endpoint that sent it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DedupEndpoint {
    sender: Endpoint,
    delivered: BTreeSet<(Address, Message)>,
}

impl DedupEndpoint {
    /// The step function of the endpoint. It acknowledges every message that arrives, also a
    /// message that it got before, because the earlier acknowledgement can be lost.
    pub fn handle(&self, event: &Event) -> Option<(DedupEndpoint, Vec<Action>)> {
        if let Event::Receive {
            from,
            frame: Frame::Data(message),
        } = event
        {
            let mut next = self.clone();
            let mut actions = vec![Action::SendFrame {
                to: from,
                frame: Frame::Ack(*message),
            }];
            if next.delivered.insert((from, *message)) {
                actions.push(Action::Deliver(*message));
            }
            return Some((next, actions));
        }
        let (sender, actions) = self.sender.handle(event)?;
        Some((
            DedupEndpoint {
                sender,
                delivered: self.delivered.clone(),
            },
            actions,
        ))
    }
}
