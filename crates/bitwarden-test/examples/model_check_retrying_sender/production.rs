//! The peer: a plain state machine with one step function. It sends one message at a time,
//! and sends it again until the other peer acknowledges it.
//!
//! `DeduplicatingPeer` is a second version. It gives each message to the app only once.
//!
//! In a real crate, this file is production code. It knows nothing about the harness or the tests.

use std::collections::BTreeSet;

/// The address of a peer.
pub type Address = &'static str;

/// The content of a message.
pub type Message = u8;

/// The number of times a peer sends a message before it gives up.
pub const MAX_ATTEMPTS: u8 = 3;

/// A frame between two peers.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Frame {
    /// A message.
    Data(Message),
    /// The receiver got this message.
    Ack(Message),
}

/// An input to a peer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    /// The app asks the peer to send `message` to the peer `to`.
    Send { to: Address, message: Message },
    /// A frame from the peer `from` arrives.
    Receive { from: Address, frame: Frame },
    /// The retry timer fires.
    Timeout,
}

/// An output of a peer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Send `frame` to the peer `to`.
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

/// A peer. It always takes frames from other peers. It sends one message at a time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum Peer {
    /// The peer sends nothing.
    #[default]
    Idle,
    /// The peer sent `message` to `to` `attempts` times, and waits for the acknowledgement.
    Waiting {
        to: Address,
        message: Message,
        attempts: u8,
    },
}

impl Peer {
    /// The step function of the peer. Returns the next state and the actions, or `None` when
    /// the peer cannot take `event` in this state.
    pub fn handle(&self, event: &Event) -> Option<(Peer, Vec<Action>)> {
        match (self, event) {
            (Peer::Idle, Event::Send { to, message }) => Some((
                Peer::Waiting {
                    to,
                    message: *message,
                    attempts: 1,
                },
                vec![send_data(to, *message), Action::StartTimer],
            )),
            // The peer sends one message at a time.
            (Peer::Waiting { .. }, Event::Send { .. }) => None,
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
                Peer::Waiting { message, .. },
                Event::Receive {
                    frame: Frame::Ack(acknowledged),
                    ..
                },
            ) if acknowledged == message => Some((Peer::Idle, vec![Action::StopTimer])),
            // An acknowledgement of a message that the peer does not wait for.
            (
                _,
                Event::Receive {
                    frame: Frame::Ack(_),
                    ..
                },
            ) => Some((self.clone(), Vec::new())),
            (
                Peer::Waiting {
                    to,
                    message,
                    attempts,
                },
                Event::Timeout,
            ) if *attempts < MAX_ATTEMPTS => Some((
                Peer::Waiting {
                    to,
                    message: *message,
                    attempts: attempts + 1,
                },
                vec![send_data(to, *message), Action::StartTimer],
            )),
            (Peer::Waiting { message, .. }, Event::Timeout) => {
                Some((Peer::Idle, vec![Action::GiveUp(*message)]))
            }
            (Peer::Idle, Event::Timeout) => None,
        }
    }
}

fn send_data(to: Address, message: Message) -> Action {
    Action::SendFrame {
        to,
        frame: Frame::Data(message),
    }
}

/// A peer that gives each message to the app only once. It sends like [`Peer`], and it
/// keeps each message that it gave to the app, with the peer that sent it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeduplicatingPeer {
    sender: Peer,
    delivered: BTreeSet<(Address, Message)>,
}

impl DeduplicatingPeer {
    /// The step function of the peer. It acknowledges every message that arrives, also a
    /// message that it got before, because the earlier acknowledgement can be lost.
    pub fn handle(&self, event: &Event) -> Option<(DeduplicatingPeer, Vec<Action>)> {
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
            DeduplicatingPeer {
                sender,
                delivered: self.delivered.clone(),
            },
            actions,
        ))
    }
}
