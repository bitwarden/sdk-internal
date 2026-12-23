//! The peer: a plain state machine with one step function, `Peer::handle`. It sends one message at
//! a time, and sends it again until the other peer acknowledges it.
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
pub enum Input {
    /// The app asks the peer to send `message` to the peer `to`.
    Send { to: Address, message: Message },
    /// A frame from the peer `from` arrives.
    Receive { from: Address, frame: Frame },
    /// The retry timer fires.
    Timeout,
}

/// An output of a peer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Output {
    /// Send `frame` to the peer `to`.
    SendFrame { to: Address, frame: Frame },
    /// Start the retry timer.
    StartTimer,
    /// Stop the retry timer.
    StopTimer,
    /// Give `message` to the app.
    Deliver(Message),
    /// Tell the app that the other peer acknowledged `message`.
    Acknowledged(Message),
    /// Tell the app that `message` did not arrive after `MAX_ATTEMPTS` attempts.
    GiveUp(Message),
    /// Tell the app that the peer does not send `message`, because it still waits for the
    /// acknowledgement of an earlier message.
    Rejected(Message),
}

/// A peer. It always takes frames from other peers. It sends one message at a time, and rejects
/// a send while it waits for an acknowledgement.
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
    /// The step function of the peer. Returns the next state and the outputs.
    pub fn handle(&self, input: &Input) -> (Peer, Vec<Output>) {
        match (self, input) {
            (Peer::Idle, Input::Send { to, message }) => (
                Peer::Waiting {
                    to,
                    message: *message,
                    attempts: 1,
                },
                vec![send_data(to, *message), Output::StartTimer],
            ),
            // The peer sends one message at a time.
            (Peer::Waiting { .. }, Input::Send { message, .. }) => {
                (self.clone(), vec![Output::Rejected(*message)])
            }
            (
                _,
                Input::Receive {
                    from,
                    frame: Frame::Data(message),
                },
            ) => (
                self.clone(),
                vec![
                    Output::SendFrame {
                        to: from,
                        frame: Frame::Ack(*message),
                    },
                    Output::Deliver(*message),
                ],
            ),
            (
                Peer::Waiting { message, .. },
                Input::Receive {
                    frame: Frame::Ack(acknowledged),
                    ..
                },
            ) if acknowledged == message => (
                Peer::Idle,
                vec![Output::StopTimer, Output::Acknowledged(*message)],
            ),
            // An acknowledgement of a message that the peer does not wait for, for example a late
            // acknowledgement of a message that the peer already gave up.
            (
                _,
                Input::Receive {
                    frame: Frame::Ack(_),
                    ..
                },
            ) => (self.clone(), Vec::new()),
            (
                Peer::Waiting {
                    to,
                    message,
                    attempts,
                },
                Input::Timeout,
            ) if *attempts < MAX_ATTEMPTS => (
                Peer::Waiting {
                    to,
                    message: *message,
                    attempts: attempts + 1,
                },
                vec![send_data(to, *message), Output::StartTimer],
            ),
            (Peer::Waiting { message, .. }, Input::Timeout) => {
                (Peer::Idle, vec![Output::GiveUp(*message)])
            }
            // A timeout from a timer that fired after the peer stopped it.
            (Peer::Idle, Input::Timeout) => (Peer::Idle, Vec::new()),
        }
    }
}

fn send_data(to: Address, message: Message) -> Output {
    Output::SendFrame {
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
    pub fn handle(&self, input: &Input) -> (DeduplicatingPeer, Vec<Output>) {
        if let Input::Receive {
            from,
            frame: Frame::Data(message),
        } = input
        {
            let mut next = self.clone();
            let mut outputs = vec![Output::SendFrame {
                to: from,
                frame: Frame::Ack(*message),
            }];
            if next.delivered.insert((from, *message)) {
                outputs.push(Output::Deliver(*message));
            }
            return (next, outputs);
        }
        let (sender, outputs) = self.sender.handle(input);
        (
            DeduplicatingPeer {
                sender,
                delivered: self.delivered.clone(),
            },
            outputs,
        )
    }
}
