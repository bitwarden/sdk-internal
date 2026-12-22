//! The network between the endpoints. It delivers or loses any frame in flight, in any order.

use std::collections::BTreeMap;

use bitwarden_test::model_check::{ComponentId, Environment};

use crate::production::{Action, Event, Frame, Message};

/// A frame on the network, with the endpoint that sent it and the endpoint that gets it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InFlight {
    pub from: ComponentId,
    pub to: ComponentId,
    pub frame: Frame,
}

/// The state of the network.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct NetworkState {
    /// The frames in flight, sorted. Two networks with the same frames are the same state, in
    /// any order of the sends.
    pub in_flight: Vec<InFlight>,
    /// For each endpoint and message, the number of data frames with the message that the
    /// network delivered to the endpoint.
    pub data_delivered: BTreeMap<(ComponentId, Message), u8>,
}

impl NetworkState {
    /// The number of data frames that an endpoint got for a message that it got before.
    pub fn copies_received(&self) -> u8 {
        self.data_delivered
            .values()
            .map(|count| count.saturating_sub(1))
            .sum()
    }
}

/// What the network does next with a frame in flight. The choice contains the frame, so that a
/// reported path shows which frame it is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NetworkChoice {
    Deliver(InFlight),
    Lose(InFlight),
}

/// A network that holds up to `capacity` frames. It loses a frame that an endpoint sends while
/// the network is full. So the number of states has an upper bound.
pub struct LossyNetwork {
    capacity: usize,
}

impl LossyNetwork {
    pub fn new(capacity: usize) -> Self {
        Self { capacity }
    }
}

impl Environment for LossyNetwork {
    type Event = Event;
    type Action = Action;
    type State = NetworkState;
    type Choice = NetworkChoice;

    fn initial_state(&self) -> NetworkState {
        NetworkState::default()
    }

    fn choices(&self, network: &NetworkState) -> Vec<NetworkChoice> {
        let mut frames = network.in_flight.clone();
        frames.dedup();
        frames
            .into_iter()
            .flat_map(|frame| {
                [
                    NetworkChoice::Deliver(frame.clone()),
                    NetworkChoice::Lose(frame),
                ]
            })
            .collect()
    }

    fn apply(
        &self,
        network: &mut NetworkState,
        choice: &NetworkChoice,
    ) -> Option<Vec<(ComponentId, Event)>> {
        let (NetworkChoice::Deliver(frame) | NetworkChoice::Lose(frame)) = choice;
        let index = network.in_flight.iter().position(|known| known == frame)?;
        network.in_flight.remove(index);
        match choice {
            NetworkChoice::Deliver(frame) => {
                if let Frame::Data(message) = frame.frame {
                    *network
                        .data_delivered
                        .entry((frame.to, message))
                        .or_default() += 1;
                }
                Some(vec![(
                    frame.to,
                    Event::Receive {
                        from: frame.from,
                        frame: frame.frame.clone(),
                    },
                )])
            }
            NetworkChoice::Lose(_) => Some(Vec::new()),
        }
    }

    fn handle_action(&self, network: &mut NetworkState, from: ComponentId, action: &Action) {
        if let Action::SendFrame { to, frame } = action
            && network.in_flight.len() < self.capacity
        {
            let frame = InFlight {
                from,
                to,
                frame: frame.clone(),
            };
            let index = network.in_flight.partition_point(|known| *known < frame);
            network.in_flight.insert(index, frame);
        }
    }

    fn describe(&self, choice: &NetworkChoice) -> String {
        match choice {
            NetworkChoice::Deliver(InFlight { from, to, frame }) => {
                format!("the network delivers {frame:?} from {from} to {to}")
            }
            NetworkChoice::Lose(InFlight { from, to, frame }) => {
                format!("the network loses {frame:?} from {from} to {to}")
            }
        }
    }
}
