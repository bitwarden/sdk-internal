//! The test network: the real counterpart of the network in `network.rs`. It holds the frames
//! that the drivers send, until the replay delivers or loses one. Like the network of the world,
//! it holds up to `capacity` frames, and loses a frame that a peer sends while it is full.

use std::collections::BTreeMap;

use tokio::sync::mpsc;

use crate::{
    peer::{Frame, Message},
    peer_driver::Outgoing,
    tests::network::InFlight,
};

/// A network that the test controls.
pub struct TestNetwork {
    capacity: usize,
    sent: mpsc::UnboundedReceiver<Outgoing>,
    held: Vec<Outgoing>,
    data_delivered: BTreeMap<(&'static str, Message), u8>,
}

impl TestNetwork {
    /// A network with no frames. The drivers send their frames to the returned sender.
    pub fn new(capacity: usize) -> (TestNetwork, mpsc::UnboundedSender<Outgoing>) {
        let (sender, sent) = mpsc::unbounded_channel();
        let network = TestNetwork {
            capacity,
            sent,
            held: Vec::new(),
            data_delivered: BTreeMap::new(),
        };
        (network, sender)
    }

    /// Takes the frame `frame` out of the network, to give it to its receiver.
    pub fn deliver(&mut self, frame: &InFlight) -> Outgoing {
        let outgoing = self.take(frame);
        if let Frame::Data(message) = outgoing.frame {
            *self
                .data_delivered
                .entry((outgoing.to, message))
                .or_default() += 1;
        }
        outgoing
    }

    /// Takes the frame `frame` out of the network, and drops it.
    pub fn lose(&mut self, frame: &InFlight) {
        self.take(frame);
    }

    /// The number of data frames that a peer got for a message that it got before.
    pub fn copies_received(&self) -> u8 {
        self.data_delivered
            .values()
            .map(|count| count.saturating_sub(1))
            .sum()
    }

    /// Takes the frame `frame` out of the network.
    ///
    /// # Panics
    ///
    /// Panics when the network does not hold the frame. Then the drivers sent other frames than
    /// the peers of the world.
    fn take(&mut self, frame: &InFlight) -> Outgoing {
        self.hold_sent_frames();
        let index = self
            .held
            .iter()
            .position(|held| {
                held.from == frame.from && held.to == frame.to && held.frame == frame.frame
            })
            .unwrap_or_else(|| {
                panic!(
                    "the test network holds no {:?} from {} to {}. It holds: {:?}",
                    frame.frame, frame.from, frame.to, self.held
                )
            });
        self.held.remove(index)
    }

    /// Moves the frames that the drivers sent into the network, in the order of the sends.
    fn hold_sent_frames(&mut self) {
        while let Ok(frame) = self.sent.try_recv() {
            if self.held.len() < self.capacity {
                self.held.push(frame);
            }
        }
    }
}
