//! The real system behind the worlds in `world/`, for replay. The other files in this folder are
//! the test doubles of the environment parts.
//!
//! The real system has one piece for each part of the world:
//!
//! - The peers: two drivers of `peer_driver.rs`, each with a real peer of `peer.rs` in its task.
//! - The network: the test network of `replay/network.rs`.
//! - The retry timers: the test timers of `replay/timers.rs`.
//! - The app: calls to the drivers, and the channel where the drivers tell the app.
//! - The projection: read from the app channel and the test network.

pub mod network;
pub mod timers;

use bitwarden_test::model_check::{Model, RealWorld, System};
use tokio::sync::mpsc;

use self::{
    network::{Fault, TestNetwork},
    timers::TestTimers,
};
use crate::{
    peer::{Address, DeduplicatingPeer, Message, Peer},
    peer_driver::{AppEvent, Busy, Outputs, PeerDriver},
    tests::{
        rules::AppProjection,
        world::{
            MESSAGES, NETWORK_CAPACITY,
            app::{AppCall, AppScript},
            network::{LossyNetwork, NetworkChoice},
            timers::RetryTimers,
        },
    },
};

/// The version of the peer that the drivers run.
#[derive(Clone, Copy, Debug)]
pub enum Version {
    /// [`Peer`], which can give a message to the app twice.
    Peer,
    /// [`DeduplicatingPeer`].
    DeduplicatingPeer,
}

/// The real peers `a` and `b`, and the test doubles around them.
pub struct RealPeers {
    a: PeerDriver,
    b: PeerDriver,
    network: TestNetwork,
    timers: TestTimers,
    app: mpsc::UnboundedReceiver<AppEvent>,
    delivered: Vec<Message>,
    rejected: Vec<Message>,
    gave_up: Vec<Message>,
}

impl RealPeers {
    /// Starts two idle peers of `version`, with a test network that has the capacity of the
    /// network of the worlds, and `fault`.
    pub fn start(version: Version, fault: Fault) -> RealPeers {
        let (network, network_sender) = TestNetwork::new(NETWORK_CAPACITY, fault);
        let (app_sender, app) = mpsc::unbounded_channel();
        let timers = TestTimers::default();
        let outputs = |peer| Outputs {
            network: network_sender.clone(),
            app: app_sender.clone(),
            timer: timers.timer(peer),
        };
        let start = |peer| match version {
            Version::Peer => PeerDriver::start(peer, Peer::handle, Peer::Idle, outputs(peer)),
            Version::DeduplicatingPeer => PeerDriver::start(
                peer,
                DeduplicatingPeer::handle,
                DeduplicatingPeer::default(),
                outputs(peer),
            ),
        };
        RealPeers {
            a: start("a"),
            b: start("b"),
            network,
            timers,
            app,
            delivered: Vec::new(),
            rejected: Vec::new(),
            gave_up: Vec::new(),
        }
    }

    fn driver(&self, peer: Address) -> &PeerDriver {
        match peer {
            "a" => &self.a,
            "b" => &self.b,
            _ => panic!("no peer has the address {peer}"),
        }
    }

    /// Makes a choice of the network happen: gives the frame to its receiver, or drops it.
    async fn network(&mut self, choice: &NetworkChoice) {
        match choice {
            NetworkChoice::Deliver(frame) => {
                if let Some(frame) = self.network.deliver(frame) {
                    self.driver(frame.to).receive(frame.from, frame.frame).await;
                }
            }
            NetworkChoice::Lose(frame) => self.network.lose(frame),
        }
    }

    /// Makes the next call of the app. Keeps the message when the peer rejects the send.
    async fn app(&mut self, call: &AppCall) {
        if let Err(Busy) = self.driver(call.from).send(call.to, call.message).await {
            self.rejected.push(call.message);
        }
    }

    fn projection(&mut self) -> AppProjection {
        while let Ok(event) = self.app.try_recv() {
            match event {
                AppEvent::Delivered { message, .. } => self.delivered.push(message),
                AppEvent::GaveUp { message, .. } => self.gave_up.push(message),
            }
        }
        AppProjection {
            messages: MESSAGES.to_vec(),
            delivered: self.delivered.clone(),
            copies_received: self.network.copies_received(),
            rejected: self.rejected.clone(),
            gave_up: self.gave_up.clone(),
        }
    }
}

/// Two real peers of `version`, and the real counterpart of each environment part, with `fault` in
/// the test network. It replays any world whose projection is `AppProjection`.
pub fn real_peers<Checked: Model<Projection = AppProjection>>(
    version: Version,
    fault: Fault,
) -> impl System<Checked> {
    RealWorld::new(async move || RealPeers::start(version, fault))
        .environment::<LossyNetwork>(async |peers, choice| peers.network(choice).await)
        .environment::<RetryTimers>(async |peers, peer| peers.timers.fire(peer).await)
        .environment::<AppScript>(async |peers, call| peers.app(call).await)
        .project_with(async |peers| peers.projection())
}
