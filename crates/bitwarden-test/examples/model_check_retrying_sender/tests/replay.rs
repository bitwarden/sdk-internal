//! The real system behind the worlds in `world.rs`, for replay.
//!
//! Each part of the world has a real counterpart:
//!
//! - The peers: two drivers of `peer_driver.rs`, each with a real peer of `peer.rs` in its task.
//! - The network: the test network of `test_network.rs`.
//! - The retry timers: the test timers of `test_timers.rs`.
//! - The app: calls to the drivers, and the channel where the drivers tell the app.
//! - The projection: read from the app channel and the test network.

use bitwarden_test::model_check::{Model, RealWorld, System};
use tokio::sync::mpsc;

use crate::{
    peer::{Address, DeduplicatingPeer, Message, Peer},
    peer_driver::{AppEvent, Outputs, PeerDriver, PlantedBug},
    tests::{
        app::{AppCall, AppScript},
        network::{LossyNetwork, NetworkChoice},
        rules::AppProjection,
        test_network::TestNetwork,
        test_timers::TestTimers,
        timers::RetryTimers,
    },
};

/// The version of the peer that the drivers run.
#[derive(Clone, Copy, Debug)]
pub enum Version {
    /// [`Peer`], which can give a message to the app twice.
    Peer,
    /// [`DeduplicatingPeer`].
    DeduplicatingPeer,
    /// [`DeduplicatingPeer`], in a driver with [`PlantedBug::DropSecondFrame`].
    DeduplicatingPeerWithBug,
}

/// The real peers `a` and `b`, and the test doubles around them.
pub struct RealPeers {
    a: PeerDriver,
    b: PeerDriver,
    network: TestNetwork,
    timers: TestTimers,
    app: mpsc::UnboundedReceiver<AppEvent>,
    delivered: Vec<Message>,
}

impl RealPeers {
    /// Starts two idle peers of `version`, with a network that holds up to two frames, like the
    /// worlds in `world.rs`.
    pub fn start(version: Version) -> RealPeers {
        let (network, network_sender) = TestNetwork::new(2);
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
            Version::DeduplicatingPeerWithBug => PeerDriver::start_with_bug(
                peer,
                DeduplicatingPeer::handle,
                DeduplicatingPeer::default(),
                outputs(peer),
                PlantedBug::DropSecondFrame,
            ),
        };
        RealPeers {
            a: start("a"),
            b: start("b"),
            network,
            timers,
            app,
            delivered: Vec::new(),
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
                let frame = self.network.deliver(frame);
                self.driver(frame.to).receive(frame.from, frame.frame).await;
            }
            NetworkChoice::Lose(frame) => self.network.lose(frame),
        }
    }

    /// Makes the next call of the app.
    async fn app(&mut self, call: &AppCall) {
        self.driver(call.from)
            .send(call.to, call.message)
            .await
            .expect("the real peer takes every send that the peer of the world takes");
    }

    fn projection(&mut self) -> AppProjection {
        while let Ok(event) = self.app.try_recv() {
            if let AppEvent::Delivered { message, .. } = event {
                self.delivered.push(message);
            }
        }
        AppProjection {
            // The calls of the app script in `world.rs`.
            messages: vec![1, 2],
            delivered: self.delivered.clone(),
            copies_received: self.network.copies_received(),
        }
    }
}

/// Two real peers of `version`, and the real counterpart of each environment part. It replays any
/// world whose projection is `AppProjection`.
pub fn real_peers<Checked: Model<Projection = AppProjection>>(
    version: Version,
) -> impl System<Checked> {
    RealWorld::new(async move || RealPeers::start(version))
        .environment::<LossyNetwork>(async |peers, choice| peers.network(choice).await)
        .environment::<RetryTimers>(async |peers, peer| peers.timers.fire(peer).await)
        .environment::<AppScript>(async |peers, call| peers.app(call).await)
        .project_with(async |peers| peers.projection())
}
