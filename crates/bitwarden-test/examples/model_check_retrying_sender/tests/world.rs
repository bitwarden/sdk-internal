//! The worlds that the checker explores: two peers, the network between them, their retry
//! timers, and the app.
//!
//! In both worlds, the peer `a` sends the messages 1 and 2 to the peer `b`, and the network
//! holds up to two frames.

use bitwarden_test::model_check::{Model, World};

use crate::{
    peer::{DeduplicatingPeer, Peer},
    tests::{
        network::LossyNetwork,
        rules::AppProjection,
        script::{AppScript, send},
        timers::RetryTimers,
    },
};

/// Two peers of the first version.
pub fn two_peers() -> impl Model<Projection = AppProjection> {
    World::new(Peer::handle)
        .component("a", Peer::Idle)
        .component("b", Peer::Idle)
        .environment(LossyNetwork::new(2))
        .environment(RetryTimers)
        .environment(AppScript::new([send("a", "b", 1), send("a", "b", 2)]))
        .project_with(|world| AppProjection {
            messages: vec![1, 2],
            delivered: world.environment::<AppScript>().delivered_messages(),
            copies_received: world.environment::<LossyNetwork>().copies_received(),
        })
}

/// Two peers that give each message to the app only once.
pub fn two_deduplicating_peers() -> impl Model<Projection = AppProjection> {
    World::new(DeduplicatingPeer::handle)
        .component("a", DeduplicatingPeer::default())
        .component("b", DeduplicatingPeer::default())
        .environment(LossyNetwork::new(2))
        .environment(RetryTimers)
        .environment(AppScript::new([send("a", "b", 1), send("a", "b", 2)]))
        .project_with(|world| AppProjection {
            messages: vec![1, 2],
            delivered: world.environment::<AppScript>().delivered_messages(),
            copies_received: world.environment::<LossyNetwork>().copies_received(),
        })
}
