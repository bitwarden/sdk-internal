//! The worlds that the checker explores: two peers, the network between them, their retry
//! timers, and the app. The other files in this folder are the environment parts.

pub mod app;
pub mod network;
pub mod timers;

use bitwarden_test::model_check::{Model, World};

use self::{
    app::{AppScript, send},
    network::LossyNetwork,
    timers::RetryTimers,
};
use crate::{
    peer::{DeduplicatingPeer, Message, Peer},
    tests::rules::AppProjection,
};

/// The messages that the app at `a` sends to `b`, in order.
pub const MESSAGES: [Message; 2] = [1, 2];

/// The number of frames that the network holds.
pub const NETWORK_CAPACITY: usize = 2;

/// Two peers of the first version.
pub fn two_peers() -> impl Model<Projection = AppProjection> {
    World::new(Peer::handle)
        .component("a", Peer::Idle)
        .component("b", Peer::Idle)
        .environment(LossyNetwork::new(NETWORK_CAPACITY))
        .environment(RetryTimers)
        // The scenario: the app at `a` sends the messages 1 and 2 to `b`. The checker tries every
        // point at which the app can make each call.
        .environment(AppScript::new(
            MESSAGES.map(|message| send("a", "b", message)),
        ))
        .project_with(|world| AppProjection {
            messages: MESSAGES.to_vec(),
            delivered: world.environment::<AppScript>().delivered_messages(),
            copies_received: world.environment::<LossyNetwork>().copies_received(),
            rejected: world.environment::<AppScript>().rejected.clone(),
            acknowledged: world.environment::<AppScript>().acknowledged.clone(),
            gave_up: world.environment::<AppScript>().gave_up.clone(),
        })
}

/// Two peers that give each message to the app only once.
pub fn two_deduplicating_peers() -> impl Model<Projection = AppProjection> {
    World::new(DeduplicatingPeer::handle)
        .component("a", DeduplicatingPeer::default())
        .component("b", DeduplicatingPeer::default())
        .environment(LossyNetwork::new(NETWORK_CAPACITY))
        .environment(RetryTimers)
        // The scenario: the app at `a` sends the messages 1 and 2 to `b`. The checker tries every
        // point at which the app can make each call.
        .environment(AppScript::new(
            MESSAGES.map(|message| send("a", "b", message)),
        ))
        .project_with(|world| AppProjection {
            messages: MESSAGES.to_vec(),
            delivered: world.environment::<AppScript>().delivered_messages(),
            copies_received: world.environment::<LossyNetwork>().copies_received(),
            rejected: world.environment::<AppScript>().rejected.clone(),
            acknowledged: world.environment::<AppScript>().acknowledged.clone(),
            gave_up: world.environment::<AppScript>().gave_up.clone(),
        })
}
