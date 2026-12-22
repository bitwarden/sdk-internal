//! The worlds that the checker explores: two endpoints, the network between them, their retry
//! timers, and the app.
//!
//! In both worlds, the endpoint `a` sends the messages 1 and 2 to the endpoint `b`, and the network
//! holds up to two frames.

use bitwarden_test::model_check::{Model, World};

use crate::{
    network::LossyNetwork,
    production::{DedupEndpoint, Endpoint},
    rules::AppProjection,
    script::{AppScript, send},
    timers::RetryTimers,
};

/// Two endpoints of the first version.
pub fn two_endpoints() -> impl Model<Projection = AppProjection> {
    World::new(Endpoint::handle)
        .component("a", Endpoint::Idle)
        .component("b", Endpoint::Idle)
        .environment(LossyNetwork::new(2))
        .environment(RetryTimers)
        .environment(AppScript::new([send("a", "b", 1), send("a", "b", 2)]))
        .project_with(|world| AppProjection {
            messages: vec![1, 2],
            delivered: world.environment::<AppScript>().delivered_messages(),
            copies_received: world.environment::<LossyNetwork>().copies_received(),
        })
}

/// Two endpoints that give each message to the app only once.
pub fn two_dedup_endpoints() -> impl Model<Projection = AppProjection> {
    World::new(DedupEndpoint::handle)
        .component("a", DedupEndpoint::default())
        .component("b", DedupEndpoint::default())
        .environment(LossyNetwork::new(2))
        .environment(RetryTimers)
        .environment(AppScript::new([send("a", "b", 1), send("a", "b", 2)]))
        .project_with(|world| AppProjection {
            messages: vec![1, 2],
            delivered: world.environment::<AppScript>().delivered_messages(),
            copies_received: world.environment::<LossyNetwork>().copies_received(),
        })
}
