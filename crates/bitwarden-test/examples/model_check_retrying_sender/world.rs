//! The worlds that the checker explores: two endpoints, the network between them, their retry
//! timers, and the app.

use std::{fmt::Debug, hash::Hash};

use bitwarden_test::model_check::{Model, World, WorldView};

use crate::{
    network::LossyNetwork,
    production::{Action, DedupEndpoint, Endpoint, Event},
    script::{AppScript, send},
    spec::AppSnapshot,
    timers::RetryTimers,
};

/// Two endpoints of the first version.
pub fn two_endpoints() -> impl Model<Snapshot = AppSnapshot> {
    endpoints(Endpoint::handle, Endpoint::Idle)
}

/// Two endpoints that give each message to the app only once.
pub fn two_dedup_endpoints() -> impl Model<Snapshot = AppSnapshot> {
    endpoints(DedupEndpoint::handle, DedupEndpoint::default())
}

/// The step function of an endpoint, in either version.
type Handle<State> = fn(&State, &Event) -> Option<(State, Vec<Action>)>;

/// The endpoint `a` sends the messages 1 and 2 to the endpoint `b`. The network holds up to two
/// frames. Both endpoints start in `initial`.
fn endpoints<State>(handle: Handle<State>, initial: State) -> impl Model<Snapshot = AppSnapshot>
where
    State: Clone + Eq + Hash + Debug + Send + Sync + 'static,
{
    World::new(handle)
        .component("a", initial.clone())
        .component("b", initial)
        .environment(LossyNetwork::new(2))
        .environment(RetryTimers)
        .environment(AppScript::new([send("a", "b", 1), send("a", "b", 2)]))
        .snapshot_with(snapshot)
}

fn snapshot<State>(world: &WorldView<'_, State>) -> AppSnapshot {
    let app = world.environment::<AppScript>();
    AppSnapshot {
        delivered: app
            .deliveries
            .iter()
            .map(|delivery| delivery.message)
            .collect(),
    }
}
