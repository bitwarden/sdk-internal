//! The retry timers of the endpoints. A timer that runs can fire at any time.

use std::collections::BTreeSet;

use bitwarden_test::model_check::{ComponentId, Environment};

use crate::production::{Action, Event};

/// One retry timer for each endpoint.
pub struct RetryTimers;

impl Environment for RetryTimers {
    type Event = Event;
    type Action = Action;
    /// The endpoints with a timer that runs.
    type State = BTreeSet<ComponentId>;
    /// The endpoint whose timer fires.
    type Choice = ComponentId;

    fn initial_state(&self) -> BTreeSet<ComponentId> {
        BTreeSet::new()
    }

    fn choices(&self, running: &BTreeSet<ComponentId>) -> Vec<ComponentId> {
        running.iter().copied().collect()
    }

    fn apply(
        &self,
        running: &mut BTreeSet<ComponentId>,
        endpoint: &ComponentId,
    ) -> Option<Vec<(ComponentId, Event)>> {
        running
            .remove(endpoint)
            .then(|| vec![(*endpoint, Event::Timeout)])
    }

    fn handle_action(
        &self,
        running: &mut BTreeSet<ComponentId>,
        from: ComponentId,
        action: &Action,
    ) {
        match action {
            Action::StartTimer => {
                running.insert(from);
            }
            Action::StopTimer => {
                running.remove(from);
            }
            _ => {}
        }
    }

    fn describe(&self, endpoint: &ComponentId) -> String {
        format!("the retry timer of {endpoint} fires")
    }
}
