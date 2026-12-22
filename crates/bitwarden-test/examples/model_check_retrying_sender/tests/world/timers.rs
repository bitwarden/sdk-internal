//! The retry timers of the peers. A timer that runs can fire at any time.

use std::collections::BTreeSet;

use bitwarden_test::model_check::{ComponentId, Environment};

use crate::peer::{Input, Output};

/// One retry timer for each peer.
pub struct RetryTimers;

impl Environment for RetryTimers {
    type Input = Input;
    type Output = Output;
    /// The peers with a timer that runs.
    type State = BTreeSet<ComponentId>;
    /// The peer whose timer fires.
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
        peer: &ComponentId,
    ) -> Option<Vec<(ComponentId, Input)>> {
        running.remove(peer).then(|| vec![(*peer, Input::Timeout)])
    }

    fn handle_output(
        &self,
        running: &mut BTreeSet<ComponentId>,
        from: ComponentId,
        output: &Output,
    ) {
        match output {
            Output::StartTimer => {
                running.insert(from);
            }
            Output::StopTimer => {
                running.remove(from);
            }
            _ => {}
        }
    }

    fn describe(&self, peer: &ComponentId) -> String {
        format!("the retry timer of {peer} fires")
    }
}
