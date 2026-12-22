//! The spec of the endpoints: the projection that the rules read, and the rules.
//!
//! The spec uses only the rule types of the harness. It does not use the world, the environment
//! parts, or the endpoint.

use std::collections::HashSet;

use bitwarden_test::model_check::{Rule, rules};

/// What the app sees.
#[derive(Debug)]
pub struct AppProjection {
    /// The messages that the endpoints gave to the app, in order.
    pub delivered: Vec<u8>,
}

/// The rules of the endpoints. `no_message_delivered_twice` fails, because an endpoint sends a
/// message again when the acknowledgement is late or lost, and the other endpoint gives it to the
/// app again.
pub fn app_rules() -> Vec<Rule<AppProjection>> {
    rules! { for AppProjection;
        /// The app gets no message twice.
        always no_message_delivered_twice: |s| s.delivered.iter().collect::<HashSet<_>>().len() == s.delivered.len();
        /// A message can reach the app.
        sometimes message_delivered: |s| !s.delivered.is_empty();
    }
}
