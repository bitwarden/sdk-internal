//! The app: a fixed list of sends, in order. The app makes each send at any point between the
//! other steps. The app also keeps the messages that the endpoints deliver to it.

use bitwarden_test::model_check::{ComponentId, Environment};

use crate::production::{Action, Event, Message};

/// One call of the app: the endpoint `from` must send `message` to the endpoint `to`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Send {
    pub from: ComponentId,
    pub to: ComponentId,
    pub message: Message,
}

/// A call of the app that asks `from` to send `message` to `to`.
pub fn send(from: ComponentId, to: ComponentId, message: Message) -> Send {
    Send { from, to, message }
}

/// A message that an endpoint gave to the app.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Delivery {
    pub at: ComponentId,
    pub message: Message,
}

/// What the app did so far.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AppState {
    /// The number of calls that the app made.
    pub calls_made: usize,
    /// The messages that the endpoints gave to the app, in order.
    pub deliveries: Vec<Delivery>,
}

impl AppState {
    /// The messages that the endpoints gave to the app, in order, without the endpoint that gave
    /// each one.
    pub fn delivered_messages(&self) -> Vec<Message> {
        self.deliveries
            .iter()
            .map(|delivery| delivery.message)
            .collect()
    }
}

/// The app and its fixed list of calls.
pub struct AppScript {
    calls: Vec<Send>,
}

impl AppScript {
    pub fn new(calls: impl IntoIterator<Item = Send>) -> Self {
        Self {
            calls: calls.into_iter().collect(),
        }
    }
}

impl Environment for AppScript {
    type Event = Event;
    type Action = Action;
    type State = AppState;
    type Choice = Send;

    fn initial_state(&self) -> AppState {
        AppState {
            calls_made: 0,
            deliveries: Vec::new(),
        }
    }

    fn choices(&self, app: &AppState) -> Vec<Send> {
        self.calls
            .get(app.calls_made)
            .cloned()
            .into_iter()
            .collect()
    }

    fn apply(&self, app: &mut AppState, call: &Send) -> Option<Vec<(ComponentId, Event)>> {
        app.calls_made += 1;
        Some(vec![(
            call.from,
            Event::Send {
                to: call.to,
                message: call.message,
            },
        )])
    }

    fn handle_action(&self, app: &mut AppState, from: ComponentId, action: &Action) {
        if let Action::Deliver(message) = action {
            app.deliveries.push(Delivery {
                at: from,
                message: *message,
            });
        }
    }

    fn describe(&self, call: &Send) -> String {
        format!(
            "the app asks {} to send {} to {}",
            call.from, call.message, call.to
        )
    }
}
