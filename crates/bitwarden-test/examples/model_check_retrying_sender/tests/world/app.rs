//! The app: a fixed list of sends, in order. The app makes each send at any point between the
//! other steps. The app also keeps the messages that the peers deliver to it, and the outcome of
//! each send: acknowledged, rejected, or given up.

use bitwarden_test::model_check::{ComponentId, Environment};

use crate::peer::{Input, Message, Output};

/// One call of the app: the peer `from` must send `message` to the peer `to`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AppCall {
    pub from: ComponentId,
    pub to: ComponentId,
    pub message: Message,
}

/// A call of the app that asks `from` to send `message` to `to`.
pub fn send(from: ComponentId, to: ComponentId, message: Message) -> AppCall {
    AppCall { from, to, message }
}

/// A message that a peer gave to the app.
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
    /// The messages that the peers gave to the app, in order.
    pub deliveries: Vec<Delivery>,
    /// The messages of the sends that a peer rejected, in order. The app does not send them
    /// again.
    pub rejected: Vec<Message>,
    /// The messages of the sends that the other peer acknowledged, in order.
    pub acknowledged: Vec<Message>,
    /// The messages that a peer stopped sending, because no acknowledgement came, in order.
    pub gave_up: Vec<Message>,
}

impl AppState {
    /// The messages that the peers gave to the app, in order, without the peer that gave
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
    calls: Vec<AppCall>,
}

impl AppScript {
    pub fn new(calls: impl IntoIterator<Item = AppCall>) -> Self {
        Self {
            calls: calls.into_iter().collect(),
        }
    }
}

impl Environment for AppScript {
    type Input = Input;
    type Output = Output;
    type State = AppState;
    type Choice = AppCall;

    fn initial_state(&self) -> AppState {
        AppState {
            calls_made: 0,
            deliveries: Vec::new(),
            rejected: Vec::new(),
            acknowledged: Vec::new(),
            gave_up: Vec::new(),
        }
    }

    fn choices(&self, app: &AppState) -> Vec<AppCall> {
        self.calls
            .get(app.calls_made)
            .cloned()
            .into_iter()
            .collect()
    }

    fn apply(&self, app: &mut AppState, call: &AppCall) -> Option<Vec<(ComponentId, Input)>> {
        app.calls_made += 1;
        Some(vec![(
            call.from,
            Input::Send {
                to: call.to,
                message: call.message,
            },
        )])
    }

    fn handle_output(&self, app: &mut AppState, from: ComponentId, output: &Output) {
        match output {
            Output::Deliver(message) => app.deliveries.push(Delivery {
                at: from,
                message: *message,
            }),
            Output::Rejected(message) => app.rejected.push(*message),
            Output::Acknowledged(message) => app.acknowledged.push(*message),
            Output::GiveUp(message) => app.gave_up.push(*message),
            Output::SendFrame { .. } | Output::StartTimer | Output::StopTimer => {}
        }
    }

    fn describe(&self, call: &AppCall) -> String {
        format!(
            "the app asks {} to send {} to {}",
            call.from, call.message, call.to
        )
    }
}
