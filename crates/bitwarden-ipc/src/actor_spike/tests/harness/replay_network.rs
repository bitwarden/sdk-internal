//! A [`CommunicationBackend`] for two nodes that the test moves one step at a time.
//!
//! Every broadcast group resolves to the other node and one endpoint that no node has.
//!
//! A write never reaches the other node by itself: its frame waits in flight until the test calls
//! [`ReplayNetwork::deliver_next`] or [`ReplayNetwork::lose_next`]. The outcome of each node's
//! writes, in order, comes from a script that the test sets up front.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use tokio::sync::{Mutex as AsyncMutex, broadcast};

use crate::{
    broadcast::BroadcastGroup,
    endpoint::{Endpoint, Source},
    error::{ErrorKind, IpcErrorKind},
    message::{IncomingMessage, OutgoingMessage},
    traits::{BroadcastResolution, CommunicationBackend, CommunicationBackendReceiver},
};

/// The outcome of one write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteOutcome {
    /// The frame goes in flight, and the write succeeds.
    Sent,
    /// The frame does not go out, and the write fails.
    Failed,
    /// The frame goes in flight, but the write reports a failure.
    FailedAfterSending,
}

/// The error of a failed write.
#[derive(Debug)]
pub(crate) struct ReplayWriteError(ErrorKind);

impl IpcErrorKind for ReplayWriteError {
    fn kind(&self) -> ErrorKind {
        self.0
    }
}

/// The sources of the two nodes, by node index. Both are browser foregrounds, so that a
/// broadcast to all browser foregrounds can reach them.
pub(crate) fn source(node: usize) -> Source {
    Source::BrowserForeground {
        id: node as i32 + 1,
    }
}

/// An endpoint that no node has. A write to it fails as unreachable.
pub(crate) fn unreachable_endpoint() -> Endpoint {
    Endpoint::BrowserForeground { id: 3 }
}

pub(crate) fn endpoint(node: usize) -> Endpoint {
    source(node).into()
}

#[derive(Clone)]
pub(crate) struct ReplayNetwork(Arc<Mutex<NetworkState>>);

struct NetworkState {
    /// `in_flight[n]` holds the frames on their way to node `n`, oldest first.
    in_flight: [VecDeque<IncomingMessage>; 2],
    /// The outcomes of each node's next writes, oldest first. A write after the script ends is
    /// [`WriteOutcome::Sent`].
    write_outcomes: [VecDeque<WriteOutcome>; 2],
    /// The channel that each node's receivers read.
    incoming: [broadcast::Sender<IncomingMessage>; 2],
}

impl ReplayNetwork {
    pub(crate) fn new(write_outcomes: [VecDeque<WriteOutcome>; 2]) -> Self {
        Self(Arc::new(Mutex::new(NetworkState {
            in_flight: [VecDeque::new(), VecDeque::new()],
            write_outcomes,
            incoming: [broadcast::channel(64).0, broadcast::channel(64).0],
        })))
    }

    pub(crate) fn backend(&self, node: usize) -> ReplayBackend {
        ReplayBackend {
            network: self.clone(),
            node,
        }
    }

    /// Hands the oldest frame on its way to `node` to the node. Returns `false` if there is none.
    pub(crate) fn deliver_next(&self, node: usize) -> bool {
        let mut state = self.0.lock().expect("not poisoned");
        let Some(message) = state.in_flight[node].pop_front() else {
            return false;
        };
        state.incoming[node]
            .send(message)
            .expect("the node is started");
        true
    }

    /// Drops the oldest frame on its way to `node`. Returns `false` if there is none.
    pub(crate) fn lose_next(&self, node: usize) -> bool {
        let mut state = self.0.lock().expect("not poisoned");
        state.in_flight[node].pop_front().is_some()
    }

    pub(crate) fn in_flight(&self, node: usize) -> usize {
        self.0.lock().expect("not poisoned").in_flight[node].len()
    }
}

/// One node's view of the [`ReplayNetwork`].
pub(crate) struct ReplayBackend {
    network: ReplayNetwork,
    node: usize,
}

pub(crate) struct ReplayReceiver(AsyncMutex<broadcast::Receiver<IncomingMessage>>);

impl CommunicationBackend for ReplayBackend {
    type SendError = ReplayWriteError;
    type Receiver = ReplayReceiver;

    async fn send(&self, message: OutgoingMessage) -> Result<(), ReplayWriteError> {
        let other = 1 - self.node;
        let mut state = self.network.0.lock().expect("not poisoned");
        let outcome = state.write_outcomes[self.node]
            .pop_front()
            .unwrap_or(WriteOutcome::Sent);
        if outcome == WriteOutcome::Failed {
            return Err(ReplayWriteError(ErrorKind::Other));
        }
        if message.destination != endpoint(other) {
            assert_eq!(message.destination, unreachable_endpoint());
            return Err(ReplayWriteError(ErrorKind::Unreachable));
        }
        state.in_flight[other].push_back(IncomingMessage {
            payload: message.payload,
            destination: message.destination,
            source: source(self.node),
            topic: message.topic,
        });
        match outcome {
            WriteOutcome::Sent => Ok(()),
            WriteOutcome::Failed | WriteOutcome::FailedAfterSending => {
                Err(ReplayWriteError(ErrorKind::Other))
            }
        }
    }

    async fn resolve(&self, _group: &BroadcastGroup) -> BroadcastResolution {
        BroadcastResolution::Endpoints(vec![endpoint(1 - self.node), unreachable_endpoint()])
    }

    async fn subscribe(&self) -> ReplayReceiver {
        let state = self.network.0.lock().expect("not poisoned");
        ReplayReceiver(AsyncMutex::new(state.incoming[self.node].subscribe()))
    }
}

impl CommunicationBackendReceiver for ReplayReceiver {
    type ReceiveError = ();

    async fn receive(&self) -> Result<IncomingMessage, ()> {
        self.0.lock().await.recv().await.map_err(|_| ())
    }
}
