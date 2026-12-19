//! [`CoreIpcClient`]: the crate's public [`IpcClient`] on top of [`ClientCore`].
//!
//! One task owns the core. Every API call, received frame, write result, and fired timer reaches
//! it as an input on one channel, so the core needs no lock. The task performs the core's actions:
//! it writes to the [`CommunicationBackend`], publishes messages to the subscriptions, runs RPC
//! handlers, completes API calls, and starts timers.
//!
//! ```text
//!   API calls ──────────┐
//!   receive task ───────┤                                        ┌──► CommunicationBackend::send
//!   timer tasks ────────┼──► inputs ──► core task ──► actions ──┼──► subscriptions
//!   RPC handler tasks ──┘                  │                     ├──► API call results
//!                                          ▼                     └──► handler and timer tasks
//!                                      ClientCore
//! ```

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use bitwarden_threading::cancellation_token::CancellationToken;
use erased_serde::Serialize as ErasedSerialize;
use rand::RngExt;
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    task::JoinHandle,
};

use super::core::{CallId, ClientCore, ClientTimer, CoreAction, CoreEvent, TimerId};
use crate::{
    actor_spike::traits::crypto_provider::CryptoProvider,
    broadcast::{BroadcastGroup, EndpointSendResult},
    constants::CHANNEL_BUFFER_CAPACITY,
    endpoint::{Endpoint, Source},
    error::{AlreadyRunningError, BroadcastError, IpcErrorKind, SendError, SubscribeError},
    fragmentation::{FragmentationError, MAX_PAYLOAD_SIZE},
    ipc_client::IpcClientSubscription,
    ipc_client_trait::IpcClient,
    message::{IncomingMessage, OutgoingMessage},
    rpc::{
        error::RpcError,
        exec::{
            handler::{ErasedRpcHandler, RpcRequestInfo},
            handler_registry::RpcHandlerRegistry,
        },
        request_message::RpcRequestPayload,
        response_message::OutgoingRpcResponseMessage,
    },
    serde_utils,
    traits::{BroadcastResolution, CommunicationBackend, CommunicationBackendReceiver},
};

/// The IPC client on top of [`ClientCore`], with one crypto provider of type `Crypto` per peer.
pub(crate) struct CoreIpcClient<Com, Crypto: CryptoProvider> {
    inputs: mpsc::UnboundedSender<Input<Crypto>>,
    communication: Arc<Com>,
    shared: Arc<Shared>,
    manual_timers: Option<ManualTimers<Crypto::Timer>>,
}

/// What the API side and the core task both use.
struct Shared {
    /// Present while the client runs.
    cancellation_token: Mutex<Option<CancellationToken>>,
    /// The channel of the subscriptions. The core task holds the only strong sender while the
    /// client runs, so the channel closes when the client stops.
    incoming: Mutex<Option<broadcast::WeakSender<IncomingMessage>>>,
    handlers: RpcHandlerRegistry,
}

enum Input<Crypto: CryptoProvider> {
    Start {
        cancellation_token: CancellationToken,
        incoming: broadcast::Sender<IncomingMessage>,
        started: oneshot::Sender<()>,
    },
    Send {
        message: OutgoingMessage,
        /// `None` for a send that no one waits for, such as an RPC response.
        result: Option<oneshot::Sender<Result<(), SendError>>>,
    },
    Broadcast {
        endpoints: Vec<Endpoint>,
        payload: Vec<u8>,
        topic: Option<String>,
        results: oneshot::Sender<Vec<EndpointSendResult>>,
    },
    Core(CoreEvent<Crypto::Timer>),
    /// Runs a read-only function on the core, for tests.
    Inspect(Inspection<Crypto>),
}

type Inspection<Crypto> = Box<dyn FnOnce(&ClientCore<Crypto>) + Send>;

/// The timers of the core.
enum Timers<T> {
    /// A timer task fires each timer after its duration.
    Real,
    /// Timers wait, with the id of their latest start, until the test fires them with
    /// [`CoreIpcClient::fire_timer`] or [`CoreIpcClient::fire_reassembly_timer`].
    Manual(ManualTimers<T>),
}

type ManualTimers<T> = Arc<Mutex<Vec<(ClientTimer<T>, TimerId)>>>;

impl<Com, Crypto: CryptoProvider> Clone for CoreIpcClient<Com, Crypto> {
    fn clone(&self) -> Self {
        Self {
            inputs: self.inputs.clone(),
            communication: self.communication.clone(),
            shared: self.shared.clone(),
            manual_timers: self.manual_timers.clone(),
        }
    }
}

impl<Com, Crypto> CoreIpcClient<Com, Crypto>
where
    Com: CommunicationBackend,
    Crypto: CryptoProvider + Send + 'static,
    Crypto::WriteTag: Send,
    Crypto::Timer: Send + 'static,
{
    /// Creates the client and starts its core task. Needs a running tokio runtime.
    pub(crate) fn new(communication: Com, new_provider: fn() -> Crypto) -> Self {
        Self::with_timers(communication, new_provider, Timers::Real)
    }

    /// Like [`new`](Self::new), but a timer fires only when the test calls
    /// [`fire_timer`](Self::fire_timer) or [`fire_reassembly_timer`](Self::fire_reassembly_timer).
    #[cfg(test)]
    pub(crate) fn with_manual_timers(communication: Com, new_provider: fn() -> Crypto) -> Self {
        Self::with_timers(
            communication,
            new_provider,
            Timers::Manual(Arc::new(Mutex::new(Vec::new()))),
        )
    }

    fn with_timers(
        communication: Com,
        new_provider: fn() -> Crypto,
        timers: Timers<Crypto::Timer>,
    ) -> Self {
        let manual_timers = match &timers {
            Timers::Real => None,
            Timers::Manual(waiting) => Some(waiting.clone()),
        };
        // A test that compares the core with a model needs the model's message ids.
        let first_message_id = match manual_timers {
            None => bitwarden_random::rng().random(),
            Some(_) => 0,
        };
        let communication = Arc::new(communication);
        let shared = Arc::new(Shared {
            cancellation_token: Mutex::new(None),
            incoming: Mutex::new(None),
            handlers: RpcHandlerRegistry::new(),
        });
        let (inputs, inputs_receiver) = mpsc::unbounded_channel();
        let task = CoreTask {
            core: ClientCore::new(new_provider, first_message_id),
            communication: communication.clone(),
            shared: shared.clone(),
            inputs: inputs.downgrade(),
            incoming: None,
            receive_task: None,
            next_call: 0,
            send_results: HashMap::new(),
            broadcast_results: HashMap::new(),
            timers,
        };
        tokio::spawn(task.run(inputs_receiver));
        Self {
            inputs,
            communication,
            shared,
            manual_timers,
        }
    }

    /// Fires the waiting timer of the crypto provider of `peer`. Returns `false` if there is
    /// none. Only for a client created with [`with_manual_timers`](Self::with_manual_timers).
    #[cfg(test)]
    pub(crate) fn fire_timer(&self, peer: &Endpoint) -> bool {
        self.fire_first(|timer, _| {
            matches!(timer, ClientTimer::Peer { peer: timer_peer, .. } if timer_peer == peer)
        })
    }

    /// Fires the reassembly timer that started with `id`. Returns `false` if it is not waiting.
    /// Only for a client created with [`with_manual_timers`](Self::with_manual_timers).
    #[cfg(test)]
    pub(crate) fn fire_reassembly_timer(&self, id: TimerId) -> bool {
        self.fire_first(|timer, timer_id| {
            matches!(timer, ClientTimer::Reassembly(_)) && timer_id == id
        })
    }

    /// Fires the first waiting timer that `select` picks.
    #[cfg(test)]
    fn fire_first(&self, select: impl Fn(&ClientTimer<Crypto::Timer>, TimerId) -> bool) -> bool {
        let waiting = self.manual_timers.as_ref().expect("manual timers");
        let mut waiting = waiting.lock().expect("not poisoned");
        let Some(position) = waiting.iter().position(|(timer, id)| select(timer, *id)) else {
            return false;
        };
        let (timer, id) = waiting.remove(position);
        drop(waiting);
        self.input(Input::Core(CoreEvent::TimerFired { timer, id }));
        true
    }

    /// Runs `inspect` on the core, after every input sent before it.
    #[cfg(test)]
    pub(crate) async fn inspect<R: Send + 'static>(
        &self,
        inspect: impl FnOnce(&ClientCore<Crypto>) -> R + Send + 'static,
    ) -> R {
        let (result, result_receiver) = oneshot::channel();
        self.input(Input::Inspect(Box::new(move |core| {
            let _ = result.send(inspect(core));
        })));
        result_receiver.await.expect("the core task runs")
    }

    fn input(&self, input: Input<Crypto>) {
        self.inputs
            .send(input)
            .unwrap_or_else(|_| panic!("the core task runs as long as the client exists"));
    }
}

#[async_trait::async_trait]
impl<Com, Crypto> IpcClient for CoreIpcClient<Com, Crypto>
where
    Com: CommunicationBackend,
    Crypto: CryptoProvider + Send + 'static,
    Crypto::WriteTag: Send,
    Crypto::Timer: Send + 'static,
{
    async fn start(
        &self,
        cancellation_token: Option<CancellationToken>,
    ) -> Result<(), AlreadyRunningError> {
        if self.is_running() {
            return Err(AlreadyRunningError);
        }
        let cancellation_token = cancellation_token.unwrap_or_default();
        *self.shared.cancellation_token.lock().expect("not poisoned") =
            Some(cancellation_token.clone());
        let (incoming, _) = broadcast::channel(CHANNEL_BUFFER_CAPACITY);
        *self.shared.incoming.lock().expect("not poisoned") = Some(incoming.downgrade());
        // Wait until the core task subscribed to the backend, so that a frame the backend gets
        // after `start` returns is received.
        let (started, started_receiver) = oneshot::channel();
        self.input(Input::Start {
            cancellation_token,
            incoming,
            started,
        });
        let _ = started_receiver.await;
        Ok(())
    }

    fn is_running(&self) -> bool {
        let has_token = self
            .shared
            .cancellation_token
            .lock()
            .expect("not poisoned")
            .as_ref()
            .is_some_and(|token| !token.is_cancelled());
        let has_incoming = self
            .shared
            .incoming
            .lock()
            .expect("not poisoned")
            .as_ref()
            .is_some_and(|sender| sender.strong_count() > 0);
        has_token && has_incoming
    }

    async fn send(&self, message: OutgoingMessage) -> Result<(), SendError> {
        let (result, result_receiver) = oneshot::channel();
        self.input(Input::Send {
            message,
            result: Some(result),
        });
        result_receiver
            .await
            .unwrap_or_else(|_| Err(SendError::Other("the client stopped".to_owned())))
    }

    async fn broadcast(
        &self,
        group: BroadcastGroup,
        payload: Vec<u8>,
        topic: Option<String>,
    ) -> Result<Vec<EndpointSendResult>, BroadcastError> {
        let endpoints = match self.communication.resolve(&group).await {
            BroadcastResolution::Endpoints(endpoints) => endpoints,
            BroadcastResolution::Delegate(_) => return Err(BroadcastError::DelegationUnsupported),
            BroadcastResolution::Unsupported => return Err(BroadcastError::Unsupported),
        };
        // Check the whole resolution before anything is sent.
        if let Some(endpoint) = endpoints.iter().find(|endpoint| !group.contains(endpoint)) {
            return Err(BroadcastError::OutOfScope(endpoint.clone()));
        }
        let (results, results_receiver) = oneshot::channel();
        self.input(Input::Broadcast {
            endpoints,
            payload,
            topic,
            results,
        });
        Ok(results_receiver.await.unwrap_or_default())
    }

    async fn subscribe(
        &self,
        topic: Option<String>,
    ) -> Result<IpcClientSubscription, SubscribeError> {
        let receiver = self
            .shared
            .incoming
            .lock()
            .expect("not poisoned")
            .as_ref()
            .and_then(|sender| sender.upgrade())
            .ok_or(SubscribeError::NotStarted)?
            .subscribe();
        Ok(IpcClientSubscription { receiver, topic })
    }

    async fn register_rpc_handler_erased(&self, name: &str, handler: Box<dyn ErasedRpcHandler>) {
        self.shared
            .handlers
            .register_erased(name.to_owned(), handler)
            .await;
    }
}

/// The task that owns the core.
struct CoreTask<Com, Crypto: CryptoProvider> {
    core: ClientCore<Crypto>,
    communication: Arc<Com>,
    shared: Arc<Shared>,
    /// Weak, so that the task ends when the client is dropped. Receive, timer, and handler tasks
    /// upgrade it to report back.
    inputs: mpsc::WeakUnboundedSender<Input<Crypto>>,
    /// The strong sender of the subscriptions' channel, while the client runs.
    incoming: Option<broadcast::Sender<IncomingMessage>>,
    receive_task: Option<JoinHandle<()>>,
    next_call: CallId,
    send_results: HashMap<CallId, oneshot::Sender<Result<(), SendError>>>,
    broadcast_results: HashMap<CallId, oneshot::Sender<Vec<EndpointSendResult>>>,
    timers: Timers<Crypto::Timer>,
}

impl<Com, Crypto> CoreTask<Com, Crypto>
where
    Com: CommunicationBackend,
    Crypto: CryptoProvider + Send + 'static,
    Crypto::WriteTag: Send,
    Crypto::Timer: Send + 'static,
{
    async fn run(mut self, mut inputs: mpsc::UnboundedReceiver<Input<Crypto>>) {
        while let Some(input) = inputs.recv().await {
            if let Input::Inspect(inspect) = input {
                inspect(&self.core);
                continue;
            }
            let event = self.event_for(input).await;
            self.apply(event).await;
        }
    }

    /// Turns an input into a core event, and remembers who waits for the result of an API call.
    async fn event_for(&mut self, input: Input<Crypto>) -> CoreEvent<Crypto::Timer> {
        match input {
            Input::Start {
                cancellation_token,
                incoming,
                started,
            } => {
                let receiver = self.communication.subscribe().await;
                self.receive_task = Some(tokio::spawn(receive(receiver, self.inputs.clone())));
                let inputs = self.inputs.clone();
                tokio::spawn(async move {
                    cancellation_token.cancelled().await;
                    if let Some(inputs) = inputs.upgrade() {
                        let _ = inputs.send(Input::Core(CoreEvent::Stop));
                    }
                });
                self.incoming = Some(incoming);
                let _ = started.send(());
                CoreEvent::Start
            }
            Input::Send { message, result } => {
                let call = self.new_call();
                if let Some(result) = result {
                    self.send_results.insert(call, result);
                }
                CoreEvent::Send { call, message }
            }
            Input::Broadcast {
                endpoints,
                payload,
                topic,
                results,
            } => {
                let call = self.new_call();
                self.broadcast_results.insert(call, results);
                CoreEvent::Broadcast {
                    call,
                    endpoints,
                    payload,
                    topic,
                }
            }
            Input::Core(event) => event,
            Input::Inspect(_) => unreachable!("`run` handles inspections"),
        }
    }

    /// Applies the event, then the results of the writes it caused, before the next input.
    async fn apply(&mut self, event: CoreEvent<Crypto::Timer>) {
        let mut events = VecDeque::from([event]);
        while let Some(event) = events.pop_front() {
            for action in self.core.handle(event) {
                if let Some(write_result) = self.perform(action).await {
                    events.push_back(write_result);
                }
            }
        }
    }

    /// Performs one action. For a write, returns its result as an event for the core.
    async fn perform(
        &mut self,
        action: CoreAction<Crypto::Timer>,
    ) -> Option<CoreEvent<Crypto::Timer>> {
        match action {
            CoreAction::Write { write, message } => {
                let result = self
                    .communication
                    .send(message)
                    .await
                    .map_err(|error| error.kind());
                return Some(CoreEvent::WriteCompleted { write, result });
            }
            CoreAction::Deliver(message) => {
                if let Some(incoming) = &self.incoming
                    && incoming.send(message).is_err()
                {
                    tracing::debug!("No subscriptions for incoming message, dropping it");
                }
            }
            CoreAction::RunHandler(request) => {
                tokio::spawn(run_handler(
                    request,
                    self.shared.clone(),
                    self.inputs.clone(),
                ));
            }
            CoreAction::CompleteSend { call, result } => {
                if let Some(caller) = self.send_results.remove(&call) {
                    let _ = caller.send(result);
                } else if let Err(error) = result {
                    tracing::error!(%error, "Failed to send response message");
                }
            }
            CoreAction::CompleteBroadcast { call, results } => {
                if let Some(caller) = self.broadcast_results.remove(&call) {
                    let _ = caller.send(results);
                }
            }
            CoreAction::StartTimer { timer, id, after } => {
                if let Timers::Manual(waiting) = &self.timers {
                    let mut waiting = waiting.lock().expect("not poisoned");
                    // A restarted timer replaces its earlier start.
                    waiting.retain(|(waiting_timer, _)| *waiting_timer != timer);
                    waiting.push((timer, id));
                    return None;
                }
                let inputs = self.inputs.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    if let Some(inputs) = inputs.upgrade() {
                        let _ = inputs.send(Input::Core(CoreEvent::TimerFired { timer, id }));
                    }
                });
            }
            CoreAction::Stopped => {
                if let Some(token) = self
                    .shared
                    .cancellation_token
                    .lock()
                    .expect("not poisoned")
                    .take()
                {
                    token.cancel();
                }
                self.incoming = None;
                if let Some(task) = self.receive_task.take() {
                    task.abort();
                }
            }
        }
        None
    }

    fn new_call(&mut self) -> CallId {
        self.next_call += 1;
        self.next_call
    }
}

/// The client's one receive path: reads the backend and hands every frame to the core task.
async fn receive<R: CommunicationBackendReceiver, Crypto: CryptoProvider>(
    receiver: R,
    inputs: mpsc::WeakUnboundedSender<Input<Crypto>>,
) {
    loop {
        let event = match receiver.receive().await {
            Ok(message) => CoreEvent::Received(message),
            Err(error) => CoreEvent::ReceiveFailed(error.kind()),
        };
        let Some(inputs) = inputs.upgrade() else {
            return;
        };
        if inputs.send(Input::Core(event)).is_err() {
            return;
        }
    }
}

/// Runs the RPC handler for `request` and sends the response through the client, so that it is
/// fragmented like any other message.
async fn run_handler<Crypto: CryptoProvider>(
    request: IncomingMessage,
    shared: Arc<Shared>,
    inputs: mpsc::WeakUnboundedSender<Input<Crypto>>,
) {
    let response = match handle_request(request, &shared.handlers).await {
        Ok(response) => response,
        Err(error) => {
            tracing::error!(%error, "Error handling RPC request");
            return;
        }
    };
    if let Some(inputs) = inputs.upgrade() {
        let _ = inputs.send(Input::Send {
            message: response,
            result: None,
        });
    }
}

/// Runs the handler for an RPC request and builds the response.
async fn handle_request(
    request: IncomingMessage,
    handlers: &RpcHandlerRegistry,
) -> Result<OutgoingMessage, String> {
    let IncomingMessage {
        payload, source, ..
    } = request;
    let request = RpcRequestPayload::from_slice(payload)
        .map_err(|error| format!("Failed to deserialize request message: {error}"))?;
    let info = RpcRequestInfo {
        source: source.clone(),
    };
    let result = handlers.handle(&request, info).await;
    rpc_response(&request, source, result)
}

/// Builds the response message to an RPC request from the handler's `result`, as
/// `IpcClientImpl` does: on the request's response topic, back to its source.
pub(crate) fn rpc_response(
    request: &RpcRequestPayload,
    source: Source,
    result: Result<Box<dyn ErasedSerialize>, RpcError>,
) -> Result<OutgoingMessage, String> {
    let response = OutgoingRpcResponseMessage {
        request_id: request.request_id(),
        request_type: request.request_type(),
        result,
    };
    let serialize = |response: &OutgoingRpcResponseMessage| {
        serde_utils::to_vec(response)
            .map_err(|error| format!("Failed to serialize response message: {error}"))
    };
    let mut payload = serialize(&response)?;
    if payload.len() > MAX_PAYLOAD_SIZE {
        // Report the error, or the requester waits for a response that never arrives.
        let error = FragmentationError::PayloadTooLarge(payload.len()).to_string();
        payload = serialize(&OutgoingRpcResponseMessage {
            result: Err(RpcError::ResponseSerialization(error)),
            ..response
        })?;
    }
    Ok(OutgoingMessage {
        payload,
        destination: source.into(),
        topic: Some(request.response_topic().to_owned()),
    })
}
