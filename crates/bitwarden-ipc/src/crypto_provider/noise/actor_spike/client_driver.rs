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
    time::Duration,
};

use bitwarden_threading::cancellation_token::CancellationToken;
use erased_serde::Serialize as ErasedSerialize;
use rand::RngExt;
use tokio::{
    sync::{broadcast, mpsc, oneshot},
    task::JoinHandle,
};

use super::{
    client_core::{CallId, ClientCore, CoreAction, CoreEvent, ReassemblyTimeout, TimerId},
    session_protocol::SessionProtocol,
};
use crate::{
    broadcast::{BroadcastGroup, EndpointSendResult},
    constants::CHANNEL_BUFFER_CAPACITY,
    endpoint::{Endpoint, Source},
    error::{AlreadyRunningError, BroadcastError, IpcErrorKind, SendError, SubscribeError},
    fragmentation::{
        FragmentationError, MAX_PAYLOAD_SIZE, REASSEMBLY_IDLE_TIMEOUT, REASSEMBLY_TIMEOUT,
    },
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

/// How long a session's timer runs, for example how long a send waits for a Noise handshake.
const SESSION_TIMEOUT: Duration = Duration::from_secs(1);

/// The IPC client on top of [`ClientCore`], with one session per peer of protocol `P`.
pub(crate) struct CoreIpcClient<Com, P: SessionProtocol> {
    inputs: mpsc::UnboundedSender<Input<P>>,
    communication: Arc<Com>,
    shared: Arc<Shared>,
    manual_timers: Option<ManualTimers<P::TimerTag>>,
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

enum Input<P: SessionProtocol> {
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
    Core(CoreEvent<P::TimerTag>),
    /// Runs a read-only function on the core, for tests.
    Inspect(Inspection<P>),
}

type Inspection<P> = Box<dyn FnOnce(&ClientCore<P>) + Send>;

/// The timers of the core.
enum Timers<T> {
    /// A timer task fires each timer after its timeout.
    Real,
    /// Timers wait until the test fires them, with [`CoreIpcClient::fire_timer`] or
    /// [`CoreIpcClient::fire_reassembly_timer`].
    Manual(ManualTimers<T>),
}

type ManualTimers<T> = Arc<Mutex<WaitingTimers<T>>>;

struct WaitingTimers<T> {
    /// The latest timer of each peer's session.
    sessions: HashMap<Endpoint, (TimerId, T)>,
    reassembly: Vec<TimerId>,
}

impl<Com, P: SessionProtocol> Clone for CoreIpcClient<Com, P> {
    fn clone(&self) -> Self {
        Self {
            inputs: self.inputs.clone(),
            communication: self.communication.clone(),
            shared: self.shared.clone(),
            manual_timers: self.manual_timers.clone(),
        }
    }
}

impl<Com, P> CoreIpcClient<Com, P>
where
    Com: CommunicationBackend,
    P: SessionProtocol + Send + 'static,
    P::WriteTag: Send,
    P::TimerTag: Send + 'static,
{
    /// Creates the client and starts its core task. Needs a running tokio runtime.
    pub(crate) fn new(communication: Com, new_session: fn() -> P) -> Self {
        Self::with_timers(communication, new_session, Timers::Real)
    }

    /// Like [`new`](Self::new), but a session's timer fires only when the test calls
    /// [`fire_timer`](Self::fire_timer).
    #[cfg(test)]
    pub(crate) fn with_manual_timers(communication: Com, new_session: fn() -> P) -> Self {
        Self::with_timers(
            communication,
            new_session,
            Timers::Manual(Arc::new(Mutex::new(WaitingTimers {
                sessions: HashMap::new(),
                reassembly: Vec::new(),
            }))),
        )
    }

    fn with_timers(
        communication: Com,
        new_session: fn() -> P,
        timers: Timers<P::TimerTag>,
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
            core: ClientCore::new(new_session, first_message_id),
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

    /// Fires the latest timer that the session of `peer` started. Returns `false` if there is
    /// none. Only for a client created with [`with_manual_timers`](Self::with_manual_timers).
    #[cfg(test)]
    pub(crate) fn fire_timer(&self, peer: &Endpoint) -> bool {
        let waiting = self.manual_timers.as_ref().expect("manual timers");
        let Some((timer, tag)) = waiting.lock().expect("not poisoned").sessions.remove(peer) else {
            return false;
        };
        self.input(Input::Core(CoreEvent::SessionTimerFired {
            peer: peer.clone(),
            timer,
            tag,
        }));
        true
    }

    /// Fires the reassembly timer `timer`. Returns `false` if it did not start or already fired.
    /// Only for a client created with [`with_manual_timers`](Self::with_manual_timers).
    #[cfg(test)]
    pub(crate) fn fire_reassembly_timer(&self, timer: TimerId) -> bool {
        let waiting = self.manual_timers.as_ref().expect("manual timers");
        let mut waiting = waiting.lock().expect("not poisoned");
        let Some(position) = waiting.reassembly.iter().position(|id| *id == timer) else {
            return false;
        };
        waiting.reassembly.remove(position);
        self.input(Input::Core(CoreEvent::ReassemblyTimerFired(timer)));
        true
    }

    /// Runs `inspect` on the core, after every input sent before it.
    #[cfg(test)]
    pub(crate) async fn inspect<R: Send + 'static>(
        &self,
        inspect: impl FnOnce(&ClientCore<P>) -> R + Send + 'static,
    ) -> R {
        let (result, result_receiver) = oneshot::channel();
        self.input(Input::Inspect(Box::new(move |core| {
            let _ = result.send(inspect(core));
        })));
        result_receiver.await.expect("the core task runs")
    }

    fn input(&self, input: Input<P>) {
        self.inputs
            .send(input)
            .unwrap_or_else(|_| panic!("the core task runs as long as the client exists"));
    }
}

#[async_trait::async_trait]
impl<Com, P> IpcClient for CoreIpcClient<Com, P>
where
    Com: CommunicationBackend,
    P: SessionProtocol + Send + 'static,
    P::WriteTag: Send,
    P::TimerTag: Send + 'static,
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
struct CoreTask<Com, P: SessionProtocol> {
    core: ClientCore<P>,
    communication: Arc<Com>,
    shared: Arc<Shared>,
    /// Weak, so that the task ends when the client is dropped. Receive, timer, and handler tasks
    /// upgrade it to report back.
    inputs: mpsc::WeakUnboundedSender<Input<P>>,
    /// The strong sender of the subscriptions' channel, while the client runs.
    incoming: Option<broadcast::Sender<IncomingMessage>>,
    receive_task: Option<JoinHandle<()>>,
    next_call: CallId,
    send_results: HashMap<CallId, oneshot::Sender<Result<(), SendError>>>,
    broadcast_results: HashMap<CallId, oneshot::Sender<Vec<EndpointSendResult>>>,
    timers: Timers<P::TimerTag>,
}

impl<Com, P> CoreTask<Com, P>
where
    Com: CommunicationBackend,
    P: SessionProtocol + Send + 'static,
    P::WriteTag: Send,
    P::TimerTag: Send + 'static,
{
    async fn run(mut self, mut inputs: mpsc::UnboundedReceiver<Input<P>>) {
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
    async fn event_for(&mut self, input: Input<P>) -> CoreEvent<P::TimerTag> {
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
    async fn apply(&mut self, event: CoreEvent<P::TimerTag>) {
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
    async fn perform(&mut self, action: CoreAction<P::TimerTag>) -> Option<CoreEvent<P::TimerTag>> {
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
            CoreAction::StartSessionTimer { peer, timer, tag } => {
                if let Timers::Manual(waiting) = &self.timers {
                    waiting
                        .lock()
                        .expect("not poisoned")
                        .sessions
                        .insert(peer, (timer, tag));
                    return None;
                }
                let inputs = self.inputs.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(SESSION_TIMEOUT).await;
                    if let Some(inputs) = inputs.upgrade() {
                        let _ = inputs.send(Input::Core(CoreEvent::SessionTimerFired {
                            peer,
                            timer,
                            tag,
                        }));
                    }
                });
            }
            CoreAction::StartReassemblyTimer { timer, timeout } => {
                if let Timers::Manual(waiting) = &self.timers {
                    waiting.lock().expect("not poisoned").reassembly.push(timer);
                    return None;
                }
                let after = match timeout {
                    ReassemblyTimeout::Total => REASSEMBLY_TIMEOUT,
                    ReassemblyTimeout::Idle => REASSEMBLY_IDLE_TIMEOUT,
                };
                let inputs = self.inputs.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    if let Some(inputs) = inputs.upgrade() {
                        let _ = inputs.send(Input::Core(CoreEvent::ReassemblyTimerFired(timer)));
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
async fn receive<R: CommunicationBackendReceiver, P: SessionProtocol>(
    receiver: R,
    inputs: mpsc::WeakUnboundedSender<Input<P>>,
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
async fn run_handler<P: SessionProtocol>(
    request: IncomingMessage,
    shared: Arc<Shared>,
    inputs: mpsc::WeakUnboundedSender<Input<P>>,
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
