//! The crate's client test suites, run against [`CoreIpcClient`].
//!
//! `behavior_tests.rs` and `broadcast_tests.rs` take their client type from `super`. This module
//! includes both files and gives them an `IpcClientImpl` of the same shape that runs on the client
//! core: the crypto provider a test passes picks the session protocol, and the session repository
//! is not used.

use std::marker::PhantomData;

use bitwarden_threading::cancellation_token::CancellationToken;

use super::super::{
    client_driver::CoreIpcClient, noise_crypto::SnowCrypto, plaintext_session::PlaintextSession,
    session::PeerSession, session_protocol::SessionProtocol,
};
use crate::{
    BroadcastGroup, EndpointSendResult, IpcClient, IpcClientSubscription,
    NoEncryptionCryptoProvider, NoiseCryptoProvider, NoiseCryptoProviderState, OutgoingMessage,
    error::{AlreadyRunningError, BroadcastError, SendError, SubscribeError},
    rpc::exec::handler::ErasedRpcHandler,
    traits::{CommunicationBackend, SessionRepository},
};

/// Maps the crypto provider that a test passes to the session protocol of the client core.
pub(crate) trait ProviderUnderTest {
    /// The provider's session type. Only the type matters: it lets the tests' session
    /// repositories infer their type, as with `IpcClientImpl`.
    type Session;
    type Protocol: SessionProtocol<WriteTag: Send, TimerTag: Send + 'static> + Send + 'static;
    fn new_session() -> Self::Protocol;
}

impl ProviderUnderTest for NoEncryptionCryptoProvider {
    type Session = ();
    type Protocol = PlaintextSession;
    fn new_session() -> PlaintextSession {
        PlaintextSession
    }
}

impl ProviderUnderTest for NoiseCryptoProvider {
    type Session = NoiseCryptoProviderState;
    type Protocol = PeerSession<SnowCrypto>;
    fn new_session() -> PeerSession<SnowCrypto> {
        PeerSession::new(SnowCrypto)
    }
}

/// [`CoreIpcClient`] under the name and type parameters of the crate's `IpcClientImpl`.
pub(crate) struct IpcClientImpl<Crypto: ProviderUnderTest, Com, Ses> {
    client: CoreIpcClient<Com, Crypto::Protocol>,
    _unused: PhantomData<fn() -> Ses>,
}

impl<Crypto: ProviderUnderTest, Com, Ses> Clone for IpcClientImpl<Crypto, Com, Ses> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            _unused: PhantomData,
        }
    }
}

impl<Crypto, Com, Ses> IpcClientImpl<Crypto, Com, Ses>
where
    Crypto: ProviderUnderTest,
    Com: CommunicationBackend,
    Ses: SessionRepository<Crypto::Session>,
{
    pub(crate) fn new(_crypto: Crypto, communication: Com, _sessions: Ses) -> Self {
        Self {
            client: CoreIpcClient::new(communication, Crypto::new_session),
            _unused: PhantomData,
        }
    }
}

#[async_trait::async_trait]
impl<Crypto, Com, Ses> IpcClient for IpcClientImpl<Crypto, Com, Ses>
where
    Crypto: ProviderUnderTest,
    Com: CommunicationBackend,
    Ses: Send + Sync,
{
    async fn start(
        &self,
        cancellation_token: Option<CancellationToken>,
    ) -> Result<(), AlreadyRunningError> {
        self.client.start(cancellation_token).await
    }

    fn is_running(&self) -> bool {
        self.client.is_running()
    }

    async fn send(&self, message: OutgoingMessage) -> Result<(), SendError> {
        self.client.send(message).await
    }

    async fn broadcast(
        &self,
        group: BroadcastGroup,
        payload: Vec<u8>,
        topic: Option<String>,
    ) -> Result<Vec<EndpointSendResult>, BroadcastError> {
        self.client.broadcast(group, payload, topic).await
    }

    async fn subscribe(
        &self,
        topic: Option<String>,
    ) -> Result<IpcClientSubscription, SubscribeError> {
        self.client.subscribe(topic).await
    }

    async fn register_rpc_handler_erased(&self, name: &str, handler: Box<dyn ErasedRpcHandler>) {
        self.client.register_rpc_handler_erased(name, handler).await
    }
}

#[allow(
    clippy::duplicate_mod,
    reason = "the suite runs a second time, against the client core"
)]
#[path = "../../../../behavior_tests.rs"]
mod behavior_tests;
#[allow(
    clippy::duplicate_mod,
    reason = "the suite runs a second time, against the client core"
)]
#[path = "../../../../broadcast_tests.rs"]
mod broadcast_tests;
