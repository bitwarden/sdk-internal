//! [`IpcClientImpl`]: a stand-in for the crate's client of the same name and shape, which runs
//! on [`CoreIpcClient`]. The crate's current crypto provider that a test passes picks the spike's
//! crypto provider, and the session repository is not used.

use std::marker::PhantomData;

use bitwarden_threading::cancellation_token::CancellationToken;

use crate::{
    BroadcastGroup, EndpointSendResult, IpcClient, IpcClientSubscription,
    NoEncryptionCryptoProvider as CurrentNoEncryptionCryptoProvider,
    NoiseCryptoProvider as CurrentNoiseCryptoProvider, NoiseCryptoProviderState, OutgoingMessage,
    actor_spike::{
        client::driver::CoreIpcClient,
        crypto_provider::{
            no_encryption::NoEncryptionCryptoProvider,
            noise::{NoiseCryptoProvider, snow_crypto::SnowCrypto},
        },
        traits::crypto_provider::CryptoProvider,
    },
    error::{AlreadyRunningError, BroadcastError, SendError, SubscribeError},
    rpc::exec::handler::ErasedRpcHandler,
    traits::{CommunicationBackend, SessionRepository},
};

/// Maps the crate's current crypto provider that a test passes to the spike's crypto provider.
pub(crate) trait ProviderUnderTest {
    /// The provider's session type. Only the type matters: it lets the tests' session
    /// repositories infer their type, as with `IpcClientImpl`.
    type Session;
    type SpikeProvider: CryptoProvider<WriteTag: Send, Timer: Send + 'static> + Send + 'static;
    fn new_provider() -> Self::SpikeProvider;
}

impl ProviderUnderTest for CurrentNoEncryptionCryptoProvider {
    type Session = ();
    type SpikeProvider = NoEncryptionCryptoProvider;
    fn new_provider() -> NoEncryptionCryptoProvider {
        NoEncryptionCryptoProvider
    }
}

impl ProviderUnderTest for CurrentNoiseCryptoProvider {
    type Session = NoiseCryptoProviderState;
    type SpikeProvider = NoiseCryptoProvider<SnowCrypto>;
    fn new_provider() -> NoiseCryptoProvider<SnowCrypto> {
        NoiseCryptoProvider::new(SnowCrypto)
    }
}

/// [`CoreIpcClient`] under the name and type parameters of the crate's `IpcClientImpl`.
pub(crate) struct IpcClientImpl<CurrentCrypto: ProviderUnderTest, Com, Ses> {
    client: CoreIpcClient<Com, CurrentCrypto::SpikeProvider>,
    _unused: PhantomData<fn() -> Ses>,
}

impl<CurrentCrypto: ProviderUnderTest, Com, Ses> Clone for IpcClientImpl<CurrentCrypto, Com, Ses> {
    fn clone(&self) -> Self {
        Self {
            client: self.client.clone(),
            _unused: PhantomData,
        }
    }
}

impl<CurrentCrypto, Com, Ses> IpcClientImpl<CurrentCrypto, Com, Ses>
where
    CurrentCrypto: ProviderUnderTest,
    Com: CommunicationBackend,
    Ses: SessionRepository<CurrentCrypto::Session>,
{
    pub(crate) fn new(_crypto: CurrentCrypto, communication: Com, _sessions: Ses) -> Self {
        Self {
            client: CoreIpcClient::new(communication, CurrentCrypto::new_provider),
            _unused: PhantomData,
        }
    }
}

#[async_trait::async_trait]
impl<CurrentCrypto, Com, Ses> IpcClient for IpcClientImpl<CurrentCrypto, Com, Ses>
where
    CurrentCrypto: ProviderUnderTest,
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
