//! Per-peer Noise crypto: one session per peer.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use tokio::sync::Mutex as AsyncMutex;

use super::{
    crypto_provider::{Frame, NoiseCryptoProviderError},
    peer_session::{PeerSession, PeerSessionHandle},
};
use crate::{endpoint::Endpoint, message::OutgoingMessage, traits::CommunicationBackend};

/// One peer's session. See [`PeerSessionHandle`] for locking.
pub(super) struct PeerCryptoProvider {
    peer: Endpoint,
    session: AsyncMutex<PeerSession>,
    /// Held for one [`Self::send`], including its handshake. The lock is fair, so concurrent calls
    /// send in call order. A fragmented message makes one call per fragment, so other messages can
    /// go out between its fragments. The receive loop does not take this lock.
    send_lock: AsyncMutex<()>,
}

impl PeerCryptoProvider {
    fn new(peer: Endpoint) -> Self {
        Self {
            peer,
            session: AsyncMutex::default(),
            send_lock: AsyncMutex::default(),
        }
    }

    /// Encrypts and sends `message`, handshaking first if no session is established. Concurrent
    /// calls run one at a time, in call order.
    pub(super) async fn send<Com>(
        &self,
        communication: &Com,
        message: OutgoingMessage,
    ) -> Result<(), NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
    {
        let _send_guard = self.send_lock.lock().await;
        let session = self.handle();
        session
            .establish_connection_if_necessary(communication)
            .await?;
        session.send_transport_message(communication, message).await
    }

    /// Applies an incoming frame from the peer and sends its reply. Returns the payload to
    /// deliver.
    pub(super) async fn receive<Com>(
        &self,
        communication: &Com,
        frame: Frame,
    ) -> Result<Option<Vec<u8>>, NoiseCryptoProviderError>
    where
        Com: CommunicationBackend,
    {
        self.handle().receive(communication, frame).await
    }

    fn handle(&self) -> PeerSessionHandle<'_> {
        PeerSessionHandle::new(&self.session, &self.peer)
    }
}

/// Every peer's crypto provider. Clones share the same peers.
#[derive(Clone, Default)]
pub(super) struct PeerMap(Arc<Mutex<HashMap<Endpoint, Arc<PeerCryptoProvider>>>>);

impl PeerMap {
    /// Returns `peer`'s provider, creating it on first use.
    pub(super) fn get(&self, peer: &Endpoint) -> Arc<PeerCryptoProvider> {
        self.0
            .lock()
            .expect("Peer map lock should not be poisoned")
            .entry(peer.clone())
            .or_insert_with(|| Arc::new(PeerCryptoProvider::new(peer.clone())))
            .clone()
    }

    #[cfg(test)]
    fn all(&self) -> Vec<Arc<PeerCryptoProvider>> {
        self.0.lock().unwrap().values().cloned().collect()
    }
}

/// Test view of a provider's sessions, usable after the provider moves into a client. Panics if
/// a session is locked, so call it only while every task is idle.
#[cfg(test)]
pub(crate) struct SessionsProbe(pub(super) PeerMap);

#[cfg(test)]
impl SessionsProbe {
    /// Returns whether an established session with `peer` exists.
    pub(crate) fn has_session(&self, peer: &Endpoint) -> bool {
        self.peers().contains(peer)
    }

    /// Returns the peers with an established session.
    pub(crate) fn peers(&self) -> std::collections::HashSet<Endpoint> {
        self.0
            .all()
            .into_iter()
            .filter(|p| p.handle().is_established())
            .map(|p| p.peer.clone())
            .collect()
    }

    /// Wipes every session, as a process reload does.
    pub(crate) fn clear(&self) {
        for p in self.0.all() {
            p.handle().wipe();
        }
    }
}
