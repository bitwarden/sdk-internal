//! One peer's Noise session as a pure, synchronous step function.
//!
//! [`step`] applies one [`Event`] to a [`PeerState`] and returns the [`Effect`]s for the shell to
//! perform. There are no locks, channels, timers, or futures inside: a pending handshake, the
//! sends that wait for it, and the transport frames that arrive during it are all data in the
//! state.
//!
//! ```text
//!   Idle ── Send ──► Initiating ── Finish verifies ─────────────────────────► Established
//!    ▲                 │  │ ── peer's Start, tie key lower than mine ──► Responding ──┘
//!    │                 │  └─ peer's Start, tie key higher: ignored         (Finish write Ok)
//!    ├── Start write fails ┘  (the timer fails the waiting sends; the handshake goes on)
//!    ├── Finish write fails, CryptoInvalidated, Finish, undecryptable ◄── Responding, Established
//!   Idle, Responding, or Established ── Start ──► Responding
//! ```

use std::collections::VecDeque;

use super::crypto::{DecryptError, SessionCrypto};

/// Identifies a local send request. The shell returns the send's result with the same id.
pub(crate) type SendId = u8;

/// Counts the sessions and handshakes of this peer. A timer or write result from an earlier
/// epoch is stale and has no effect.
pub(crate) type Epoch = u8;

/// A frame on the wire. Maps one to one to today's `Frame` (see `crypto::to_wire`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Frame<C: SessionCrypto> {
    HandshakeStart(C::Start),
    HandshakeFinish(C::Finish),
    Transport(C::Ciphertext),
    CryptoInvalidated,
}

/// What a backend write carried, so its result can be routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum WriteTag {
    /// The transport frame of a local send. Its result is the send's result.
    Send(SendId),
    /// This peer's HandshakeStart.
    Start(Epoch),
    /// This peer's HandshakeFinish as responder.
    Finish(Epoch),
    /// A CryptoInvalidated. Its result does not matter.
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SendError {
    /// No HandshakeFinish arrived before the handshake timer fired.
    Timeout,
    /// The backend write failed.
    WriteFailed,
    /// The session this send waited for was reset before the send was encrypted.
    Reset,
    /// The client stopped while the send waited.
    Stopped,
}

pub(crate) enum Event<C: SessionCrypto> {
    /// The app asks to send `plain` to the peer.
    Send { id: SendId, plain: C::Plain },
    /// A frame from the peer.
    Frame(Frame<C>),
    /// The handshake timer set with this epoch fired.
    TimerFired(Epoch),
    /// A backend write completed.
    WriteDone { tag: WriteTag, ok: bool },
    /// The client stops. Waiting sends fail. The session itself is kept: dropping a pending
    /// handshake would leave its Start in flight, and the peer's answer to it would cross keys.
    Stop,
}

/// Not `Debug` or `Eq`: derives can't bound `Frame<C>` through `C`'s associated types.
pub(crate) enum Effect<C: SessionCrypto> {
    /// Write the frame to the backend, in order, and report the result as
    /// [`Event::WriteDone`] with the same tag.
    Write {
        frame: Frame<C>,
        tag: WriteTag,
    },
    /// Deliver the payload to the app.
    Deliver(C::Plain),
    /// Return the result of a send to its caller.
    Return {
        id: SendId,
        result: Result<(), SendError>,
    },
    /// Arm the handshake timer. Replaces an armed one.
    SetTimer(Epoch),
    CancelTimer,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Session<C: SessionCrypto> {
    /// No keys and no handshake.
    Idle,
    /// This peer sent a HandshakeStart and waits for the HandshakeFinish.
    Initiating {
        initiator: C::Initiator,
        /// The Start this peer sent, for the collision tie-break.
        my_start: C::Start,
        /// Sends that wait for the keys, in order.
        pending: VecDeque<(SendId, C::Plain)>,
        /// Transport frames from the peer that arrived during the handshake, in order. They are
        /// tried with the new keys; a frame that does not decrypt is dropped.
        buffered: VecDeque<C::Ciphertext>,
    },
    /// This peer answered a HandshakeStart and has keys. The HandshakeFinish write has not
    /// completed, so sends wait: if the write fails, the peer never gets these keys.
    Responding {
        transport: C::Transport,
        pending: VecDeque<(SendId, C::Plain)>,
    },
    Established {
        transport: C::Transport,
    },
}

pub(crate) struct PeerState<C: SessionCrypto> {
    pub(crate) session: Session<C>,
    pub(crate) epoch: Epoch,
}

// Written by hand: a derive bounds only `C` and `C::X` fields, not `Session<C>`.
impl<C: SessionCrypto> Clone for PeerState<C>
where
    Session<C>: Clone,
{
    fn clone(&self) -> Self {
        Self {
            session: self.session.clone(),
            epoch: self.epoch,
        }
    }
}
impl<C: SessionCrypto> std::fmt::Debug for PeerState<C>
where
    Session<C>: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}@{}", self.session, self.epoch)
    }
}
impl<C: SessionCrypto> PartialEq for PeerState<C>
where
    Session<C>: PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.session == other.session && self.epoch == other.epoch
    }
}
impl<C: SessionCrypto> Eq for PeerState<C> where Session<C>: Eq {}
impl<C: SessionCrypto> std::hash::Hash for PeerState<C>
where
    Session<C>: std::hash::Hash,
{
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.session.hash(state);
        self.epoch.hash(state);
    }
}

impl<C: SessionCrypto> Default for PeerState<C> {
    fn default() -> Self {
        Self {
            session: Session::Idle,
            epoch: 0,
        }
    }
}

/// Applies `event` to `state` and returns what the shell must do, in order.
pub(crate) fn step<C: SessionCrypto>(
    crypto: &mut C,
    state: &mut PeerState<C>,
    event: Event<C>,
) -> Vec<Effect<C>> {
    let mut fx = Vec::new();
    let session = std::mem::replace(&mut state.session, Session::Idle);
    state.session = match event {
        Event::Send { id, plain } => on_send(crypto, state, session, id, plain, &mut fx),
        Event::Frame(frame) => on_frame(crypto, state, session, frame, &mut fx),
        // The timer bounds how long sends wait. It does not end the handshake: a Finish that
        // arrives later still establishes the session the peer already has.
        Event::TimerFired(epoch) => match session {
            Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            } if epoch == state.epoch => {
                fail_all(pending, SendError::Timeout, &mut fx);
                Session::Initiating {
                    initiator,
                    my_start,
                    pending: VecDeque::new(),
                    buffered,
                }
            }
            other => other,
        },
        Event::Stop => match session {
            Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            } => {
                fx.push(Effect::CancelTimer);
                fail_all(pending, SendError::Stopped, &mut fx);
                Session::Initiating {
                    initiator,
                    my_start,
                    pending: VecDeque::new(),
                    buffered,
                }
            }
            Session::Responding { transport, pending } => {
                fail_all(pending, SendError::Stopped, &mut fx);
                Session::Responding {
                    transport,
                    pending: VecDeque::new(),
                }
            }
            other => other,
        },
        Event::WriteDone { tag, ok } => on_write_done(crypto, state, session, tag, ok, &mut fx),
    };
    fx
}

fn on_send<C: SessionCrypto>(
    crypto: &mut C,
    state: &mut PeerState<C>,
    session: Session<C>,
    id: SendId,
    plain: C::Plain,
    fx: &mut Vec<Effect<C>>,
) -> Session<C> {
    match session {
        Session::Idle => {
            state.epoch += 1;
            let (initiator, start) = crypto.start_handshake();
            fx.push(Effect::Write {
                frame: Frame::HandshakeStart(start.clone()),
                tag: WriteTag::Start(state.epoch),
            });
            fx.push(Effect::SetTimer(state.epoch));
            Session::Initiating {
                initiator,
                my_start: start,
                pending: VecDeque::from([(id, plain)]),
                buffered: VecDeque::new(),
            }
        }
        Session::Initiating {
            initiator,
            my_start,
            mut pending,
            buffered,
        } => {
            // The timer fired for the earlier sends. Arm it again for this one.
            if pending.is_empty() {
                fx.push(Effect::SetTimer(state.epoch));
            }
            pending.push_back((id, plain));
            Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            }
        }
        Session::Responding {
            transport,
            mut pending,
        } => {
            pending.push_back((id, plain));
            Session::Responding { transport, pending }
        }
        Session::Established { mut transport } => {
            encrypt_and_write(crypto, &mut transport, id, plain, fx);
            Session::Established { transport }
        }
    }
}

fn on_frame<C: SessionCrypto>(
    crypto: &mut C,
    state: &mut PeerState<C>,
    session: Session<C>,
    frame: Frame<C>,
    fx: &mut Vec<Effect<C>>,
) -> Session<C> {
    match (session, frame) {
        // Collision. Both peers compare the two Starts the same way: the peer whose Start has
        // the higher tie key answers as responder, the other stays initiator and ignores it.
        (
            Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            },
            Frame::HandshakeStart(start),
        ) => {
            // Equal keys mean equal ephemeral keys, which does not happen. Both sides then keep
            // waiting and time out.
            if C::tie_key(&my_start) > C::tie_key(&start)
                && let Some(transport) = respond(crypto, state, &start, fx)
            {
                fx.push(Effect::CancelTimer);
                let mut transport = transport;
                deliver_buffered(crypto, &mut transport, buffered, fx);
                return Session::Responding { transport, pending };
            }
            Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            }
        }
        // The peer starts a new session. It replaces any session this peer has. Sends that wait
        // for an unconfirmed session wait for the new one.
        (session, Frame::HandshakeStart(start)) => {
            let Some(transport) = respond(crypto, state, &start, fx) else {
                // Malformed Start.
                return session;
            };
            let pending = match session {
                Session::Responding { pending, .. } => pending,
                _ => VecDeque::new(),
            };
            Session::Responding { transport, pending }
        }
        (
            Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            },
            Frame::HandshakeFinish(finish),
        ) => match crypto.finish(initiator, &finish) {
            Ok(mut transport) => {
                fx.push(Effect::CancelTimer);
                for (id, plain) in pending {
                    encrypt_and_write(crypto, &mut transport, id, plain, fx);
                }
                deliver_buffered(crypto, &mut transport, buffered, fx);
                Session::Established { transport }
            }
            // A Finish for an earlier handshake of this peer.
            Err(initiator) => Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            },
        },
        // A Finish this peer cannot read: the peer is Established with keys this peer does not
        // have. Both sides reset.
        (session, Frame::HandshakeFinish(_)) => {
            control(Frame::CryptoInvalidated, fx);
            reset(session, fx)
        }
        (Session::Idle, Frame::Transport(_)) => {
            control(Frame::CryptoInvalidated, fx);
            Session::Idle
        }
        (
            Session::Initiating {
                initiator,
                my_start,
                pending,
                mut buffered,
            },
            Frame::Transport(c),
        ) => {
            buffered.push_back(c);
            Session::Initiating {
                initiator,
                my_start,
                pending,
                buffered,
            }
        }
        (
            Session::Responding {
                mut transport,
                pending,
            },
            Frame::Transport(c),
        ) => match decrypt(crypto, &mut transport, &c, fx) {
            true => Session::Responding { transport, pending },
            false => reset(Session::Responding { transport, pending }, fx),
        },
        (Session::Established { mut transport }, Frame::Transport(c)) => {
            match decrypt(crypto, &mut transport, &c, fx) {
                true => Session::Established { transport },
                false => reset(Session::Established { transport }, fx),
            }
        }
        // Initiating: the Start in flight already replaces the peer's session.
        (session @ Session::Initiating { .. }, Frame::CryptoInvalidated) => session,
        (session, Frame::CryptoInvalidated) => reset(session, fx),
    }
}

fn on_write_done<C: SessionCrypto>(
    crypto: &mut C,
    state: &mut PeerState<C>,
    session: Session<C>,
    tag: WriteTag,
    ok: bool,
    fx: &mut Vec<Effect<C>>,
) -> Session<C> {
    match (tag, ok, session) {
        (WriteTag::Send(id), ok, session) => {
            let result = if ok {
                Ok(())
            } else {
                Err(SendError::WriteFailed)
            };
            fx.push(Effect::Return { id, result });
            session
        }
        // The peer never got the Start.
        (WriteTag::Start(e), false, Session::Initiating { pending, .. }) if e == state.epoch => {
            fx.push(Effect::CancelTimer);
            fail_all(pending, SendError::WriteFailed, fx);
            Session::Idle
        }
        // The peer has the keys (or will, in order), so the waiting sends go out.
        (
            WriteTag::Finish(e),
            true,
            Session::Responding {
                mut transport,
                pending,
            },
        ) if e == state.epoch => {
            for (id, plain) in pending {
                encrypt_and_write(crypto, &mut transport, id, plain, fx);
            }
            Session::Established { transport }
        }
        // The peer never got the keys.
        (WriteTag::Finish(e), false, Session::Responding { pending, .. }) if e == state.epoch => {
            fail_all(pending, SendError::WriteFailed, fx);
            Session::Idle
        }
        (_, _, session) => session,
    }
}

/// Answers a HandshakeStart: writes the Finish and returns the keys. `None` if the Start is
/// malformed.
fn respond<C: SessionCrypto>(
    crypto: &mut C,
    state: &mut PeerState<C>,
    start: &C::Start,
    fx: &mut Vec<Effect<C>>,
) -> Option<C::Transport> {
    let (transport, finish) = crypto.respond(start)?;
    state.epoch += 1;
    fx.push(Effect::Write {
        frame: Frame::HandshakeFinish(finish),
        tag: WriteTag::Finish(state.epoch),
    });
    Some(transport)
}

/// Drops the session. Sends that wait for it fail.
fn reset<C: SessionCrypto>(session: Session<C>, fx: &mut Vec<Effect<C>>) -> Session<C> {
    match session {
        Session::Initiating { pending, .. } | Session::Responding { pending, .. } => {
            fx.push(Effect::CancelTimer);
            fail_all(pending, SendError::Reset, fx);
        }
        Session::Idle | Session::Established { .. } => {}
    }
    Session::Idle
}

fn encrypt_and_write<C: SessionCrypto>(
    crypto: &mut C,
    transport: &mut C::Transport,
    id: SendId,
    plain: C::Plain,
    fx: &mut Vec<Effect<C>>,
) {
    let c = crypto.encrypt(transport, plain);
    fx.push(Effect::Write {
        frame: Frame::Transport(c),
        tag: WriteTag::Send(id),
    });
}

/// Decrypts and delivers. Returns `false` if the frame does not verify with these keys: the
/// caller resets and the peer is told with a CryptoInvalidated.
fn decrypt<C: SessionCrypto>(
    crypto: &mut C,
    transport: &mut C::Transport,
    c: &C::Ciphertext,
    fx: &mut Vec<Effect<C>>,
) -> bool {
    match crypto.decrypt(transport, c) {
        Ok(plain) => {
            fx.push(Effect::Deliver(plain));
            true
        }
        Err(DecryptError::Replay) => true,
        Err(DecryptError::Invalid) => {
            control(Frame::CryptoInvalidated, fx);
            false
        }
    }
}

/// Tries the frames that arrived during the handshake with the new keys. A frame from an
/// earlier session of the peer does not decrypt and is dropped, without a reset.
fn deliver_buffered<C: SessionCrypto>(
    crypto: &mut C,
    transport: &mut C::Transport,
    buffered: VecDeque<C::Ciphertext>,
    fx: &mut Vec<Effect<C>>,
) {
    for c in buffered {
        if let Ok(plain) = crypto.decrypt(transport, &c) {
            fx.push(Effect::Deliver(plain));
        }
    }
}

fn fail_all<C: SessionCrypto>(
    pending: VecDeque<(SendId, C::Plain)>,
    error: SendError,
    fx: &mut Vec<Effect<C>>,
) {
    for (id, _) in pending {
        fx.push(Effect::Return {
            id,
            result: Err(error),
        });
    }
}

fn control<C: SessionCrypto>(frame: Frame<C>, fx: &mut Vec<Effect<C>>) {
    fx.push(Effect::Write {
        frame,
        tag: WriteTag::Control,
    });
}
