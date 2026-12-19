//! A `stateright` model of two peers that talk through [`PeerSession`] with [`FakeCrypto`].
//!
//! The model checker starts from two idle peers and tries every [`Choice`] in every state it
//! reaches. In each state, it checks the properties in [`TwoPeerModel::properties`].
//!
//! The world has:
//! - for each peer: its session, the writes that its backend has not completed, its handshake
//!   timer, and the sends and payloads of its app;
//! - for each direction: a network that keeps frames in order.
//!
//! The options of [`TwoPeerModel`] switch on timers and faults.

use std::collections::VecDeque;

use stateright::{Model, Property};

use super::{
    super::{
        session::{Action, Event, Frame, HandshakeNumber, PeerSession, SessionState, WritePurpose},
        session_protocol::{SendError, SendId},
    },
    fake_crypto::{FakeCrypto, HandshakeId},
};

/// Index of a peer in [`World::peers`].
pub(crate) type PeerIndex = usize;
pub(crate) const A: PeerIndex = 0;
pub(crate) const B: PeerIndex = 1;

fn other(peer: PeerIndex) -> PeerIndex {
    1 - peer
}

/// The payload of `peer`'s send `id`. A sends 1, 2, 3, and B sends 11, 12, 13, so that a
/// delivered payload shows who sent it and in which order.
pub(crate) fn payload(peer: PeerIndex, id: SendId) -> u8 {
    (peer as u8) * 10 + id + 1
}

/// Whether `value` is the payload of one of `peer`'s first 10 sends. The two peers' payloads do
/// not overlap while each peer sends fewer than 10 times.
fn is_payload_of(peer: PeerIndex, value: u8) -> bool {
    (payload(peer, 0)..payload(peer, 10)).contains(&value)
}

type FakeFrame = Frame<FakeCrypto>;

/// One peer: its session, and what its peer task and its app hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ModelPeer {
    pub(crate) session: PeerSession<FakeCrypto>,
    /// Writes that the session asked for and the backend has not completed, oldest first.
    pub(crate) pending_writes: VecDeque<(FakeFrame, WritePurpose)>,
    /// The handshake of the running handshake timer, if one runs.
    pub(crate) running_timer: Option<HandshakeNumber>,
    /// The result of each send that the app started, by send id. `None` while the send waits.
    pub(crate) send_results: Vec<Option<Result<(), SendError>>>,
    /// The payloads that the session delivered to the app, in order.
    pub(crate) delivered: Vec<u8>,
    /// The app stopped the client. Nothing runs on this peer any more.
    pub(crate) stopped: bool,
}

impl ModelPeer {
    fn new(peer_bit: u8) -> Self {
        Self {
            session: PeerSession::new(FakeCrypto::new(peer_bit)),
            pending_writes: VecDeque::new(),
            running_timer: None,
            send_results: Vec::new(),
            delivered: Vec::new(),
            stopped: false,
        }
    }

    /// Passes `event` to the session and performs the actions it returns. Writes wait in
    /// `pending_writes` until a [`Choice`] completes them.
    fn handle(&mut self, event: Event<FakeCrypto>) {
        for action in self.session.handle(event) {
            match action {
                Action::Write { frame, purpose } => self.pending_writes.push_back((frame, purpose)),
                Action::Deliver(plaintext) => self.delivered.push(plaintext),
                Action::CompleteSend { id, result } => {
                    let slot = &mut self.send_results[id as usize];
                    assert!(slot.is_none(), "a send completed twice");
                    *slot = Some(result);
                }
                Action::StartHandshakeTimer(handshake) => self.running_timer = Some(handshake),
                Action::CancelHandshakeTimer => self.running_timer = None,
            }
        }
    }

    /// The id of the keys this peer holds, if it has keys.
    pub(crate) fn key(&self) -> Option<HandshakeId> {
        match &self.session.state {
            SessionState::Responding { transport, .. }
            | SessionState::Established { transport } => Some(transport.handshake),
            SessionState::Idle | SessionState::Initiating { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct World {
    pub(crate) peers: [ModelPeer; 2],
    /// `in_flight_to[p]` holds the frames on their way to peer `p`, oldest first.
    pub(crate) in_flight_to: [VecDeque<FakeFrame>; 2],
}

/// One thing that can happen next. The model checker tries each one that is possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Choice {
    /// The peer's app sends its next payload.
    AppSends(PeerIndex),
    /// The peer's backend completes the oldest pending write. The frame goes on the network.
    WriteSucceeds(PeerIndex),
    /// The peer's backend fails the oldest pending write. The frame does not go out.
    WriteFails(PeerIndex),
    /// The peer's backend puts the oldest pending write on the network but reports a failure.
    WriteFailsAfterSending(PeerIndex),
    /// The peer reads the oldest frame on its way to it.
    Receives(PeerIndex),
    /// The peer's handshake timer fires.
    TimerFires(PeerIndex),
    /// The network loses the oldest frame on its way to the peer.
    NetworkLoses(PeerIndex),
    /// The peer's app stops the client. The writes that have not completed are cut.
    AppStops(PeerIndex),
}

/// The options of the model. Each `bool` switches on one kind of [`Choice`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct TwoPeerModel {
    /// How many sends each peer's app makes.
    pub(crate) sends_per_peer: u8,
    /// Handshake timers can fire.
    pub(crate) timers: bool,
    /// Backend writes can fail.
    pub(crate) write_failures: bool,
    /// A write can report a failure although its frame went out. A backend must not do this; the
    /// option shows what breaks if one does.
    pub(crate) writes_fail_after_sending: bool,
    /// The network can lose frames.
    pub(crate) lossy_network: bool,
    /// An app can stop its client at any time.
    pub(crate) stops: bool,
}

/// Property names, for the tests that expect a property to fail.
pub(crate) const DELIVERED_IN_SEND_ORDER: &str = "delivered_in_send_order";
pub(crate) const OK_SENDS_ARE_DELIVERED: &str = "ok_sends_are_delivered_once_settled";
pub(crate) const KEYS_AGREE: &str = "keys_agree_once_settled";
pub(crate) const NO_ONE_SIDED_SESSION: &str = "no_one_sided_session_once_settled";
pub(crate) const NO_SEND_WAITS: &str = "no_send_waits_once_settled";

impl TwoPeerModel {
    /// Whether nothing more happens until an app sends again: no frame is in flight, no write
    /// waits for the backend, and no handshake timer can fire. A stopped peer runs nothing, so it
    /// counts as settled.
    pub(crate) fn is_settled(&self, world: &World) -> bool {
        [A, B].iter().all(|&peer| {
            let model_peer = &world.peers[peer];
            model_peer.stopped
                || (world.in_flight_to[peer].is_empty()
                    && model_peer.pending_writes.is_empty()
                    && (!self.timers || model_peer.running_timer.is_none()))
        })
    }
}

impl Model for TwoPeerModel {
    type State = World;
    type Action = Choice;

    fn init_states(&self) -> Vec<World> {
        vec![World {
            peers: [ModelPeer::new(0), ModelPeer::new(1)],
            in_flight_to: [VecDeque::new(), VecDeque::new()],
        }]
    }

    fn actions(&self, world: &World, choices: &mut Vec<Choice>) {
        for peer in [A, B] {
            let model_peer = &world.peers[peer];
            if model_peer.stopped {
                continue;
            }
            if self.stops {
                choices.push(Choice::AppStops(peer));
            }
            if model_peer.send_results.len() < self.sends_per_peer as usize {
                choices.push(Choice::AppSends(peer));
            }
            if !model_peer.pending_writes.is_empty() {
                choices.push(Choice::WriteSucceeds(peer));
                if self.write_failures {
                    choices.push(Choice::WriteFails(peer));
                }
                if self.writes_fail_after_sending {
                    choices.push(Choice::WriteFailsAfterSending(peer));
                }
            }
            if !world.in_flight_to[peer].is_empty() {
                choices.push(Choice::Receives(peer));
                if self.lossy_network {
                    choices.push(Choice::NetworkLoses(peer));
                }
            }
            if self.timers && model_peer.running_timer.is_some() {
                choices.push(Choice::TimerFires(peer));
            }
        }
    }

    fn next_state(&self, last: &World, choice: Choice) -> Option<World> {
        let mut world = last.clone();
        match choice {
            Choice::AppSends(peer) => {
                let model_peer = &mut world.peers[peer];
                let id = model_peer.send_results.len() as SendId;
                model_peer.send_results.push(None);
                model_peer.handle(Event::Send {
                    id,
                    plaintext: payload(peer, id),
                });
            }
            Choice::WriteSucceeds(peer) => complete_write(&mut world, peer, true, true)?,
            Choice::WriteFails(peer) => complete_write(&mut world, peer, false, false)?,
            Choice::WriteFailsAfterSending(peer) => complete_write(&mut world, peer, true, false)?,
            Choice::Receives(peer) => {
                let frame = world.in_flight_to[peer].pop_front()?;
                world.peers[peer].handle(Event::Received(frame));
            }
            Choice::TimerFires(peer) => {
                let handshake = world.peers[peer].running_timer.take()?;
                world.peers[peer].handle(Event::HandshakeTimerFired(handshake));
            }
            Choice::NetworkLoses(peer) => {
                world.in_flight_to[peer].pop_front()?;
            }
            Choice::AppStops(peer) => {
                let model_peer = &mut world.peers[peer];
                // Cut writes never report a result, so the sends whose frame was cut keep waiting.
                model_peer.pending_writes.clear();
                model_peer.handle(Event::Stop);
                model_peer.stopped = true;
                model_peer.running_timer = None;
            }
        }
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(DELIVERED_IN_SEND_ORDER, delivered_in_send_order),
            Property::always(OK_SENDS_ARE_DELIVERED, ok_sends_are_delivered_once_settled),
            Property::always(KEYS_AGREE, keys_agree_once_settled),
            Property::always(NO_ONE_SIDED_SESSION, no_one_sided_session_once_settled),
            Property::always(NO_SEND_WAITS, no_send_waits_once_settled),
            // The properties below check that the model reaches the interesting states at all.
            Property::sometimes("sometimes_both_deliver_everything", both_deliver_everything),
            Property::sometimes("sometimes_both_initiating", both_initiating),
            Property::sometimes(
                "sometimes_both_start_a_handshake_and_deliver_everything",
                |model: &TwoPeerModel, world: &World| {
                    world
                        .peers
                        .iter()
                        .all(|peer| peer.session.crypto.handshakes_started > 0)
                        && both_deliver_everything(model, world)
                },
            ),
        ]
    }
}

/// Completes the oldest pending write of `peer`. `sent` puts the frame on the network; `ok` is
/// the result the backend reports. Returns `None` if no write is pending.
fn complete_write(world: &mut World, peer: PeerIndex, sent: bool, ok: bool) -> Option<()> {
    let (frame, purpose) = world.peers[peer].pending_writes.pop_front()?;
    if sent {
        world.in_flight_to[other(peer)].push_back(frame);
    }
    world.peers[peer].handle(Event::WriteCompleted { purpose, ok });
    Some(())
}

/// Each peer delivers only the other peer's payloads, each at most once, in the order they were
/// sent. Some may be missing.
fn delivered_in_send_order(_: &TwoPeerModel, world: &World) -> bool {
    [A, B].iter().all(|&peer| {
        let delivered = &world.peers[peer].delivered;
        delivered
            .iter()
            .all(|&value| is_payload_of(other(peer), value))
            && delivered.windows(2).all(|pair| pair[0] < pair[1])
    })
}

/// Once settled, every send that completed with `Ok` was delivered to the other peer.
fn ok_sends_are_delivered_once_settled(model: &TwoPeerModel, world: &World) -> bool {
    !model.is_settled(world)
        || [A, B].iter().all(|&peer| {
            let receiver = &world.peers[other(peer)];
            world.peers[peer]
                .send_results
                .iter()
                .enumerate()
                .all(|(id, result)| {
                    *result != Some(Ok(()))
                        || receiver.delivered.contains(&payload(peer, id as SendId))
                })
        })
}

/// Once settled, if both peers have keys, they have the same keys.
fn keys_agree_once_settled(model: &TwoPeerModel, world: &World) -> bool {
    !model.is_settled(world)
        || match (world.peers[A].key(), world.peers[B].key()) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        }
}

/// Once settled, both peers have keys or neither has.
fn no_one_sided_session_once_settled(model: &TwoPeerModel, world: &World) -> bool {
    !model.is_settled(world) || world.peers[A].key().is_some() == world.peers[B].key().is_some()
}

/// Once settled, every send has completed: no send waits for a handshake that nothing can finish.
fn no_send_waits_once_settled(model: &TwoPeerModel, world: &World) -> bool {
    !model.is_settled(world)
        || world
            .peers
            .iter()
            .all(|peer| peer.send_results.iter().all(Option::is_some))
}

fn both_deliver_everything(model: &TwoPeerModel, world: &World) -> bool {
    world
        .peers
        .iter()
        .all(|peer| peer.delivered.len() == model.sends_per_peer as usize)
}

fn both_initiating(_: &TwoPeerModel, world: &World) -> bool {
    world
        .peers
        .iter()
        .all(|peer| matches!(peer.session.state, SessionState::Initiating { .. }))
}

/// A one-line description of a world, for printed traces. `h0` is handshake id 0, and
/// `Data(11, h0)` is payload 11 encrypted with the keys of handshake 0.
pub(crate) fn describe(world: &World) -> String {
    fn frame(frame: &FakeFrame) -> String {
        match frame {
            Frame::HandshakeStart(id) => format!("Start(h{id})"),
            Frame::HandshakeFinish(id) => format!("Finish(h{id})"),
            Frame::Transport(ciphertext) => {
                format!("Data({}, h{})", ciphertext.plaintext, ciphertext.handshake)
            }
            Frame::CryptoInvalidated => "CryptoInvalidated".to_string(),
        }
    }
    fn payloads(sends: &VecDeque<(SendId, u8)>) -> Vec<u8> {
        sends.iter().map(|(_, plaintext)| *plaintext).collect()
    }
    let peer = |index: PeerIndex| {
        let model_peer = &world.peers[index];
        let state = match &model_peer.session.state {
            SessionState::Idle => "Idle".to_string(),
            SessionState::Initiating {
                initiator,
                waiting_sends,
                buffered_frames,
                ..
            } => format!(
                "Initiating(h{initiator}, waiting {:?}, buffered {:?})",
                payloads(waiting_sends),
                buffered_frames
                    .iter()
                    .map(|ciphertext| ciphertext.plaintext)
                    .collect::<Vec<_>>()
            ),
            SessionState::Responding {
                transport,
                waiting_sends,
            } => format!(
                "Responding(h{}, waiting {:?})",
                transport.handshake,
                payloads(waiting_sends)
            ),
            SessionState::Established { transport } => {
                format!("Established(h{})", transport.handshake)
            }
        };
        let pending_writes: Vec<_> = model_peer
            .pending_writes
            .iter()
            .map(|(pending, _)| frame(pending))
            .collect();
        let results: Vec<_> = model_peer
            .send_results
            .iter()
            .map(|result| match result {
                None => "waiting".to_string(),
                Some(result) => format!("{result:?}"),
            })
            .collect();
        format!(
            "{} {state} writes {pending_writes:?} sends {results:?} delivered {:?}{}{}",
            ["A", "B"][index],
            model_peer.delivered,
            if model_peer.stopped { " stopped" } else { "" },
            if model_peer.running_timer.is_some() {
                " timer"
            } else {
                ""
            },
        )
    };
    let in_flight = |index: PeerIndex| {
        world.in_flight_to[index]
            .iter()
            .map(frame)
            .collect::<Vec<_>>()
    };
    format!(
        "{} | {} | to A {:?} | to B {:?}",
        peer(A),
        peer(B),
        in_flight(A),
        in_flight(B)
    )
}
