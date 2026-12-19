//! A `stateright` model of two peers that talk through [`NoiseCryptoProvider`] with [`FakeCrypto`].
//!
//! The model checker starts from two idle peers and tries every [`Choice`] in every state it
//! reaches. In each state, it evaluates the rules of `tests/properties.rs`, listed in
//! [`TwoPeerModel::properties`].
//!
//! The world has:
//! - for each peer: its crypto provider, the writes that its backend has not completed, its
//!   handshake timer, and the sends and payloads of its app;
//! - for each direction: a network that keeps frames in order.
//!
//! The options of [`TwoPeerModel`] switch on timers and faults.

use std::collections::VecDeque;

use stateright::{Model, Property};

use super::{
    super::properties::{
        SendOutcome, delivered_in_send_order, keys_agree, no_one_sided_session, no_send_waits,
        succeeded_sends_are_delivered,
    },
    fake_crypto::{FakeCrypto, HandshakeId},
};
use crate::actor_spike::{
    crypto_provider::noise::{
        HandshakeNumber, NoiseAction, NoiseCryptoProvider, NoiseEvent, NoiseFrame,
        NoiseSessionState, WritePurpose,
    },
    traits::crypto_provider::{SendError, SendId},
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

type FakeFrame = NoiseFrame<FakeCrypto>;

/// One peer: its crypto provider, and what its peer task and its app hold.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ModelPeer {
    pub(crate) provider: NoiseCryptoProvider<FakeCrypto>,
    /// Writes that the crypto provider asked for and the backend has not completed, oldest first.
    pub(crate) pending_writes: VecDeque<(FakeFrame, WritePurpose)>,
    /// The handshake of the running handshake timer, if one runs.
    pub(crate) running_timer: Option<HandshakeNumber>,
    /// The result of each send that the app started, by send id. `None` while the send waits.
    pub(crate) send_results: Vec<Option<Result<(), SendError>>>,
    /// The payloads that the crypto provider delivered to the app, in order.
    pub(crate) delivered: Vec<u8>,
    /// The app stopped the client. Nothing runs on this peer any more.
    pub(crate) stopped: bool,
}

impl ModelPeer {
    fn new(peer_bit: u8) -> Self {
        Self {
            provider: NoiseCryptoProvider::new(FakeCrypto::new(peer_bit)),
            pending_writes: VecDeque::new(),
            running_timer: None,
            send_results: Vec::new(),
            delivered: Vec::new(),
            stopped: false,
        }
    }

    /// Passes `event` to the crypto provider and performs the actions it returns. Writes wait in
    /// `pending_writes` until a [`Choice`] completes them.
    fn handle(&mut self, event: NoiseEvent<FakeCrypto>) {
        for action in self.provider.handle(event) {
            match action {
                NoiseAction::Write { frame, purpose } => {
                    self.pending_writes.push_back((frame, purpose))
                }
                NoiseAction::Deliver(plaintext) => self.delivered.push(plaintext),
                NoiseAction::CompleteSend { id, result } => {
                    let slot = &mut self.send_results[id as usize];
                    assert!(slot.is_none(), "a send completed twice");
                    *slot = Some(result);
                }
                NoiseAction::StartHandshakeTimer(handshake) => self.running_timer = Some(handshake),
                NoiseAction::CancelHandshakeTimer => self.running_timer = None,
            }
        }
    }

    /// The id of the keys this peer holds, if it has keys.
    /// How each of the app's sends ended, in send order.
    pub(crate) fn outcomes(&self) -> Vec<SendOutcome> {
        self.send_results
            .iter()
            .map(|result| match result {
                None => SendOutcome::Waiting,
                Some(Ok(())) => SendOutcome::Succeeded,
                Some(Err(_)) => SendOutcome::Failed,
            })
            .collect()
    }

    pub(crate) fn key(&self) -> Option<HandshakeId> {
        match &self.provider.state {
            NoiseSessionState::Responding { transport, .. }
            | NoiseSessionState::Established { transport } => Some(transport.handshake),
            NoiseSessionState::Idle | NoiseSessionState::Initiating { .. } => None,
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

/// The names of the model's properties, for the tests that assert which ones fail.
pub(crate) const DELIVERED_IN_SEND_ORDER: &str = "delivered_in_send_order";
pub(crate) const OK_SENDS_ARE_DELIVERED: &str = "ok_sends_are_delivered_once_settled";
pub(crate) const KEYS_AGREE: &str = "keys_agree_once_settled";
pub(crate) const NO_ONE_SIDED_SESSION: &str = "no_one_sided_session_once_settled";
pub(crate) const NO_SEND_WAITS: &str = "no_send_waits_once_settled";
pub(crate) const BOTH_DELIVER_EVERYTHING: &str = "sometimes_both_deliver_everything";
pub(crate) const BOTH_INITIATING: &str = "sometimes_both_initiating";
pub(crate) const BOTH_HANDSHAKE_AND_DELIVER_EVERYTHING: &str =
    "sometimes_both_start_a_handshake_and_deliver_everything";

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
                model_peer.handle(NoiseEvent::Send {
                    id,
                    plaintext: payload(peer, id),
                });
            }
            Choice::WriteSucceeds(peer) => complete_write(&mut world, peer, true, true)?,
            Choice::WriteFails(peer) => complete_write(&mut world, peer, false, false)?,
            Choice::WriteFailsAfterSending(peer) => complete_write(&mut world, peer, true, false)?,
            Choice::Receives(peer) => {
                let frame = world.in_flight_to[peer].pop_front()?;
                world.peers[peer].handle(NoiseEvent::Received(frame));
            }
            Choice::TimerFires(peer) => {
                let handshake = world.peers[peer].running_timer.take()?;
                world.peers[peer].handle(NoiseEvent::HandshakeTimerFired(handshake));
            }
            Choice::NetworkLoses(peer) => {
                world.in_flight_to[peer].pop_front()?;
            }
            Choice::AppStops(peer) => {
                let model_peer = &mut world.peers[peer];
                // Cut writes never report a result, so the sends whose frame was cut keep waiting.
                model_peer.pending_writes.clear();
                model_peer.handle(NoiseEvent::Stop);
                model_peer.stopped = true;
                model_peer.running_timer = None;
            }
        }
        Some(world)
    }

    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::always(DELIVERED_IN_SEND_ORDER, |_, world: &World| {
                [A, B].iter().all(|&peer| {
                    delivered_in_send_order(&world.sent(other(peer)), &world.peers[peer].delivered)
                })
            }),
            Property::always(OK_SENDS_ARE_DELIVERED, |model: &Self, world: &World| {
                !model.is_settled(world)
                    || [A, B].iter().all(|&peer| {
                        succeeded_sends_are_delivered(
                            &world.sent(peer),
                            &world.peers[peer].outcomes(),
                            &world.peers[other(peer)].delivered,
                        )
                    })
            }),
            Property::always(KEYS_AGREE, |model: &Self, world: &World| {
                !model.is_settled(world) || keys_agree(world.peers[A].key(), world.peers[B].key())
            }),
            Property::always(NO_ONE_SIDED_SESSION, |model: &Self, world: &World| {
                !model.is_settled(world)
                    || no_one_sided_session(&world.peers[A].key(), &world.peers[B].key())
            }),
            Property::always(NO_SEND_WAITS, |model: &Self, world: &World| {
                !model.is_settled(world)
                    || world
                        .peers
                        .iter()
                        .all(|peer| no_send_waits(&peer.outcomes()))
            }),
            // The properties below check that the model reaches the interesting states at all.
            Property::sometimes(BOTH_DELIVER_EVERYTHING, both_deliver_everything),
            Property::sometimes(BOTH_INITIATING, both_initiating),
            Property::sometimes(
                BOTH_HANDSHAKE_AND_DELIVER_EVERYTHING,
                |model: &TwoPeerModel, world: &World| {
                    world
                        .peers
                        .iter()
                        .all(|peer| peer.provider.keys.handshakes_started > 0)
                        && both_deliver_everything(model, world)
                },
            ),
        ]
    }
}

impl World {
    /// The payloads that `peer`'s app sent, in send order.
    pub(crate) fn sent(&self, peer: PeerIndex) -> Vec<u8> {
        (0..self.peers[peer].send_results.len())
            .map(|id| payload(peer, id as SendId))
            .collect()
    }
}

/// Completes the oldest pending write of `peer`. `sent` puts the frame on the network; `ok` is
/// the result the backend reports. Returns `None` if no write is pending.
fn complete_write(world: &mut World, peer: PeerIndex, sent: bool, ok: bool) -> Option<()> {
    let (frame, purpose) = world.peers[peer].pending_writes.pop_front()?;
    if sent {
        world.in_flight_to[other(peer)].push_back(frame);
    }
    world.peers[peer].handle(NoiseEvent::WriteCompleted { purpose, ok });
    Some(())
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
        .all(|peer| matches!(peer.provider.state, NoiseSessionState::Initiating { .. }))
}

/// A one-line description of a world, for printed traces. `h0` is handshake id 0, and
/// `Data(11, h0)` is payload 11 encrypted with the keys of handshake 0.
pub(crate) fn describe(world: &World) -> String {
    fn frame(frame: &FakeFrame) -> String {
        match frame {
            NoiseFrame::HandshakeStart(id) => format!("Start(h{id})"),
            NoiseFrame::HandshakeFinish(id) => format!("Finish(h{id})"),
            NoiseFrame::Transport(ciphertext) => {
                format!("Data({}, h{})", ciphertext.plaintext, ciphertext.handshake)
            }
            NoiseFrame::CryptoInvalidated => "CryptoInvalidated".to_string(),
        }
    }
    fn payloads(sends: &VecDeque<(SendId, u8)>) -> Vec<u8> {
        sends.iter().map(|(_, plaintext)| *plaintext).collect()
    }
    let peer = |index: PeerIndex| {
        let model_peer = &world.peers[index];
        let state = match &model_peer.provider.state {
            NoiseSessionState::Idle => "Idle".to_string(),
            NoiseSessionState::Initiating {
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
            NoiseSessionState::Responding {
                transport,
                waiting_sends,
            } => format!(
                "Responding(h{}, waiting {:?})",
                transport.handshake,
                payloads(waiting_sends)
            ),
            NoiseSessionState::Established { transport } => {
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

/// Applies `choices` in order, from two idle peers, and prints the world after each one. Panics
/// if a choice is not possible in the state it meets.
pub(crate) fn replay_choices(model: &TwoPeerModel, choices: &[Choice]) -> World {
    let mut world = model.init_states().remove(0);
    for (number, &choice) in choices.iter().enumerate() {
        let mut possible = Vec::new();
        model.actions(&world, &mut possible);
        assert!(
            possible.contains(&choice),
            "choice {}: {choice:?} is not possible",
            number + 1
        );
        world = model.next_state(&world, choice).expect("next state");
        println!(
            "{:>2}. {:<20} {}",
            number + 1,
            format!("{choice:?}"),
            describe(&world)
        );
    }
    world
}
