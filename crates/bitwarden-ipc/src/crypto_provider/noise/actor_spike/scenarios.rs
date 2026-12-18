//! The audit's counterexamples replayed as concrete event sequences against the model, and round
//! trips with the real snow crypto over today's wire `Frame` encoding.

use std::collections::VecDeque;

use stateright::Model;

use super::{
    crypto::{SnowCrypto, from_wire, to_wire},
    model::{A, Action, B, IpcModel, World, key, summary},
    step::{Effect, Event, PeerState, Session, step},
};
use crate::crypto_provider::noise::crypto_provider::Frame as WireFrame;

const BASE: IpcModel = IpcModel {
    sends: 2,
    timers: true,
    write_faults: false,
    ambiguous_writes: false,
    lossy: false,
    stops: false,
};

/// Replays `actions` from the initial state. Panics if an action is not enabled.
fn run(model: &IpcModel, actions: &[Action]) -> World {
    let mut w = model.init_states().remove(0);
    for (i, &a) in actions.iter().enumerate() {
        let mut enabled = Vec::new();
        model.actions(&w, &mut enabled);
        assert!(enabled.contains(&a), "step {}: {a:?} not enabled", i + 1);
        w = model.next_state(&w, a).expect("next state");
        println!("{:>2}. {:<16} {}", i + 1, format!("{a:?}"), summary(&w));
    }
    w
}

/// CE1: the peer sends right after its HandshakeFinish. Today the frame can land in the
/// initiator's handshake inbox and is lost. Here the Finish is applied in one step, so the next
/// frame meets `Established`.
#[test]
fn ce1_frame_after_finish_is_delivered() {
    use Action::*;
    let w = run(
        &BASE,
        &[
            Send(A),        // A: Initiating, Start(h0) queued for writing
            Write(A, true), // Start(h0) on the wire
            Receive(B),     // B: Responding(h0), Finish(h0) queued
            Send(B),        // B's payload 11 waits for the Finish write
            Write(B, true), // Finish(h0) on the wire; B: Established, T11 queued
            Write(B, true), // T11 on the wire; B's send returns Ok
            Receive(A),     // A: Finish verifies, Established(h0), T1 queued
            Receive(A),     // A delivers 11
            Write(A, true), // T1 on the wire
            Receive(B),     // B delivers 1
        ],
    );
    assert_eq!(w.peers[A].delivered, vec![11]);
    assert_eq!(w.peers[B].delivered, vec![1]);
    assert_eq!(key(&w, A), key(&w, B));
}

/// CE17: both peers start a handshake at once. Today both reset with CryptoInvalidated, and the
/// retry Start can be lost in the other side's handshake inbox. Here the tie-break picks one
/// initiator; no CryptoInvalidated is sent.
#[test]
fn ce17_collision_resolves_without_reset() {
    use Action::*;
    let w = run(
        &BASE,
        &[
            Send(A),        // A: Start(h0)
            Write(A, true), //
            Send(B),        // B: Start(h1)
            Write(B, true), //
            Receive(A),     // A gets Start(h1): 0 < 1, A stays initiator and ignores it
            Receive(B),     // B gets Start(h0): 1 > 0, B answers as responder, keeps 11 queued
            Write(B, true), // Finish(h0) out; B: Established, T11 queued
            Write(B, true), // T11 out
            Receive(A),     // A: Finish verifies, Established(h0), T1 queued
            Receive(A),     // A delivers 11
            Write(A, true), //
            Receive(B),     // B delivers 1
        ],
    );
    assert_eq!(w.peers[A].delivered, vec![11]);
    assert_eq!(w.peers[B].delivered, vec![1]);
    assert_eq!(key(&w, A), Some(0));
    assert_eq!(key(&w, B), Some(0));
}

/// CE8 (and CE5): the handshake timer fires while the peer's Finish is in flight. Today the
/// verified keys are dropped, and the peer's next frame is answered with CryptoInvalidated.
/// Here the timer fails only the waiting send; the late Finish still establishes the session.
#[test]
fn ce8_timer_does_not_cut_a_handshake() {
    use Action::*;
    let w = run(
        &BASE,
        &[
            Send(A),        //
            Write(A, true), //
            Receive(B),     // B: Responding(h0)
            Write(B, true), // Finish(h0) on the wire
            Fire(A),        // A's send returns Timeout; A stays Initiating(h0)
            Send(B),        // B: Established, T11 queued
            Write(B, true), // T11 on the wire, B's send returns Ok
            Receive(A),     // A: Finish verifies, Established(h0)
            Receive(A),     // A delivers 11
        ],
    );
    assert_eq!(w.peers[A].delivered, vec![11]);
    assert!(matches!(
        w.peers[A].state.session,
        Session::Established { .. }
    ));
}

/// The cost of keeping the handshake after the timer: if the Start is lost, no later send
/// starts a new one. Every send times out until the peer sends a Start.
#[test]
fn lost_start_is_never_retried() {
    use Action::*;
    let lossy = IpcModel {
        lossy: true,
        ..BASE
    };
    let w = run(
        &lossy,
        &[
            Send(A),        //
            Write(A, true), //
            Lose(B),        // Start(h0) lost
            Fire(A),        // send 1: Timeout
            Send(A),        // send 2 waits for the same handshake; no new Start
            Fire(A),        // send 2: Timeout
        ],
    );
    assert!(w.net.iter().all(VecDeque::is_empty));
    assert!(w.peers[A].outbox.is_empty());
    assert!(matches!(
        w.peers[A].state.session,
        Session::Initiating { .. }
    ));
}

// ------------------------------------------------------------------------------------------------
// Real crypto.

/// One peer with the real crypto. Writes complete at once; frames go through CBOR.
#[derive(Default)]
struct RealPeer {
    state: PeerState<SnowCrypto>,
    delivered: Vec<Vec<u8>>,
    returned: Vec<(u8, bool)>,
    wire_out: VecDeque<Vec<u8>>,
}

impl RealPeer {
    fn apply(&mut self, event: Event<SnowCrypto>) {
        let mut events = VecDeque::from([event]);
        while let Some(event) = events.pop_front() {
            for effect in step(&mut SnowCrypto, &mut self.state, event) {
                match effect {
                    Effect::Write { frame, tag } => {
                        self.wire_out.push_back(to_wire(frame).to_cbor());
                        events.push_back(Event::WriteDone { tag, ok: true });
                    }
                    Effect::Deliver(p) => self.delivered.push(p),
                    Effect::Return { id, result } => self.returned.push((id, result.is_ok())),
                    Effect::SetTimer(_) | Effect::CancelTimer => {}
                }
            }
        }
    }

    fn receive(&mut self, bytes: &[u8]) {
        let frame = WireFrame::from_cbor(bytes).expect("valid CBOR");
        self.apply(Event::Frame(from_wire(frame)));
    }
}

/// Moves every frame each peer wrote to the other, until nothing is in flight.
fn pump(a: &mut RealPeer, b: &mut RealPeer) {
    while !a.wire_out.is_empty() || !b.wire_out.is_empty() {
        while let Some(f) = a.wire_out.pop_front() {
            b.receive(&f);
        }
        while let Some(f) = b.wire_out.pop_front() {
            a.receive(&f);
        }
    }
}

#[test]
fn real_crypto_round_trip() {
    let (mut a, mut b) = (RealPeer::default(), RealPeer::default());
    a.apply(Event::Send {
        id: 0,
        plain: b"ping".to_vec(),
    });
    pump(&mut a, &mut b);
    b.apply(Event::Send {
        id: 0,
        plain: b"pong".to_vec(),
    });
    pump(&mut a, &mut b);
    assert_eq!(b.delivered, vec![b"ping".to_vec()]);
    assert_eq!(a.delivered, vec![b"pong".to_vec()]);
    assert_eq!(a.returned, vec![(0, true)]);
    assert_eq!(b.returned, vec![(0, true)]);
}

/// Both peers send before either got the other's Start. The tie-break on the real ephemeral keys
/// leaves one initiator and one responder.
#[test]
fn real_crypto_collision() {
    for _ in 0..20 {
        let (mut a, mut b) = (RealPeer::default(), RealPeer::default());
        a.apply(Event::Send {
            id: 0,
            plain: b"from a".to_vec(),
        });
        b.apply(Event::Send {
            id: 0,
            plain: b"from b".to_vec(),
        });
        pump(&mut a, &mut b);
        assert_eq!(b.delivered, vec![b"from a".to_vec()]);
        assert_eq!(a.delivered, vec![b"from b".to_vec()]);
        assert!(matches!(a.state.session, Session::Established { .. }));
        assert!(matches!(b.state.session, Session::Established { .. }));
    }
}

/// Wire compatibility: the step function as initiator against today's `NoiseCryptoProvider` as
/// responder, over the same CBOR frames.
#[tokio::test]
async fn interop_with_current_provider() {
    use std::{collections::HashMap, time::Duration};

    use crate::{
        crypto_provider::noise::crypto_provider::NoiseCryptoProvider,
        endpoint::{Endpoint, Source},
        message::{IncomingMessage, OutgoingMessage},
        traits::{
            CommunicationBackend, CryptoProvider, InMemorySessionRepository,
            TestCommunicationBackend,
        },
    };

    let backend = TestCommunicationBackend::new();
    let sessions = InMemorySessionRepository::new(HashMap::new());
    let provider = NoiseCryptoProvider::new();
    let receiver = backend.subscribe().await;
    let push = |bytes: Vec<u8>| {
        backend.push_incoming(IncomingMessage {
            payload: bytes,
            destination: Endpoint::DesktopMain,
            source: Source::DesktopMain,
            topic: None,
        })
    };

    let mut peer = RealPeer::default();
    peer.apply(Event::Send {
        id: 0,
        plain: b"hello old peer".to_vec(),
    });
    // The Start.
    push(peer.wire_out.pop_front().expect("start"));
    let _ = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await;
    // The old provider answered with a Finish.
    let finish = backend.outgoing().await.remove(0).payload;
    peer.receive(&finish);
    assert!(matches!(peer.state.session, Session::Established { .. }));

    // The queued payload, encrypted with the new keys.
    push(peer.wire_out.pop_front().expect("transport frame"));
    let message = tokio::time::timeout(
        Duration::from_millis(50),
        provider.receive(&receiver, &backend, &sessions),
    )
    .await
    .expect("delivered")
    .expect("decrypted");
    assert_eq!(message.payload, b"hello old peer");
    assert_eq!(peer.returned, vec![(0, true)]);

    // And back: the old provider encrypts, the step function decrypts.
    provider
        .send(
            &backend,
            &sessions,
            OutgoingMessage {
                payload: b"hello new peer".to_vec(),
                destination: Endpoint::DesktopMain,
                topic: None,
            },
        )
        .await
        .expect("old provider sends");
    let reply = backend.outgoing().await.remove(1).payload;
    peer.receive(&reply);
    assert_eq!(peer.delivered, vec![b"hello new peer".to_vec()]);
}
