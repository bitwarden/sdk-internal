//! Specific orders of events, replayed through [`TwoPeerModel`] with the fake crypto.
//!
//! Each test lists the choices in order, with a comment on what each one does. The replay prints
//! the world after each choice.

use std::collections::VecDeque;

use stateright::Model;

use super::{
    super::session::SessionState,
    model::{
        A, B,
        Choice::{self, *},
        TwoPeerModel, World, describe,
    },
};

const WITH_TIMERS: TwoPeerModel = TwoPeerModel {
    sends_per_peer: 2,
    timers: true,
    write_failures: false,
    writes_fail_after_sending: false,
    lossy_network: false,
    stops: false,
};

/// Applies `choices` in order, from two idle peers. Panics if a choice is not possible in the
/// state it meets.
fn replay(model: &TwoPeerModel, choices: &[Choice]) -> World {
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

/// The responder can send a transport frame right after its HandshakeFinish. The initiator must
/// apply the HandshakeFinish before it reads the next frame, or it cannot decrypt the frame.
#[test]
fn frame_sent_right_after_finish_is_delivered() {
    let world = replay(
        &WITH_TIMERS,
        &[
            AppSends(A),      // A: Initiating(h0), Start(h0) waits to be written
            WriteSucceeds(A), // Start(h0) on its way to B
            Receives(B),      // B: Responding(h0), Finish(h0) waits to be written
            AppSends(B),      // B's payload 11 waits for the Finish write
            WriteSucceeds(B), // Finish(h0) on its way to A; B: Established, Data(11) waits
            WriteSucceeds(B), // Data(11) on its way to A; B's send returns Ok
            Receives(A),      // A: Finish verifies, Established(h0), Data(1) waits
            Receives(A),      // A delivers 11
            WriteSucceeds(A), // Data(1) on its way to B
            Receives(B),      // B delivers 1
        ],
    );
    assert_eq!(world.peers[A].delivered, vec![11]);
    assert_eq!(world.peers[B].delivered, vec![1]);
    assert_eq!(world.peers[A].key(), world.peers[B].key());
}

/// Both peers start a handshake at the same time. The tie-break picks one handshake, and no
/// CryptoInvalidated is sent.
#[test]
fn simultaneous_handshakes_settle_on_one_without_reset() {
    let world = replay(
        &WITH_TIMERS,
        &[
            AppSends(A),      // A: Initiating(h0)
            WriteSucceeds(A), // Start(h0) on its way to B
            AppSends(B),      // B: Initiating(h1)
            WriteSucceeds(B), // Start(h1) on its way to A
            Receives(A),      // A reads Start(h1): its own h0 is lower, so A stays initiator
            Receives(B),      // B reads Start(h0): its own h1 is higher, so B answers; 11 waits
            WriteSucceeds(B), // Finish(h0) on its way to A; B: Established, Data(11) waits
            WriteSucceeds(B), // Data(11) on its way to A
            Receives(A),      // A: Finish verifies, Established(h0), Data(1) waits
            Receives(A),      // A delivers 11
            WriteSucceeds(A), // Data(1) on its way to B
            Receives(B),      // B delivers 1
        ],
    );
    assert_eq!(world.peers[A].delivered, vec![11]);
    assert_eq!(world.peers[B].delivered, vec![1]);
    assert_eq!(world.peers[A].key(), Some(0));
    assert_eq!(world.peers[B].key(), Some(0));
}

/// The handshake timer fires while the peer's HandshakeFinish is in flight. The timer fails the
/// waiting send, but the late HandshakeFinish still establishes the session, so the peer's next
/// frame decrypts.
#[test]
fn handshake_timer_fails_waiting_sends_but_keeps_the_handshake() {
    let world = replay(
        &WITH_TIMERS,
        &[
            AppSends(A),      //
            WriteSucceeds(A), //
            Receives(B),      // B: Responding(h0)
            WriteSucceeds(B), // Finish(h0) on its way to A
            TimerFires(A),    // A's send returns Timeout; A stays Initiating(h0)
            AppSends(B),      // B: Established, Data(11) waits
            WriteSucceeds(B), // Data(11) on its way to A; B's send returns Ok
            Receives(A),      // A: Finish verifies, Established(h0)
            Receives(A),      // A delivers 11
        ],
    );
    assert_eq!(world.peers[A].delivered, vec![11]);
    assert!(matches!(
        world.peers[A].session.state,
        SessionState::Established { .. }
    ));
}

/// The cost of keeping the handshake after the timer fires: if the HandshakeStart is lost, no
/// later send starts a new handshake. Every send times out until the peer starts one.
#[test]
fn lost_handshake_start_is_never_retried() {
    let lossy = TwoPeerModel {
        lossy_network: true,
        ..WITH_TIMERS
    };
    let world = replay(
        &lossy,
        &[
            AppSends(A),      //
            WriteSucceeds(A), //
            NetworkLoses(B),  // Start(h0) is lost
            TimerFires(A),    // send 1: Timeout
            AppSends(A),      // send 2 waits for the same handshake; no new Start
            TimerFires(A),    // send 2: Timeout
        ],
    );
    assert!(world.in_flight_to.iter().all(VecDeque::is_empty));
    assert!(world.peers[A].pending_writes.is_empty());
    assert!(matches!(
        world.peers[A].session.state,
        SessionState::Initiating { .. }
    ));
}
