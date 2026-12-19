//! Hand-picked orders of events, applied to the model of two clients with Noise providers with
//! fake keys.
//!
//! Each test lists the choices in order, with a comment on what each one does, and asserts what
//! the clients show at the end. The model prints the world after each choice.

use std::collections::VecDeque;

use super::harness::{
    fake_crypto::FakeCrypto,
    model::{A, B, Choice::*, ClientModel, ClientWorld, apply_choices, byte_sends},
};
use crate::actor_spike::crypto_provider::noise::{NoiseCryptoProvider, NoiseSessionState};

type World = ClientWorld<NoiseCryptoProvider<FakeCrypto>>;

/// Two one-byte sends per client, and handshake timers.
fn two_sends_each() -> ClientModel<NoiseCryptoProvider<FakeCrypto>> {
    ClientModel::noise([byte_sends(A, 2), byte_sends(B, 2)])
}

/// The payloads that `client` delivered, in order.
fn delivered(world: &World, client: usize) -> Vec<u8> {
    world.clients[client]
        .delivered
        .iter()
        .map(|message| message.payload[0])
        .collect()
}

/// The state of `client`'s Noise provider for the other client.
fn state(world: &World, client: usize) -> &NoiseSessionState<FakeCrypto> {
    &world.clients[client]
        .provider(1 - client)
        .expect("the client has a provider")
        .state
}

/// The responder can send a transport frame right after its HandshakeFinish. The initiator must
/// apply the HandshakeFinish before it reads the next frame, or it cannot decrypt the frame.
#[test]
fn frame_sent_right_after_finish_is_delivered() {
    let world = apply_choices(
        &two_sends_each(),
        &[
            ApiCall(A),        // A: Initiating(h0), Start(h0) waits to be written
            WriteCompletes(A), // Start(h0) on its way to B
            Receives(B),       // B: Responding(h0), Finish(h0) waits to be written
            ApiCall(B),        // B's payload 11 waits for the Finish write
            WriteCompletes(B), // Finish(h0) on its way to A; B: Established, Data(11) waits
            WriteCompletes(B), // Data(11) on its way to A; B's send returns Ok
            Receives(A),       // A: Finish verifies, Established(h0), Data(1) waits
            Receives(A),       // A delivers 11
            WriteCompletes(A), // Data(1) on its way to B
            Receives(B),       // B delivers 1
        ],
    );
    assert_eq!(delivered(&world, A), vec![11]);
    assert_eq!(delivered(&world, B), vec![1]);
    assert_eq!(world.clients[A].key(B), world.clients[B].key(A));
}

/// Both clients start a handshake at the same time. The tie-break picks one handshake, and no
/// CryptoInvalidated is sent.
#[test]
fn simultaneous_handshakes_settle_on_one_without_reset() {
    let world = apply_choices(
        &two_sends_each(),
        &[
            ApiCall(A),        // A: Initiating(h0)
            WriteCompletes(A), // Start(h0) on its way to B
            ApiCall(B),        // B: Initiating(h1)
            WriteCompletes(B), // Start(h1) on its way to A
            Receives(A),       // A reads Start(h1): its own h0 is lower, so A stays initiator
            Receives(B),       // B reads Start(h0): its own h1 is higher, so B answers; 11 waits
            WriteCompletes(B), // Finish(h0) on its way to A; B: Established, Data(11) waits
            WriteCompletes(B), // Data(11) on its way to A
            Receives(A),       // A: Finish verifies, Established(h0), Data(1) waits
            Receives(A),       // A delivers 11
            WriteCompletes(A), // Data(1) on its way to B
            Receives(B),       // B delivers 1
        ],
    );
    assert_eq!(delivered(&world, A), vec![11]);
    assert_eq!(delivered(&world, B), vec![1]);
    assert_eq!(world.clients[A].key(B), Some(0));
    assert_eq!(world.clients[B].key(A), Some(0));
}

/// The handshake timer fires while the peer's HandshakeFinish is in flight. The timer fails the
/// waiting send, but the late HandshakeFinish still establishes the session, so the peer's next
/// frame decrypts.
#[test]
fn handshake_timer_fails_waiting_sends_but_keeps_the_handshake() {
    let world = apply_choices(
        &two_sends_each(),
        &[
            ApiCall(A),             //
            WriteCompletes(A),      //
            Receives(B),            // B: Responding(h0)
            WriteCompletes(B),      // Finish(h0) on its way to A
            CryptoTimerFires(A, 0), // A's send returns Timeout; A stays Initiating(h0)
            ApiCall(B),             // B: Established, Data(11) waits
            WriteCompletes(B),      // Data(11) on its way to A; B's send returns Ok
            Receives(A),            // A: Finish verifies, Established(h0)
            Receives(A),            // A delivers 11
        ],
    );
    assert_eq!(delivered(&world, A), vec![11]);
    assert!(matches!(
        state(&world, A),
        NoiseSessionState::Established { .. }
    ));
}

/// The cost of keeping the handshake after the timer fires: if the HandshakeStart is lost, no
/// later send starts a new handshake. Every send times out until the peer starts one.
#[test]
fn lost_handshake_start_is_never_retried() {
    let model = ClientModel {
        lossy_network: true,
        ..two_sends_each()
    };
    let world = apply_choices(
        &model,
        &[
            ApiCall(A),             //
            WriteCompletes(A),      //
            NetworkLoses(B),        // Start(h0) is lost
            CryptoTimerFires(A, 0), // send 1: Timeout
            ApiCall(A),             // send 2 waits for the same handshake; no new Start
            CryptoTimerFires(A, 0), // send 2: Timeout
        ],
    );
    assert!(world.in_flight_to.iter().all(VecDeque::is_empty));
    assert!(world.clients[A].pending_writes.is_empty());
    assert!(matches!(
        state(&world, A),
        NoiseSessionState::Initiating { .. }
    ));
}
