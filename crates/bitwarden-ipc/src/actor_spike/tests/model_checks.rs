//! The model checker runs over the two-peer model and the two-client model, in small
//! configurations. Each test asserts which rules of `properties.rs` fail, and which interesting
//! states the model reaches.

use super::harness::{
    checker::check,
    client_model::{
        ApiCall, ClientModel, SMALL_PAYLOAD_LIMIT, STOPPED_WRITES_NOTHING,
        SmallNoEncryptionCryptoProvider,
    },
    fake_crypto::FakeCrypto,
    session_model::{
        BOTH_DELIVER_EVERYTHING, BOTH_HANDSHAKE_AND_DELIVER_EVERYTHING, BOTH_INITIATING,
        NO_ONE_SIDED_SESSION, NO_SEND_WAITS, OK_SENDS_ARE_DELIVERED, TwoPeerModel,
    },
};
use crate::actor_spike::crypto_provider::noise::NoiseCryptoProvider;

// Two peers, each with a Noise crypto provider with fake keys.

/// Checks `model`, asserts that exactly `expected_failures` fail, and that every interesting
/// state is reached.
fn check_session(model: TwoPeerModel, expected_failures: &[&str]) {
    println!("{model:?}");
    check(
        model,
        expected_failures,
        &[
            BOTH_DELIVER_EVERYTHING,
            BOTH_INITIATING,
            BOTH_HANDSHAKE_AND_DELIVER_EVERYTHING,
        ],
    );
}

/// Two sends per peer, no timers, no faults.
const NO_FAULTS: TwoPeerModel = TwoPeerModel {
    sends_per_peer: 2,
    timers: false,
    write_failures: false,
    writes_fail_after_sending: false,
    lossy_network: false,
    stops: false,
};

const WITH_TIMERS: TwoPeerModel = TwoPeerModel {
    timers: true,
    ..NO_FAULTS
};

#[test]
fn all_properties_hold_without_timers_or_faults() {
    check_session(NO_FAULTS, &[]);
}

#[test]
fn all_properties_hold_with_three_sends() {
    check_session(
        TwoPeerModel {
            sends_per_peer: 3,
            ..NO_FAULTS
        },
        &[],
    );
}

#[test]
fn all_properties_hold_with_handshake_timers() {
    check_session(WITH_TIMERS, &[]);
}

#[test]
fn all_properties_hold_with_timers_and_failed_writes() {
    check_session(
        TwoPeerModel {
            write_failures: true,
            ..WITH_TIMERS
        },
        &[],
    );
}

#[test]
fn all_properties_hold_with_timers_failed_writes_and_three_sends() {
    check_session(
        TwoPeerModel {
            sends_per_peer: 3,
            write_failures: true,
            ..WITH_TIMERS
        },
        &[],
    );
}

/// A backend that reports a failure for a frame that went out breaks the delivery guarantees:
/// the session acts as if the peer never got the frame. This is why a backend's writes must
/// either go out and succeed, or fail and not go out.
#[test]
fn writes_that_fail_after_sending_break_delivery_but_not_order() {
    check_session(
        TwoPeerModel {
            writes_fail_after_sending: true,
            ..WITH_TIMERS
        },
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION],
    );
}

/// A stopped client cuts its pending writes, so sends can stay waiting forever and a session can
/// be one-sided. The keys of the two peers still never disagree.
#[test]
fn stopped_clients_leave_sends_waiting_but_keys_agree() {
    check_session(
        TwoPeerModel {
            stops: true,
            ..WITH_TIMERS
        },
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION, NO_SEND_WAITS],
    );
}

/// There are no acknowledgements, so on a network that loses frames a send that returned `Ok`
/// says nothing about delivery. Delivered payloads still arrive in order.
#[test]
fn lossy_network_breaks_delivery_but_not_order() {
    check_session(
        TwoPeerModel {
            lossy_network: true,
            ..WITH_TIMERS
        },
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION],
    );
}

// Two clients, each with its client core and one crypto provider per peer.

/// Needs two fragments with [`SmallNoEncryptionCryptoProvider`].
fn large() -> Vec<u8> {
    vec![2; SMALL_PAYLOAD_LIMIT + 1]
}

fn send(payload: Vec<u8>) -> ApiCall {
    ApiCall::Send {
        payload,
        topic: Some("topic".to_owned()),
    }
}

/// The fake crypto carries one byte and no topic.
fn send_byte(byte: u8) -> ApiCall {
    ApiCall::Send {
        payload: vec![byte],
        topic: None,
    }
}

fn no_encryption(scripts: [Vec<ApiCall>; 2]) -> ClientModel<SmallNoEncryptionCryptoProvider> {
    ClientModel {
        new_provider: [
            SmallNoEncryptionCryptoProvider::default,
            SmallNoEncryptionCryptoProvider::default,
        ],
        scripts,
        write_failures: false,
        lossy_network: false,
        crypto_timers: false,
    }
}

fn noise(scripts: [Vec<ApiCall>; 2]) -> ClientModel<NoiseCryptoProvider<FakeCrypto>> {
    ClientModel {
        new_provider: [
            || NoiseCryptoProvider::new(FakeCrypto::new(0)),
            || NoiseCryptoProvider::new(FakeCrypto::new(1)),
        ],
        scripts,
        write_failures: false,
        lossy_network: false,
        crypto_timers: true,
    }
}

const FRAGMENT_REACHED: &str = "sometimes_a_fragmented_message_is_delivered";
const EXPIRY_REACHED: &str = "sometimes_an_incomplete_message_expires";
const RPC_REACHED: &str = "sometimes_an_rpc_response_is_delivered";

/// A large message, then a small one, with lost frames and failed writes.
#[test]
fn no_encryption_fragments_hold_with_loss_and_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..no_encryption([vec![send(large()), send(vec![1])], vec![send(vec![3])]])
    };
    check(model, &[], &[FRAGMENT_REACHED, EXPIRY_REACHED]);
}

/// Two large messages from one client, so their fragments meet in the receiver's buffer.
#[test]
fn no_encryption_two_fragmented_messages_hold() {
    let model = ClientModel {
        lossy_network: true,
        ..no_encryption([vec![send(large()), send(vec![7; 300])], vec![]])
    };
    check(model, &[], &[FRAGMENT_REACHED, EXPIRY_REACHED]);
}

#[test]
fn no_encryption_broadcast_holds_with_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        ..no_encryption([
            vec![ApiCall::Broadcast { payload: vec![4] }],
            vec![send(vec![3])],
        ])
    };
    check(model, &[], &[]);
}

#[test]
fn no_encryption_rpc_holds_with_loss() {
    let model = ClientModel {
        lossy_network: true,
        ..no_encryption([
            vec![ApiCall::Request { id: 0 }],
            vec![ApiCall::Request { id: 0 }],
        ])
    };
    check(model, &[], &[RPC_REACHED]);
}

/// A stopped client still sends what its app asks it to send, as `IpcClientImpl` does.
#[test]
fn no_encryption_stopped_client_still_writes_app_sends() {
    let model = no_encryption([
        vec![send(vec![1]), ApiCall::Stop, send(vec![5]), ApiCall::Start],
        vec![send(vec![3])],
    ]);
    check(model, &[STOPPED_WRITES_NOTHING], &[]);
}

#[test]
fn noise_sends_hold_with_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        ..noise([vec![send_byte(1)], vec![send_byte(11)]])
    };
    check(model, &[], &[]);
}

#[test]
fn noise_broadcast_holds() {
    let model = noise([
        vec![ApiCall::Broadcast { payload: vec![4] }],
        vec![send_byte(11)],
    ]);
    check(model, &[], &[]);
}

#[test]
fn noise_stopped_client_still_writes_app_sends() {
    let model = noise([
        vec![send_byte(1), ApiCall::Stop, send_byte(2), ApiCall::Start],
        vec![send_byte(11)],
    ]);
    check(model, &[STOPPED_WRITES_NOTHING], &[]);
}

/// Every kind of call, and lost frames and failed writes.
#[test]
fn no_encryption_all_calls_hold_with_loss_and_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..no_encryption([
            vec![
                send(large()),
                ApiCall::Request { id: 0 },
                ApiCall::Broadcast { payload: vec![4] },
            ],
            vec![send(vec![3])],
        ])
    };
    check(model, &[], &[FRAGMENT_REACHED, EXPIRY_REACHED, RPC_REACHED]);
}

/// A call that is in progress when the client stops keeps going: the client writes the
/// remaining fragments after the stop, as `IpcClientImpl` does.
#[test]
fn no_encryption_stopped_client_finishes_a_fragmented_send() {
    let model = no_encryption([vec![send(large()), ApiCall::Stop], vec![]]);
    check(model, &[STOPPED_WRITES_NOTHING], &[]);
}

/// Two sends from one client and one from the other, with lost frames, failed writes, and
/// handshake timers.
#[test]
fn noise_sends_hold_with_loss_failed_writes_and_timers() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..noise([vec![send_byte(1), send_byte(2)], vec![send_byte(11)]])
    };
    check(model, &[], &[]);
}
