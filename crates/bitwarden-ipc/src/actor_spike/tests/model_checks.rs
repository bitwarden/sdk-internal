//! The model checker runs over the model of two clients, in small configurations. Each test
//! asserts which rules of `properties.rs` fail, and which interesting states the model reaches.

use super::harness::{
    checker::check,
    fake_crypto::FakeCrypto,
    model::{
        A, ApiCall, B, BOTH_DELIVER_EVERYTHING, BOTH_HANDSHAKE_AND_DELIVER, BOTH_INITIATING,
        COMPLETES_ONCE_SETTLED, ClientModel, DELIVERED_IN_SEND_ORDER, EXPIRY_REACHED,
        FRAGMENT_REACHED, NO_ONE_SIDED_SESSION, NO_SEND_WAITS, OK_SENDS_ARE_DELIVERED, RPC_REACHED,
        SMALL_PAYLOAD_LIMIT, STOPPED_WRITES_NOTHING, byte_sends,
    },
};
use crate::actor_spike::crypto_provider::noise::NoiseCryptoProvider;

// Sessions only: two clients with Noise providers with fake keys, and only one-byte sends.

/// `count` one-byte sends per client.
fn noise_sends(count: u8) -> ClientModel<NoiseCryptoProvider<FakeCrypto>> {
    ClientModel::noise([byte_sends(A, count), byte_sends(B, count)])
}

const SESSION_REACHED: &[&str] = &[
    BOTH_DELIVER_EVERYTHING,
    BOTH_INITIATING,
    BOTH_HANDSHAKE_AND_DELIVER,
];

#[test]
fn sessions_hold_without_timers_or_faults() {
    let model = ClientModel {
        crypto_timers: false,
        ..noise_sends(2)
    };
    check(model, &[], SESSION_REACHED);
}

#[test]
fn sessions_hold_with_three_sends() {
    let model = ClientModel {
        crypto_timers: false,
        ..noise_sends(3)
    };
    check(model, &[], SESSION_REACHED);
}

#[test]
fn sessions_hold_with_handshake_timers() {
    check(noise_sends(2), &[], SESSION_REACHED);
}

#[test]
fn sessions_hold_with_timers_and_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        ..noise_sends(2)
    };
    check(model, &[], SESSION_REACHED);
}

#[test]
fn sessions_hold_with_timers_failed_writes_and_three_sends() {
    let model = ClientModel {
        write_failures: true,
        ..noise_sends(3)
    };
    check(model, &[], SESSION_REACHED);
}

/// A backend that reports a failure for a frame that went out breaks the delivery guarantees:
/// the provider acts as if the peer never got the frame. This is why a backend's writes must
/// either go out and succeed, or fail and not go out.
#[test]
fn writes_that_fail_after_sending_break_delivery_but_not_order() {
    // Two sends from A and one from B. Two sends each give the same result in about four
    // million states.
    let model = ClientModel {
        writes_fail_after_sending: true,
        ..ClientModel::noise([byte_sends(A, 2), byte_sends(B, 1)])
    };
    check(
        model,
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION],
        SESSION_REACHED,
    );
}

/// A client that halts cuts its pending writes, so sends can wait forever, their calls never
/// complete, and a session can be one-sided. The keys of the two clients still never disagree.
#[test]
fn halted_clients_leave_sends_waiting_but_keys_agree() {
    let model = ClientModel {
        halts: true,
        ..noise_sends(2)
    };
    check(
        model,
        &[
            OK_SENDS_ARE_DELIVERED,
            NO_ONE_SIDED_SESSION,
            NO_SEND_WAITS,
            COMPLETES_ONCE_SETTLED,
        ],
        SESSION_REACHED,
    );
}

/// There are no acknowledgements, so on a network that loses frames a send that returned `Ok`
/// says nothing about delivery. Delivered messages still arrive in order.
#[test]
fn lossy_network_breaks_delivery_but_not_order() {
    let model = ClientModel {
        lossy_network: true,
        ..noise_sends(2)
    };
    check(
        model,
        &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION],
        SESSION_REACHED,
    );
}

// Every kind of API call.
//
// The model lets a reassembly timer fire at any point, so a fragmented message can expire while
// its last fragment is on its way, after its send returned `Ok`. That breaks
// `succeeded_sends_are_delivered` wherever a message has fragments.

/// Needs two fragments with the payload limit of the model's no-encryption provider.
fn large() -> Vec<u8> {
    vec![2; SMALL_PAYLOAD_LIMIT + 1]
}

fn send(payload: Vec<u8>) -> ApiCall {
    ApiCall::Send {
        payload,
        topic: Some("topic".to_owned()),
    }
}

/// A large message, then a small one, with lost frames and failed writes.
///
/// The small message can arrive before the large one: the core sends each fragment once the
/// previous write completed, so the small message's write can go between two fragments. The
/// driver writes one message at a time, so the real client keeps the order; the core alone does
/// not.
#[test]
fn no_encryption_fragments_with_loss_and_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..ClientModel::no_encryption([vec![send(large()), send(vec![1])], vec![send(vec![3])]])
    };
    check(
        model,
        &[DELIVERED_IN_SEND_ORDER, OK_SENDS_ARE_DELIVERED],
        &[FRAGMENT_REACHED, EXPIRY_REACHED],
    );
}

/// Two large messages from one client, so their fragments meet in the receiver's buffer.
#[test]
fn no_encryption_two_fragmented_messages() {
    let model = ClientModel {
        lossy_network: true,
        ..ClientModel::no_encryption([vec![send(large()), send(vec![7; 300])], vec![]])
    };
    check(
        model,
        &[OK_SENDS_ARE_DELIVERED],
        &[FRAGMENT_REACHED, EXPIRY_REACHED],
    );
}

#[test]
fn no_encryption_broadcast_holds_with_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        ..ClientModel::no_encryption([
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
        ..ClientModel::no_encryption([
            vec![ApiCall::Request { id: 0 }],
            vec![ApiCall::Request { id: 0 }],
        ])
    };
    check(model, &[], &[RPC_REACHED]);
}

/// A stopped client still sends what its app asks it to send, as `IpcClientImpl` does. It drops
/// what it receives, so the other client's send can return `Ok` for a message that is never
/// delivered.
#[test]
fn no_encryption_stopped_client_still_writes_app_sends() {
    let model = ClientModel::no_encryption([
        vec![send(vec![1]), ApiCall::Stop, send(vec![5]), ApiCall::Start],
        vec![send(vec![3])],
    ]);
    check(
        model,
        &[STOPPED_WRITES_NOTHING, OK_SENDS_ARE_DELIVERED],
        &[],
    );
}

/// Every kind of call, and lost frames and failed writes.
#[test]
fn no_encryption_all_calls_with_loss_and_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..ClientModel::no_encryption([
            vec![
                send(large()),
                ApiCall::Request { id: 0 },
                ApiCall::Broadcast { payload: vec![4] },
            ],
            vec![send(vec![3])],
        ])
    };
    check(
        model,
        &[OK_SENDS_ARE_DELIVERED],
        &[FRAGMENT_REACHED, EXPIRY_REACHED, RPC_REACHED],
    );
}

/// A call that is in progress when the client stops keeps going: the client writes the
/// remaining fragments after the stop, as `IpcClientImpl` does.
#[test]
fn no_encryption_stopped_client_finishes_a_fragmented_send() {
    let model = ClientModel::no_encryption([vec![send(large()), ApiCall::Stop], vec![]]);
    check(
        model,
        &[STOPPED_WRITES_NOTHING, OK_SENDS_ARE_DELIVERED],
        &[],
    );
}

#[test]
fn noise_sends_hold_with_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        ..ClientModel::noise([byte_sends(A, 1), byte_sends(B, 1)])
    };
    check(model, &[], &[]);
}

#[test]
fn noise_broadcast_holds() {
    let model = ClientModel::noise([
        vec![ApiCall::Broadcast { payload: vec![4] }],
        byte_sends(B, 1),
    ]);
    check(model, &[], &[]);
}

/// As without encryption, and a stopped client drops the frames it receives, so a session can
/// also be one-sided.
#[test]
fn noise_stopped_client_still_writes_app_sends() {
    let mut script_a = byte_sends(A, 2);
    script_a.insert(1, ApiCall::Stop);
    script_a.push(ApiCall::Start);
    let model = ClientModel::noise([script_a, byte_sends(B, 1)]);
    check(
        model,
        &[
            STOPPED_WRITES_NOTHING,
            OK_SENDS_ARE_DELIVERED,
            NO_ONE_SIDED_SESSION,
        ],
        &[],
    );
}

/// Two sends from one client and one from the other, with lost frames, failed writes, and
/// handshake timers. As in `lossy_network_breaks_delivery_but_not_order`, a lost frame breaks
/// the delivery rules.
#[test]
fn noise_sends_with_loss_failed_writes_and_timers() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..ClientModel::noise([byte_sends(A, 2), byte_sends(B, 1)])
    };
    check(model, &[OK_SENDS_ARE_DELIVERED, NO_ONE_SIDED_SESSION], &[]);
}
