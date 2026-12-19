//! Runs the model checker over [`ClientModel`] in small configurations, with the plaintext
//! session and with the Noise session with fake keys.
//!
//! Each test explores every reachable state. It asserts which `always` properties fail, and which
//! `sometimes` properties the model reaches. For a failed property, it prints the shortest path.

use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

use stateright::{Checker, Expectation, Model, Property};

use super::{
    super::session::PeerSession,
    client_model::{
        ApiCall, ClientChoice, ClientModel, ClientWorld, ModelProtocol, SMALL_PAYLOAD_LIMIT,
        STOPPED_WRITES_NOTHING, SmallPlaintextSession,
    },
    fake_crypto::FakeCrypto,
};

/// Needs two fragments with [`SmallPlaintextSession`].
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

fn plaintext(scripts: [Vec<ApiCall>; 2]) -> ClientModel<SmallPlaintextSession> {
    ClientModel {
        new_session: [
            SmallPlaintextSession::default,
            SmallPlaintextSession::default,
        ],
        scripts,
        write_failures: false,
        lossy_network: false,
        session_timers: false,
    }
}

fn noise(scripts: [Vec<ApiCall>; 2]) -> ClientModel<PeerSession<FakeCrypto>> {
    ClientModel {
        new_session: [
            || PeerSession::new(FakeCrypto::new(0)),
            || PeerSession::new(FakeCrypto::new(1)),
        ],
        scripts,
        write_failures: false,
        lossy_network: false,
        session_timers: true,
    }
}

const FRAGMENT_REACHED: &str = "sometimes_a_fragmented_message_is_delivered";
const EXPIRY_REACHED: &str = "sometimes_an_incomplete_message_expires";
const RPC_REACHED: &str = "sometimes_an_rpc_response_is_delivered";

/// A large message, then a small one, with lost frames and failed writes.
#[test]
fn plaintext_fragments_hold_with_loss_and_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..plaintext([vec![send(large()), send(vec![1])], vec![send(vec![3])]])
    };
    check(model, &[], &[FRAGMENT_REACHED, EXPIRY_REACHED]);
}

/// Two large messages from one client, so their fragments meet in the receiver's buffer.
#[test]
fn plaintext_two_fragmented_messages_hold() {
    let model = ClientModel {
        lossy_network: true,
        ..plaintext([vec![send(large()), send(vec![7; 300])], vec![]])
    };
    check(model, &[], &[FRAGMENT_REACHED, EXPIRY_REACHED]);
}

#[test]
fn plaintext_broadcast_holds_with_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        ..plaintext([
            vec![ApiCall::Broadcast { payload: vec![4] }],
            vec![send(vec![3])],
        ])
    };
    check(model, &[], &[]);
}

#[test]
fn plaintext_rpc_holds_with_loss() {
    let model = ClientModel {
        lossy_network: true,
        ..plaintext([
            vec![ApiCall::Request { id: 0 }],
            vec![ApiCall::Request { id: 0 }],
        ])
    };
    check(model, &[], &[RPC_REACHED]);
}

/// A stopped client still sends what its app asks it to send, as `IpcClientImpl` does.
#[test]
fn plaintext_stopped_client_still_writes_app_sends() {
    let model = plaintext([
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
fn plaintext_all_calls_hold_with_loss_and_failed_writes() {
    let model = ClientModel {
        write_failures: true,
        lossy_network: true,
        ..plaintext([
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
fn plaintext_stopped_client_finishes_a_fragmented_send() {
    let model = plaintext([vec![send(large()), ApiCall::Stop], vec![]]);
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

/// Checks every reachable state of `model`. Asserts that exactly the `always` properties in
/// `expected_failures` fail, and that the `sometimes` properties in `expected_reached` are
/// reached.
fn check<P>(model: ClientModel<P>, expected_failures: &[&str], expected_reached: &[&str])
where
    P: ModelProtocol,
{
    let start = Instant::now();
    let checker = model.clone().checker().spawn_bfs().join();
    println!(
        "{} unique states, {} total, max depth {}, {:?}",
        checker.unique_state_count(),
        checker.state_count(),
        checker.max_depth(),
        start.elapsed()
    );
    let mut failures = Vec::new();
    let mut reached = Vec::new();
    for property in model.properties() {
        let found = checker.discovery(property.name).is_some();
        let is_always = matches!(property.expectation, Expectation::Always);
        println!(
            "  {}: {}",
            property.name,
            match (is_always, found) {
                (true, false) => "holds",
                (true, true) => "FAILS",
                (false, true) => "reached",
                (false, false) => "not reached",
            }
        );
        if !is_always {
            if found {
                reached.push(property.name);
            }
            continue;
        }
        if !found {
            continue;
        }
        failures.push(property.name);
        if let Property { condition, .. } = property
            && let Some(path) = shortest_violation(&model, condition)
        {
            println!("    shortest: {} steps", path.len());
            for (number, choice) in path.iter().enumerate() {
                println!("    {:>2}. {choice:?}", number + 1);
            }
        }
    }
    failures.sort();
    let mut expected: Vec<_> = expected_failures.to_vec();
    expected.sort();
    assert_eq!(failures, expected, "failing properties");
    for name in expected_reached {
        assert!(reached.contains(name), "{name} not reached");
    }
}

/// Searches breadth first for a shortest path to a state where `condition` is false.
fn shortest_violation<P>(
    model: &ClientModel<P>,
    condition: fn(&ClientModel<P>, &ClientWorld<P>) -> bool,
) -> Option<Vec<ClientChoice>>
where
    P: ModelProtocol,
{
    let initial = model.init_states().remove(0);
    let mut reached_from: HashMap<ClientWorld<P>, Option<(ClientChoice, ClientWorld<P>)>> =
        HashMap::new();
    reached_from.insert(initial.clone(), None);
    let mut queue = VecDeque::from([initial]);
    let mut choices = Vec::new();
    while let Some(world) = queue.pop_front() {
        if !condition(model, &world) {
            let mut path = Vec::new();
            let mut current = world;
            while let Some(Some((choice, previous))) = reached_from.get(&current).cloned() {
                path.push(choice);
                current = previous;
            }
            path.reverse();
            return Some(path);
        }
        model.actions(&world, &mut choices);
        for choice in choices.drain(..) {
            if let Some(next) = model.next_state(&world, choice)
                && !reached_from.contains_key(&next)
            {
                reached_from.insert(next.clone(), Some((choice, world.clone())));
                queue.push_back(next);
            }
        }
    }
    None
}
