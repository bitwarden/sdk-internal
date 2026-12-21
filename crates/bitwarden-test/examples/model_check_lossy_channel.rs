//! Checks a channel that can drop frames, and shows how to read a rule that fails.
//!
//! A sender sends two numbered messages in order. The channel keeps the frames in order, and it can
//! drop the frame at its front. So the rule `no_lost_message` fails, and the report shows a
//! shortest path to a lost message. The steps of the path use the text from `describe`.
//!
//! Run with:
//! `cargo run --example model_check_lossy_channel -p bitwarden-test --features model-check`
//!
//! The tests at the end run the same checks under `cargo test`.

#![allow(clippy::print_stdout)]

use bitwarden_test::model_check::{Checker, Finite, Model, Outcome, Report, Rule, rules};

fn main() {
    // The assertion in `check_channel` prints the report.
    let report = check_channel();
    let path = shortest_lost_message(&report);
    println!("A shortest path to a lost message:\n{path}");
}

// The component: a sender and a channel, written as a plain state machine.

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ChannelState {
    sent: u8,
    in_flight: Vec<u8>,
    delivered: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
enum ChannelChoice {
    Send,
    Deliver,
    Drop,
}

// The model: the sender sends `messages` messages, and the channel delivers or drops frames.

struct LossyChannel {
    messages: u8,
}

#[derive(Debug)]
struct ChannelSnapshot {
    messages: u8,
    sent: u8,
    in_flight: Vec<u8>,
    delivered: Vec<u8>,
}

impl Model for LossyChannel {
    type State = ChannelState;
    type Choice = ChannelChoice;
    type Snapshot = ChannelSnapshot;

    fn initial_states(&self) -> Vec<ChannelState> {
        vec![ChannelState {
            sent: 0,
            in_flight: Vec::new(),
            delivered: Vec::new(),
        }]
    }

    fn choices(&self, _state: &ChannelState, choices: &mut Vec<ChannelChoice>) {
        choices.extend(ChannelChoice::all());
    }

    fn apply(&self, state: &ChannelState, choice: &ChannelChoice) -> Option<ChannelState> {
        let mut next = state.clone();
        match choice {
            ChannelChoice::Send => {
                if next.sent == self.messages {
                    return None;
                }
                next.sent += 1;
                next.in_flight.push(next.sent);
            }
            ChannelChoice::Deliver => {
                let message = next.in_flight.first().copied()?;
                next.in_flight.remove(0);
                next.delivered.push(message);
            }
            ChannelChoice::Drop => {
                next.in_flight.first()?;
                next.in_flight.remove(0);
            }
        }
        Some(next)
    }

    fn snapshot(&self, state: &ChannelState) -> ChannelSnapshot {
        ChannelSnapshot {
            messages: self.messages,
            sent: state.sent,
            in_flight: state.in_flight.clone(),
            delivered: state.delivered.clone(),
        }
    }

    /// The text for each step of a path in the report.
    fn describe(&self, choice: &ChannelChoice) -> String {
        match choice {
            ChannelChoice::Send => "the sender sends the next message",
            ChannelChoice::Deliver => "the channel delivers its first frame",
            ChannelChoice::Drop => "the channel drops its first frame",
        }
        .to_owned()
    }
}

// The rules: one rule fails, because the channel can drop a frame.

fn channel_rules() -> Vec<Rule<ChannelSnapshot>> {
    rules! { for ChannelSnapshot;
        /// Every message that left the sender is in flight or delivered.
        always no_lost_message: |s| s.in_flight.len() + s.delivered.len() == usize::from(s.sent);
        /// The receiver gets messages in the order they were sent.
        always delivered_in_order: |s| s.delivered.windows(2).all(|pair| pair[0] < pair[1]);
        /// Every message can reach the receiver.
        sometimes all_delivered: |s| s.delivered.len() == usize::from(s.messages);
    }
}

// The check: the assertion names the rule that must fail. Every other `always` rule must hold.

fn check_channel() -> Report<LossyChannel> {
    let report = Checker::new(LossyChannel { messages: 2 })
        .rules(channel_rules())
        .run();
    report
        .assert()
        .fails(["no_lost_message"])
        .reaches(["all_delivered"])
        .others_hold();
    report
}

// Reading the report as data: the result of a failing rule contains its shortest path.

fn shortest_lost_message(report: &Report<LossyChannel>) -> String {
    let result = report.rule("no_lost_message").expect("the rule exists");
    let Outcome::Fails(example) = &result.outcome else {
        panic!("no_lost_message does not fail:\n{report}");
    };
    example.path.to_string()
}

#[test]
fn a_dropped_frame_loses_a_message_but_keeps_the_order() {
    check_channel();
}

#[test]
fn the_shortest_path_to_a_lost_message_is_send_then_drop() {
    let report = check_channel();
    assert_eq!(
        shortest_lost_message(&report),
        "1. the sender sends the next message\n2. the channel drops its first frame\n"
    );
}
