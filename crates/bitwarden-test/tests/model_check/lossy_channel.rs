//! A sender and a receiver on a channel that can drop frames, written with the harness macros.

use bitwarden_test::model_check::{Checker, Finite, Model, Outcome, rules};

/// The sender sends `messages` numbered messages in order. The channel keeps them in order, and
/// can drop the frame at its front.
#[derive(Clone)]
pub struct LossyChannel {
    pub messages: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChannelState {
    sent: u8,
    in_flight: Vec<u8>,
    delivered: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
pub enum ChannelChoice {
    Send,
    Deliver,
    Drop,
}

#[derive(Debug)]
pub struct ChannelProjection {
    messages: u8,
    sent: u8,
    in_flight: Vec<u8>,
    delivered: Vec<u8>,
}

impl Model for LossyChannel {
    type State = ChannelState;
    type Choice = ChannelChoice;
    type Projection = ChannelProjection;
    type ChoiceProjection = ();

    fn initial_states(&self) -> Vec<ChannelState> {
        vec![ChannelState {
            sent: 0,
            in_flight: Vec::new(),
            delivered: Vec::new(),
        }]
    }

    fn choices(&self, _state: &ChannelState) -> Vec<ChannelChoice> {
        ChannelChoice::all()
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

    fn project(&self, state: &ChannelState) -> ChannelProjection {
        ChannelProjection {
            messages: self.messages,
            sent: state.sent,
            in_flight: state.in_flight.clone(),
            delivered: state.delivered.clone(),
        }
    }

    fn project_choice(&self, _choice: &Self::Choice) {}

    fn describe(&self, choice: &ChannelChoice) -> String {
        match choice {
            ChannelChoice::Send => "the sender sends the next message",
            ChannelChoice::Deliver => "the channel delivers its first frame",
            ChannelChoice::Drop => "the channel drops its first frame",
        }
        .to_owned()
    }
}

rules! {
    pub LossyChannelRules for ChannelProjection;
    /// Every message that left the sender is in flight or delivered.
    always no_lost_message: |s| s.in_flight.len() + s.delivered.len() == usize::from(s.sent);
    /// The receiver gets messages in the order they were sent.
    always delivered_in_order: |s| s.delivered.windows(2).all(|pair| pair[0] < pair[1]);
    /// Every message can reach the receiver. Without this, `delivered_in_order` could hold only
    /// because nothing is delivered.
    sometimes all_delivered: |s| s.delivered.len() == usize::from(s.messages);
}

#[test]
fn a_dropped_frame_breaks_delivery_but_not_order() {
    let report = Checker::new(LossyChannel { messages: 2 })
        .rules(
            LossyChannelRules::all_rules().with_failing_exception(LossyChannelRules::NoLostMessage),
        )
        .run();

    // When s messages are sent and the first k of them left the channel (delivered or dropped),
    // there are 2^k states. 1 + (1 + 2) + (1 + 2 + 4) = 11.
    assert_eq!(report.states, 11);
    assert_eq!(report.depth, 4);
    report.assert_all_pass();
}

#[test]
fn the_shortest_path_to_a_lost_message_is_send_then_drop() {
    let report = Checker::new(LossyChannel { messages: 2 })
        .rules(LossyChannelRules::all_rules())
        .run();

    let Outcome::Fails(shortest) = &report
        .rule(LossyChannelRules::NoLostMessage)
        .expect("rule exists")
        .outcome
    else {
        panic!("no_lost_message should fail: {report}");
    };
    assert_eq!(
        shortest.path.choices().cloned().collect::<Vec<_>>(),
        vec![ChannelChoice::Send, ChannelChoice::Drop]
    );
    assert_eq!(
        shortest.path.to_string(),
        "1. the sender sends the next message\n2. the channel drops its first frame\n"
    );
}
