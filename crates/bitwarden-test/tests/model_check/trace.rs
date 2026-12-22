//! Paths exported as JSON traces.

use bitwarden_test::model_check::Checker;
use serde_json::Value;

use crate::lossy_channel::{LossyChannel, LossyChannelRules};

#[test]
fn failing_and_reached_rules_export_as_traces() {
    let report = Checker::new(LossyChannel { messages: 2 })
        .rules(LossyChannelRules::all_rules())
        .run();
    let json: Value = serde_json::from_str(&report.traces().to_json()).expect("valid JSON");

    let traces = json["traces"].as_array().expect("a list of traces");
    let ids: Vec<&str> = traces
        .iter()
        .map(|trace| trace["id"].as_str().expect("an id"))
        .collect();
    assert_eq!(ids, ["no_lost_message", "all_delivered"]);

    let lost = &traces[0];
    assert_eq!(lost["title"], "no_lost_message fails");
    assert_eq!(lost["fields"]["invariant"], "`no_lost_message`");
    assert_eq!(
        lost["fields"]["decision"],
        "Every message that left the sender is in flight or delivered."
    );
    assert_eq!(lost["fields"]["tool"], "bitwarden-test model check");
    assert!(
        lost["fields"]["end state"]
            .as_str()
            .expect("text")
            .contains("sent: 1")
    );
    assert_eq!(
        lost["steps"],
        serde_json::json!([
            {"n": "1", "text": "the sender sends the next message"},
            {"n": "2", "text": "the channel drops its first frame"},
        ])
    );
}
