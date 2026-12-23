//! The `rules!` macro declares an enum of rules, and turns doc comments into decisions.

use bitwarden_test::model_check::{Reads, RuleId, RuleKind, rules};

struct Projection {
    value: u8,
}

rules! {
    /// The rules of the value.
    ValueRules for Projection;
    /// The value stays small.
    always value_is_small: |s| s.value < 10;
    /// The value can be zero. A second line of the doc comment
    /// joins the first with a space.
    sometimes value_is_zero: |s| s.value == 0;
    /// The value never goes down in one step.
    always step value_never_drops: |before, after| after.value >= before.value;
    /// A state rule can have the name `step`.
    sometimes step: |s| s.value == 1;
}

#[test]
fn each_rule_takes_its_name_kind_and_decision_from_the_declaration() {
    let set = ValueRules::all_rules::<()>();
    let rules = set.rules();

    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].name(), "value_is_small");
    assert_eq!(rules[0].kind(), RuleKind::Always);
    assert_eq!(rules[0].decision(), "The value stays small.");
    assert_eq!(rules[1].kind(), RuleKind::Sometimes);
    assert_eq!(
        rules[1].decision(),
        "The value can be zero. A second line of the doc comment joins the first with a space."
    );
    assert!(rules[0].check(&Projection { value: 3 }));
    assert!(!rules[1].check(&Projection { value: 3 }));
}

#[test]
fn the_step_marker_after_the_kind_declares_a_step_rule() {
    let set = ValueRules::all_rules::<()>();
    let rules = set.rules();

    assert_eq!(rules[2].name(), "value_never_drops");
    assert_eq!(rules[2].kind(), RuleKind::Always);
    assert_eq!(rules[2].reads(), Reads::Step);
    assert!(!rules[2].check_step(&Projection { value: 3 }, &(), &Projection { value: 2 }));
    assert_eq!(rules[3].name(), "step");
    assert_eq!(rules[3].reads(), Reads::State);
}

#[test]
fn each_variant_names_its_rule() {
    assert_eq!(ValueRules::ValueIsSmall.name(), "value_is_small");
    assert_eq!(ValueRules::ValueIsZero.name(), "value_is_zero");
}

rules! {
    /// The rules of the value, with a bad outcome.
    BadValueRules for Projection;
    /// The value is never 7.
    never seven: |s| s.value == 7;
    /// The value never jumps by more than one in one step.
    never step jump: |before, after| after.value > before.value + 1;
}

#[test]
fn a_never_rule_is_an_always_rule_with_the_opposite_check() {
    let set = BadValueRules::all_rules::<()>();
    let rules = set.rules();

    assert_eq!(rules[0].kind(), RuleKind::Always);
    assert!(!rules[0].check(&Projection { value: 7 }));
    assert!(rules[0].check(&Projection { value: 3 }));
    assert_eq!(rules[1].kind(), RuleKind::Always);
    assert_eq!(rules[1].reads(), Reads::Step);
    assert!(!rules[1].check_step(&Projection { value: 1 }, &(), &Projection { value: 3 }));
    assert!(rules[1].check_step(&Projection { value: 1 }, &(), &Projection { value: 2 }));
}
