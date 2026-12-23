#![doc = include_str!("README.md")]

mod checker;
mod fingerprint;
mod finite;
mod model;
mod real_model;
mod real_world;
mod replay;
mod report;
mod rule;
mod search;
mod trace;
mod world;

pub use bitwarden_test_macro::Finite;
/// Declares a set of rules for one projection type: an enum with one variant for each rule,
/// and the function `all_rules`, which returns a [`RuleSet`].
///
/// The first line names the enum, the projection type, and the choice projection type that the
/// step rules read: `DoorRules for Door, DoorInput;`. When no rule reads the choice
/// projection, leave it out: `SessionRules for Projection;`. Then `all_rules` is generic over
/// the choice projection type, so the rules work with every model.
///
/// Each rule has a kind (`always`, `sometimes`, `never`, or `at_end`), a snake case name, and
/// a check. The check of a `never` rule names the bad outcome, and the rule must never see it:
/// it is an `always` rule with the opposite check. An `at_end` rule must hold in every end
/// state, a state where no choice leads to a next state.
///
/// A step rule has the marker `step` after its kind. Its check is a closure that takes the
/// projection before and after a step, `|before, after|`, or also the choice projection of the
/// step, `|before, input, after|`. A step rule check that is not a closure takes two
/// arguments.
///
/// The doc comment of each rule becomes its decision. So you cannot declare a rule without a
/// decision. The variant of a rule is its name in camel case, and reports show the snake case
/// name.
///
/// ```
/// use bitwarden_test::model_check::{RuleId, rules};
///
/// pub struct Projection {
///     delivered: Vec<u32>,
///     sessions: usize,
/// }
///
/// rules! { pub SessionRules for Projection;
///     /// A message is never delivered twice.
///     always no_duplicate_delivery: |s| {
///         let mut delivered = s.delivered.clone();
///         delivered.sort();
///         delivered.windows(2).all(|pair| pair[0] != pair[1])
///     };
///     /// Two peers can establish a session. Without this, `no_duplicate_delivery` could hold
///     /// only because no session exists.
///     sometimes session_established: |s| s.sessions > 0;
/// }
///
/// let rules = SessionRules::all_rules::<()>();
/// assert_eq!(rules.rules()[1].name(), "session_established");
/// assert_eq!(rules.rules()[0].decision(), "A message is never delivered twice.");
/// assert_eq!(SessionRules::SessionEstablished.name(), "session_established");
/// ```
///
/// Give each `always` rule a `sometimes` rule that shows that its situation happens. An
/// `always` rule also holds when its situation never happens. The doc comment of the
/// `sometimes` rule names the `always` rules that it supports. "Writing rules" in the module
/// docs has more guidance.
///
/// [`RuleSet`] shows the same rule set written by hand.
#[doc(inline)]
pub use bitwarden_test_macro::rules;
pub use checker::{Checker, Limits};
pub use finite::Finite;
pub use model::Model;
pub use real_model::RealModel;
pub use real_world::RealWorld;
#[doc(hidden)]
pub use real_world::{Counterpart, Counterparts};
pub use replay::{Mismatch, MismatchKind, ReplayReport, Replayer, System};
pub use report::{CheckReport, LimitReached, Outcome, Path, RuleResult, ShortestPath, Step};
pub use rule::{Expectation, Reads, Rule, RuleId, RuleKind, RuleSet};
pub use trace::{Trace, TraceFile, TraceStep};
#[doc(hidden)]
pub use world::{
    ChoiceProjector, EnvironmentChoice, EnvironmentList, InputAsChoiceProjection, NoChoice,
    NoChoiceProjection, NoProjection, PartChoice, PartKind, ProjectChoiceWith, ProjectWith,
    Projector, StateAsProjection, StepFn, StepFnWithoutOutputs, WorldState,
};
pub use world::{ChoiceView, Component, ComponentId, Environment, World, WorldView};
