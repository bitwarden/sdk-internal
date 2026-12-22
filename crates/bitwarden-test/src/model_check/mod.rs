#![doc = include_str!("README.md")]

mod checker;
mod fingerprint;
mod finite;
mod model;
mod replay;
mod report;
mod rule;
mod search;
mod trace;
mod world;

pub use bitwarden_test_macro::Finite;
pub use checker::{Checker, Limits};
pub use finite::Finite;
pub use model::Model;
pub use replay::{Paths, RealSystem, ReplayError, ReplayErrorKind, replay, replay_all};
pub use report::{Example, Expectations, LimitReached, Outcome, Path, Report, RuleResult, Step};
#[doc(hidden)]
pub use rule::decision_from_doc;
pub use rule::{Rule, RuleKind};
pub use trace::{Trace, TraceFile, TraceStep};
#[doc(hidden)]
pub use world::Environments;
pub use world::{
    Component, ComponentId, Environment, EveryEvent, HandleFn, NoChoice, NoProjection, PartChoice,
    ProjectWith, Projector, StateAsProjection, StepFn, World, WorldState, WorldView,
};

#[doc(inline)]
pub use crate::__model_check_rules as rules;
