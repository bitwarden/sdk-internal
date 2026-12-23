use std::{fmt, marker::PhantomData, sync::Arc};

/// Where a rule must hold: everywhere, in at least one place, or in every end state. For a state
/// rule, a place is a reachable state. For a step rule, it is a step that the search takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleKind {
    /// The check must be true in every reachable state, or for every step. A `never` rule is an
    /// `always` rule too.
    Always,
    /// The check must be true in at least one reachable state, or for at least one step. A
    /// `sometimes` rule shows that the search reaches the interesting states. Without such a rule,
    /// an `always` rule can hold only because nothing happens.
    Sometimes,
    /// The check must be true in every end state: a state where no choice leads to a next state.
    /// Only a state rule can have this kind.
    AtEnd,
}

/// What a run must show for one rule.
///
/// Every rule has an expectation, [`Pass`](Expectation::Pass) by default. An exception changes it
/// to [`Fail`](Expectation::Fail) or [`NotReached`](Expectation::NotReached).
/// [`CheckReport::assert_all_pass`](super::CheckReport::assert_all_pass) checks that each rule
/// does what its expectation says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Expectation {
    /// The rule must pass: an `always`, `never`, or `at_end` rule holds, or a `sometimes` rule is
    /// reached.
    Pass,
    /// A failing exception: the `always`, `never`, or `at_end` rule must fail. See
    /// [`RuleSet::with_failing_exception`].
    Fail,
    /// An unreachable exception: the `sometimes` rule must not be reached. See
    /// [`RuleSet::with_unreachable_exception`].
    NotReached,
}

/// What one check of a rule reads: one state, or one step from a state to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reads {
    /// A state rule reads the projection of one state.
    State,
    /// A step rule reads the projection before a step, the choice projection of the step, and the
    /// projection after the step. A step rule can tell two ways into the same state apart, and a
    /// state rule cannot.
    Step,
}

/// The check of a state rule: it gets the projection of one state.
type StateCheck<Projection> = Arc<dyn Fn(&Projection) -> bool + Send + Sync>;

/// The check of a step rule: it gets the projection before one step, the choice projection of the
/// step, and the projection after the step.
type StepCheck<Projection, Input> =
    Arc<dyn Fn(&Projection, &Input, &Projection) -> bool + Send + Sync>;

/// The check of a rule.
enum Check<Projection, Input> {
    State(StateCheck<Projection>),
    Step(StepCheck<Projection, Input>),
}

impl<Projection, Input> Clone for Check<Projection, Input> {
    fn clone(&self) -> Self {
        match self {
            Check::State(check) => Check::State(Arc::clone(check)),
            Check::Step(check) => Check::Step(Arc::clone(check)),
        }
    }
}

/// A named check of a projection. Each rule also has the decision that it checks.
///
/// A state rule reads the projection of one state. A step rule reads the projection before and
/// after one step. A step rule can also read the choice projection of the step, of the type
/// `Input`: see [`Model::ChoiceProjection`](super::Model::ChoiceProjection). A rule that does not
/// read the choice projection works with every `Input` type.
///
/// Rules depend only on the projection type and the choice projection type, never on a model. So
/// the rules of a component can be in a different place from its model. To declare many rules at
/// the same time, use [`rules!`](crate::model_check::rules), which makes a [`RuleSet`].
///
/// ```
/// use bitwarden_test::model_check::Rule;
///
/// struct Projection {
///     delivered: Vec<u32>,
/// }
///
/// let rule: Rule<Projection> = Rule::always(
///     "no_duplicate_delivery",
///     "A message is never delivered twice.",
///     |projection: &Projection| {
///         let mut delivered = projection.delivered.clone();
///         delivered.sort();
///         delivered.windows(2).all(|pair| pair[0] != pair[1])
///     },
/// );
/// assert_eq!(rule.name(), "no_duplicate_delivery");
/// ```
pub struct Rule<Projection, Input = ()> {
    name: String,
    kind: RuleKind,
    decision: String,
    expectation: Expectation,
    check: Check<Projection, Input>,
}

impl<Projection, Input> Rule<Projection, Input> {
    /// A state rule whose check must be true in every reachable state.
    pub fn always(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::new(RuleKind::Always, name, decision, check)
    }

    /// A state rule whose check must be true in at least one reachable state.
    pub fn sometimes(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::new(RuleKind::Sometimes, name, decision, check)
    }

    /// A state rule whose check names a bad outcome: the check must be false in every reachable
    /// state. It is an `always` rule with the opposite check.
    pub fn never(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::always(name, decision, move |projection| !check(projection))
    }

    /// A state rule whose check must be true in every end state: a state where no choice leads to a
    /// next state.
    pub fn at_end(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::new(RuleKind::AtEnd, name, decision, check)
    }

    /// A step rule whose check must be true for every step that the search takes. The check gets
    /// the projection before the step and the projection after it.
    pub fn always_step(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection, &Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::always_step_with_input(name, decision, move |before, _input, after| {
            check(before, after)
        })
    }

    /// A step rule whose check must be true for at least one step that the search takes. The
    /// check gets the projection before the step and the projection after it.
    pub fn sometimes_step(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection, &Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::sometimes_step_with_input(name, decision, move |before, _input, after| {
            check(before, after)
        })
    }

    /// A step rule whose check names a bad step: the check must be false for every step that the
    /// search takes. It is an `always` step rule with the opposite check.
    pub fn never_step(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection, &Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::always_step(name, decision, move |before, after| !check(before, after))
    }

    /// A step rule whose check must be true for every step that the search takes. The check gets
    /// the projection before the step, the choice projection of the step, and the projection
    /// after the step.
    pub fn always_step_with_input(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection, &Input, &Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::with_check(
            RuleKind::Always,
            name,
            decision,
            Check::Step(Arc::new(check)),
        )
    }

    /// A step rule whose check must be true for at least one step that the search takes. The
    /// check gets the projection before the step, the choice projection of the step, and the
    /// projection after the step.
    pub fn sometimes_step_with_input(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection, &Input, &Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::with_check(
            RuleKind::Sometimes,
            name,
            decision,
            Check::Step(Arc::new(check)),
        )
    }

    /// A step rule whose check names a bad step: the check must be false for every step that the
    /// search takes. The check gets the projection before the step, the choice projection of the
    /// step, and the projection after the step. It is an `always` step rule with the opposite
    /// check.
    pub fn never_step_with_input(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection, &Input, &Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::always_step_with_input(name, decision, move |before, input, after| {
            !check(before, input, after)
        })
    }

    /// A state rule of the given kind.
    pub fn new(
        kind: RuleKind,
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::with_check(kind, name, decision, Check::State(Arc::new(check)))
    }

    fn with_check(
        kind: RuleKind,
        name: impl Into<String>,
        decision: impl Into<String>,
        check: Check<Projection, Input>,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            decision: decision.into(),
            expectation: Expectation::Pass,
            check,
        }
    }

    /// The rule's name, used in reports and assertions.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where the rule must hold: everywhere, in at least one place, or in every end state.
    pub fn kind(&self) -> RuleKind {
        self.kind
    }

    /// Whether the rule reads one state or one step.
    pub fn reads(&self) -> Reads {
        match self.check {
            Check::State(_) => Reads::State,
            Check::Step(_) => Reads::Step,
        }
    }

    /// The decision that the rule checks: what the spec says, in plain words.
    pub fn decision(&self) -> &str {
        &self.decision
    }

    /// What a run must show for the rule. [`Expectation::Pass`] unless a [`RuleSet`] has an
    /// exception for the rule.
    pub fn expectation(&self) -> Expectation {
        self.expectation
    }

    /// Runs the check of a state rule on one projection.
    ///
    /// # Panics
    ///
    /// Panics for a step rule. Use [`check_step`](Rule::check_step) for a step rule.
    #[track_caller]
    pub fn check(&self, projection: &Projection) -> bool {
        match &self.check {
            Check::State(check) => check(projection),
            Check::Step(_) => panic!("`{}` is a step rule: use `check_step`", self.name),
        }
    }

    /// Runs the check of a step rule on one step: the projection before the step, the choice
    /// projection of the step, and the projection after the step. A rule that does not read the
    /// choice projection ignores `input`.
    ///
    /// # Panics
    ///
    /// Panics for a state rule. Use [`check`](Rule::check) for a state rule.
    #[track_caller]
    pub fn check_step(&self, before: &Projection, input: &Input, after: &Projection) -> bool {
        match &self.check {
            Check::Step(check) => check(before, input, after),
            Check::State(_) => panic!("`{}` is a state rule: use `check`", self.name),
        }
    }

    /// True when the projection of a state settles this state rule. A projection settles an
    /// `always` or `at_end` rule when it breaks the rule, and a `sometimes` rule when it satisfies
    /// the rule.
    pub(super) fn is_settled_by(&self, projection: &Projection) -> bool {
        self.settles(self.check(projection))
    }

    /// True when the projections before and after a step, and the choice projection of the step,
    /// settle this step rule.
    pub(super) fn is_settled_by_step(
        &self,
        before: &Projection,
        input: &Input,
        after: &Projection,
    ) -> bool {
        self.settles(self.check_step(before, input, after))
    }

    fn settles(&self, check_passed: bool) -> bool {
        match self.kind {
            RuleKind::Always | RuleKind::AtEnd => !check_passed,
            RuleKind::Sometimes => check_passed,
        }
    }
}

impl<Projection, Input> Clone for Rule<Projection, Input> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            kind: self.kind,
            decision: self.decision.clone(),
            expectation: self.expectation,
            check: self.check.clone(),
        }
    }
}

impl<Projection, Input> fmt::Debug for Rule<Projection, Input> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Rule")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("reads", &self.reads())
            .field("decision", &self.decision)
            .field("expectation", &self.expectation)
            .finish_non_exhaustive()
    }
}

/// A value that names one rule, for example a variant of the enum that
/// [`rules!`](crate::model_check::rules) declares.
pub trait RuleId {
    /// The name of the rule, as in [`Rule::name`].
    fn name(&self) -> &str;
}

impl<Projection, Input> RuleId for Rule<Projection, Input> {
    fn name(&self) -> &str {
        &self.name
    }
}

impl<Id: RuleId + ?Sized> RuleId for &Id {
    fn name(&self) -> &str {
        (**self).name()
    }
}

/// The rules of one set, and their exceptions. `Id` is the type that names the rules of the set.
/// So an exception can name only a rule of its own set. `Input` is the choice projection type that
/// the step rules of the set read.
///
/// [`rules!`](crate::model_check::rules) declares the enum `Id` and its `all_rules` function. This
/// is the same rule set written by hand:
///
/// ```
/// use bitwarden_test::model_check::{Rule, RuleId, RuleSet};
///
/// struct Projection {
///     delivered: Vec<u32>,
///     sessions: usize,
/// }
///
/// #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
/// enum SessionRules {
///     /// A message is never delivered twice.
///     NoDuplicateDelivery,
///     /// Two peers can establish a session. Without this, `no_duplicate_delivery` could hold
///     /// only because no session exists.
///     SessionEstablished,
/// }
///
/// impl SessionRules {
///     fn all_rules() -> RuleSet<Projection, SessionRules> {
///         RuleSet::new(vec![
///             Rule::always(
///                 "no_duplicate_delivery",
///                 "A message is never delivered twice.",
///                 |s: &Projection| {
///                     let mut delivered = s.delivered.clone();
///                     delivered.sort();
///                     delivered.windows(2).all(|pair| pair[0] != pair[1])
///                 },
///             ),
///             Rule::sometimes(
///                 "session_established",
///                 "Two peers can establish a session. Without this, `no_duplicate_delivery` \
///                  could hold only because no session exists.",
///                 |s: &Projection| s.sessions > 0,
///             ),
///         ])
///     }
/// }
///
/// impl RuleId for SessionRules {
///     fn name(&self) -> &str {
///         match self {
///             SessionRules::NoDuplicateDelivery => "no_duplicate_delivery",
///             SessionRules::SessionEstablished => "session_established",
///         }
///     }
/// }
///
/// let rules = SessionRules::all_rules().with_failing_exception(SessionRules::NoDuplicateDelivery);
/// assert_eq!(rules.rules()[1].name(), "session_established");
/// ```
pub struct RuleSet<Projection, Id, Input = ()> {
    rules: Vec<Rule<Projection, Input>>,
    id: PhantomData<fn(Id)>,
}

impl<Projection, Id: RuleId, Input> RuleSet<Projection, Id, Input> {
    /// A rule set with these rules and no exceptions.
    pub fn new(rules: Vec<Rule<Projection, Input>>) -> Self {
        Self {
            rules,
            id: PhantomData,
        }
    }

    /// The rules of the set, in order.
    pub fn rules(&self) -> &[Rule<Projection, Input>] {
        &self.rules
    }

    /// Adds a failing exception: the `always`, `never`, or `at_end` rule `rule` must fail. When
    /// it holds, [`CheckReport::assert_all_pass`](super::CheckReport::assert_all_pass) panics.
    ///
    /// # Panics
    ///
    /// Panics when `rule` is a `sometimes` rule, or when the set has no rule with its name.
    #[track_caller]
    pub fn with_failing_exception(self, rule: Id) -> Self {
        self.with_exception(rule, Expectation::Fail)
    }

    /// Adds an unreachable exception: the `sometimes` rule `rule` must not be reached. When it is
    /// reached, [`CheckReport::assert_all_pass`](super::CheckReport::assert_all_pass) panics.
    ///
    /// # Panics
    ///
    /// Panics when `rule` is not a `sometimes` rule, or when the set has no rule with its name.
    #[track_caller]
    pub fn with_unreachable_exception(self, rule: Id) -> Self {
        self.with_exception(rule, Expectation::NotReached)
    }

    #[track_caller]
    fn with_exception(mut self, rule: Id, expectation: Expectation) -> Self {
        let name = rule.name();
        let Some(found) = self.rules.iter_mut().find(|known| known.name == name) else {
            panic!("the rule set has no rule named `{name}`");
        };
        let fits = match (expectation, found.kind) {
            (Expectation::Fail, RuleKind::Always | RuleKind::AtEnd)
            | (Expectation::NotReached, RuleKind::Sometimes) => true,
            (Expectation::Fail, RuleKind::Sometimes)
            | (Expectation::NotReached, RuleKind::Always | RuleKind::AtEnd)
            | (Expectation::Pass, _) => false,
        };
        if !fits {
            let (method, wanted) = match expectation {
                Expectation::Fail => (
                    "with_failing_exception",
                    "an `always`, `never`, or `at_end` rule",
                ),
                Expectation::NotReached | Expectation::Pass => {
                    ("with_unreachable_exception", "a `sometimes` rule")
                }
            };
            let actual = match found.kind {
                RuleKind::Always => "an `always` or `never` rule",
                RuleKind::Sometimes => "a `sometimes` rule",
                RuleKind::AtEnd => "an `at_end` rule",
            };
            panic!("`{method}` needs {wanted}, and `{name}` is {actual}");
        }
        found.expectation = expectation;
        self
    }
}

impl<Projection, Id, Input> IntoIterator for RuleSet<Projection, Id, Input> {
    type Item = Rule<Projection, Input>;
    type IntoIter = std::vec::IntoIter<Rule<Projection, Input>>;

    fn into_iter(self) -> Self::IntoIter {
        self.rules.into_iter()
    }
}

impl<Projection, Id, Input> fmt::Debug for RuleSet<Projection, Id, Input> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuleSet")
            .field("rules", &self.rules)
            .finish()
    }
}
