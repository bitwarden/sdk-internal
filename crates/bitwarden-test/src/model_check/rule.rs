use std::{fmt, marker::PhantomData, sync::Arc};

/// Whether a rule must hold in every reachable state or in at least one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleKind {
    /// The check must be true in every reachable state.
    Always,
    /// The check must be true in at least one reachable state. A `sometimes` rule shows that the
    /// search reaches the interesting states. Without such a rule, an `always` rule can hold only
    /// because nothing happens.
    Sometimes,
}

/// What a run must show for one rule.
///
/// Every rule has an expectation, [`Pass`](Expectation::Pass) by default. An exception changes it
/// to [`Fail`](Expectation::Fail) or [`NotReached`](Expectation::NotReached).
/// [`CheckReport::assert_all_pass`](super::CheckReport::assert_all_pass) checks that each rule
/// does what its expectation says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Expectation {
    /// The rule must pass: an `always` rule holds, or a `sometimes` rule is reached.
    Pass,
    /// A failing exception: the `always` rule must fail. See [`RuleSet::with_failing_exception`].
    Fail,
    /// An unreachable exception: the `sometimes` rule must not be reached. See
    /// [`RuleSet::with_unreachable_exception`].
    NotReached,
}

/// A named check of a projection. Each rule also has the decision that it checks.
///
/// Rules depend only on the projection type, never on a model. So the rules of a component can be
/// in a different place from its model. To declare many rules at the same time, use
/// [`rules!`](crate::model_check::rules), which makes a [`RuleSet`].
///
/// ```
/// use bitwarden_test::model_check::Rule;
///
/// struct Projection {
///     delivered: Vec<u32>,
/// }
///
/// let rule = Rule::always(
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
pub struct Rule<Projection> {
    name: String,
    kind: RuleKind,
    decision: String,
    expectation: Expectation,
    check: Arc<dyn Fn(&Projection) -> bool + Send + Sync>,
}

impl<Projection> Rule<Projection> {
    /// A rule whose check must be true in every reachable state.
    pub fn always(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::new(RuleKind::Always, name, decision, check)
    }

    /// A rule whose check must be true in at least one reachable state.
    pub fn sometimes(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::new(RuleKind::Sometimes, name, decision, check)
    }

    /// A rule of the given kind.
    pub fn new(
        kind: RuleKind,
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Projection) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            decision: decision.into(),
            expectation: Expectation::Pass,
            check: Arc::new(check),
        }
    }

    /// The rule's name, used in reports and assertions.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the rule must hold in every reachable state or in at least one.
    pub fn kind(&self) -> RuleKind {
        self.kind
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

    /// Runs the check on one projection.
    pub fn check(&self, projection: &Projection) -> bool {
        (self.check)(projection)
    }

    /// True when this projection settles the rule. A projection settles an `always` rule when it
    /// breaks the rule, and a `sometimes` rule when it satisfies the rule.
    pub(super) fn is_settled_by(&self, projection: &Projection) -> bool {
        match self.kind {
            RuleKind::Always => !self.check(projection),
            RuleKind::Sometimes => self.check(projection),
        }
    }
}

impl<Projection> Clone for Rule<Projection> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            kind: self.kind,
            decision: self.decision.clone(),
            expectation: self.expectation,
            check: Arc::clone(&self.check),
        }
    }
}

impl<Projection> fmt::Debug for Rule<Projection> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Rule")
            .field("name", &self.name)
            .field("kind", &self.kind)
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

impl<Projection> RuleId for Rule<Projection> {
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
/// So an exception can name only a rule of its own set.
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
pub struct RuleSet<Projection, Id> {
    rules: Vec<Rule<Projection>>,
    id: PhantomData<fn(Id)>,
}

impl<Projection, Id: RuleId> RuleSet<Projection, Id> {
    /// A rule set with these rules and no exceptions.
    pub fn new(rules: Vec<Rule<Projection>>) -> Self {
        Self {
            rules,
            id: PhantomData,
        }
    }

    /// The rules of the set, in order.
    pub fn rules(&self) -> &[Rule<Projection>] {
        &self.rules
    }

    /// Adds a failing exception: the `always` rule `rule` must fail. When it holds,
    /// [`CheckReport::assert_all_pass`](super::CheckReport::assert_all_pass) panics.
    ///
    /// # Panics
    ///
    /// Panics when `rule` is a `sometimes` rule, or when the set has no rule with its name.
    #[track_caller]
    pub fn with_failing_exception(self, rule: Id) -> Self {
        self.with_exception(rule, RuleKind::Always, Expectation::Fail)
    }

    /// Adds an unreachable exception: the `sometimes` rule `rule` must not be reached. When it is
    /// reached, [`CheckReport::assert_all_pass`](super::CheckReport::assert_all_pass) panics.
    ///
    /// # Panics
    ///
    /// Panics when `rule` is an `always` rule, or when the set has no rule with its name.
    #[track_caller]
    pub fn with_unreachable_exception(self, rule: Id) -> Self {
        self.with_exception(rule, RuleKind::Sometimes, Expectation::NotReached)
    }

    #[track_caller]
    fn with_exception(mut self, rule: Id, kind: RuleKind, expectation: Expectation) -> Self {
        let name = rule.name();
        let Some(found) = self.rules.iter_mut().find(|known| known.name == name) else {
            panic!("the rule set has no rule named `{name}`");
        };
        if found.kind != kind {
            let (method, wanted, actual) = match kind {
                RuleKind::Always => ("with_failing_exception", "an `always`", "a `sometimes`"),
                RuleKind::Sometimes => {
                    ("with_unreachable_exception", "a `sometimes`", "an `always`")
                }
            };
            panic!("`{method}` needs {wanted} rule, and `{name}` is {actual} rule");
        }
        found.expectation = expectation;
        self
    }
}

impl<Projection, Id> IntoIterator for RuleSet<Projection, Id> {
    type Item = Rule<Projection>;
    type IntoIter = std::vec::IntoIter<Rule<Projection>>;

    fn into_iter(self) -> Self::IntoIter {
        self.rules.into_iter()
    }
}

impl<Projection, Id> fmt::Debug for RuleSet<Projection, Id> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuleSet")
            .field("rules", &self.rules)
            .finish()
    }
}
