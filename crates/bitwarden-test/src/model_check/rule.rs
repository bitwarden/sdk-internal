use std::{fmt, sync::Arc};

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

/// A named check of a snapshot. Each rule also has the spec decision that it checks.
///
/// Rules depend only on the snapshot type, never on a model. So the rules of a component can be in
/// a different place from its model. To declare many rules at the same time, use
/// [`rules!`](crate::model_check::rules).
///
/// ```
/// use bitwarden_test::model_check::Rule;
///
/// struct Snapshot {
///     delivered: Vec<u32>,
/// }
///
/// let rule = Rule::always(
///     "no_duplicate_delivery",
///     "A message is never delivered twice.",
///     |snapshot: &Snapshot| {
///         let mut delivered = snapshot.delivered.clone();
///         delivered.sort();
///         delivered.windows(2).all(|pair| pair[0] != pair[1])
///     },
/// );
/// assert_eq!(rule.name(), "no_duplicate_delivery");
/// ```
pub struct Rule<Snapshot> {
    name: String,
    kind: RuleKind,
    decision: String,
    check: Arc<dyn Fn(&Snapshot) -> bool + Send + Sync>,
}

impl<Snapshot> Rule<Snapshot> {
    /// A rule whose check must be true in every reachable state.
    pub fn always(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Snapshot) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::new(RuleKind::Always, name, decision, check)
    }

    /// A rule whose check must be true in at least one reachable state.
    pub fn sometimes(
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Snapshot) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::new(RuleKind::Sometimes, name, decision, check)
    }

    /// A rule of the given kind.
    pub fn new(
        kind: RuleKind,
        name: impl Into<String>,
        decision: impl Into<String>,
        check: impl Fn(&Snapshot) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            decision: decision.into(),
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

    /// The spec decision that the rule checks, in plain words.
    pub fn decision(&self) -> &str {
        &self.decision
    }

    /// Runs the check on one snapshot.
    pub fn check(&self, snapshot: &Snapshot) -> bool {
        (self.check)(snapshot)
    }

    /// True when this snapshot settles the rule. A snapshot settles an `always` rule when it
    /// breaks the rule, and a `sometimes` rule when it satisfies the rule.
    pub(super) fn is_settled_by(&self, snapshot: &Snapshot) -> bool {
        match self.kind {
            RuleKind::Always => !self.check(snapshot),
            RuleKind::Sometimes => self.check(snapshot),
        }
    }
}

impl<Snapshot> Clone for Rule<Snapshot> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            kind: self.kind,
            decision: self.decision.clone(),
            check: Arc::clone(&self.check),
        }
    }
}

impl<Snapshot> fmt::Debug for Rule<Snapshot> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Rule")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("decision", &self.decision)
            .finish_non_exhaustive()
    }
}

/// Joins the lines of a doc comment into one decision text, with one space between lines.
/// [`rules!`](crate::model_check::rules) calls this function.
#[doc(hidden)]
pub fn decision_from_doc(doc: &str) -> String {
    doc.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Declares a list of rules for one snapshot type. The doc comment of each rule becomes its spec
/// decision. So you cannot declare a rule without a decision.
///
/// The result is a `Vec<Rule<Snapshot>>`.
///
/// ```
/// use bitwarden_test::model_check::{Rule, rules};
///
/// struct Snapshot {
///     delivered: Vec<u32>,
///     sessions: usize,
/// }
///
/// fn session_rules() -> Vec<Rule<Snapshot>> {
///     rules! { for Snapshot;
///         /// A message is never delivered twice.
///         always no_duplicate_delivery: |s| {
///             let mut delivered = s.delivered.clone();
///             delivered.sort();
///             delivered.windows(2).all(|pair| pair[0] != pair[1])
///         };
///         /// Two peers can establish a session.
///         sometimes session_established: |s| s.sessions > 0;
///     }
/// }
///
/// let rules = session_rules();
/// assert_eq!(rules[1].name(), "session_established");
/// assert_eq!(rules[1].decision(), "Two peers can establish a session.");
/// ```
///
/// The same list written by hand:
///
/// ```
/// # use bitwarden_test::model_check::Rule;
/// # struct Snapshot { delivered: Vec<u32>, sessions: usize }
/// fn session_rules() -> Vec<Rule<Snapshot>> {
///     vec![
///         Rule::always(
///             "no_duplicate_delivery",
///             "A message is never delivered twice.",
///             |s: &Snapshot| {
///                 let mut delivered = s.delivered.clone();
///                 delivered.sort();
///                 delivered.windows(2).all(|pair| pair[0] != pair[1])
///             },
///         ),
///         Rule::sometimes(
///             "session_established",
///             "Two peers can establish a session.",
///             |s: &Snapshot| s.sessions > 0,
///         ),
///     ]
/// }
/// ```
#[doc(hidden)]
#[macro_export]
macro_rules! __model_check_rules {
    (for $snapshot:ty; $( $(#[doc = $doc:literal])+ $kind:ident $name:ident : $check:expr; )* ) => {
        ::std::vec![
            $(
                $crate::__model_check_rules!(@rule $snapshot, $kind, $name, $check, $($doc),+),
            )*
        ]
    };
    (@rule $snapshot:ty, always, $name:ident, $check:expr, $($doc:literal),+) => {
        $crate::model_check::Rule::<$snapshot>::always(
            ::std::stringify!($name),
            $crate::model_check::decision_from_doc(::std::concat!($($doc, "\n"),+)),
            $check,
        )
    };
    (@rule $snapshot:ty, sometimes, $name:ident, $check:expr, $($doc:literal),+) => {
        $crate::model_check::Rule::<$snapshot>::sometimes(
            ::std::stringify!($name),
            $crate::model_check::decision_from_doc(::std::concat!($($doc, "\n"),+)),
            $check,
        )
    };
    (@rule $snapshot:ty, $other:ident, $name:ident, $check:expr, $($doc:literal),+) => {
        ::std::compile_error!(::std::concat!(
            "rule `", ::std::stringify!($name), "`: expected `always` or `sometimes`, found `",
            ::std::stringify!($other), "`"
        ))
    };
}
