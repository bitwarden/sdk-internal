use std::{fmt, time::Duration};

use super::{Expectation, Limits, Model, RuleId, RuleKind};

/// A sequence of choices from an initial state, with the state after each choice.
pub struct Path<M: Model> {
    /// The state the path starts from.
    pub initial: M::State,
    /// The choices in order, each with the state that it leads to.
    pub steps: Vec<Step<M>>,
}

/// One step of a [`Path`].
pub struct Step<M: Model> {
    /// The choice taken.
    pub choice: M::Choice,
    /// The readable text of the model for the choice (see [`Model::describe`]).
    pub description: String,
    /// The state after the choice.
    pub state: M::State,
}

impl<M: Model> Path<M> {
    /// A path with no steps.
    pub fn new(initial: M::State) -> Self {
        Self {
            initial,
            steps: Vec::new(),
        }
    }

    /// The number of steps.
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// True when the path has no steps.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The choices in order.
    pub fn choices(&self) -> impl Iterator<Item = &M::Choice> {
        self.steps.iter().map(|step| &step.choice)
    }

    /// The state at the end of the path.
    pub fn end_state(&self) -> &M::State {
        self.steps.last().map_or(&self.initial, |step| &step.state)
    }

    /// Adds a step to the end of the path: `choice` and the state that it leads to.
    pub(super) fn push(&mut self, model: &M, choice: M::Choice, state: M::State) {
        self.steps.push(Step {
            description: model.describe(&choice),
            choice,
            state,
        });
    }
}

impl<M: Model> Clone for Path<M> {
    fn clone(&self) -> Self {
        Self {
            initial: self.initial.clone(),
            steps: self.steps.clone(),
        }
    }
}

impl<M: Model> Clone for Step<M> {
    fn clone(&self) -> Self {
        Self {
            choice: self.choice.clone(),
            description: self.description.clone(),
            state: self.state.clone(),
        }
    }
}

impl<M: Model> PartialEq for Path<M> {
    fn eq(&self, other: &Self) -> bool {
        self.initial == other.initial && self.steps == other.steps
    }
}

impl<M: Model> PartialEq for Step<M> {
    fn eq(&self, other: &Self) -> bool {
        self.choice == other.choice
            && self.description == other.description
            && self.state == other.state
    }
}

impl<M: Model> fmt::Debug for Path<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Path")
            .field("initial", &self.initial)
            .field("steps", &self.steps)
            .finish()
    }
}

impl<M: Model> fmt::Debug for Step<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Step")
            .field("choice", &self.choice)
            .field("state", &self.state)
            .finish()
    }
}

/// Prints the steps as a numbered list, one step per line.
impl<M: Model> fmt::Display for Path<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.steps.is_empty() {
            return writeln!(formatter, "(no steps: the initial state)");
        }
        let width = self.steps.len().to_string().len();
        for (index, step) in self.steps.iter().enumerate() {
            writeln!(
                formatter,
                "{:>width$}. {}",
                index + 1,
                step.description,
                width = width
            )?;
        }
        Ok(())
    }
}

/// A shortest path that the search found for a rule, and the projection at the end of the path.
pub struct ShortestPath<M: Model> {
    /// A shortest path to a state that breaks the `always` rule or satisfies the `sometimes`
    /// rule.
    pub path: Path<M>,
    /// The `Debug` text of the projection at the end of the path.
    pub projection: String,
}

impl<M: Model> Clone for ShortestPath<M> {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            projection: self.projection.clone(),
        }
    }
}

impl<M: Model> PartialEq for ShortestPath<M> {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.projection == other.projection
    }
}

impl<M: Model> fmt::Debug for ShortestPath<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShortestPath")
            .field("path", &self.path)
            .field("projection", &self.projection)
            .finish()
    }
}

/// The result of one rule.
pub enum Outcome<M: Model> {
    /// An `always` rule was true in every state that the search found.
    Holds,
    /// An `always` rule was false in at least one state. The shortest path ends in one of these
    /// states.
    Fails(ShortestPath<M>),
    /// A `sometimes` rule was true in at least one state. The shortest path ends in one of these
    /// states.
    Reached(ShortestPath<M>),
    /// A `sometimes` rule was false in every state that the search found.
    NotReached,
    /// An `at_end` rule checked nothing, because the search found no end state.
    NoEndState,
}

impl<M: Model> Outcome<M> {
    /// The shortest path of a failing or reached rule. `None` for a rule that holds or is not
    /// reached.
    pub fn shortest_path(&self) -> Option<&ShortestPath<M>> {
        match self {
            Outcome::Fails(shortest) | Outcome::Reached(shortest) => Some(shortest),
            Outcome::Holds | Outcome::NotReached | Outcome::NoEndState => None,
        }
    }
}

impl<M: Model> Clone for Outcome<M> {
    fn clone(&self) -> Self {
        match self {
            Outcome::Holds => Outcome::Holds,
            Outcome::Fails(shortest) => Outcome::Fails(shortest.clone()),
            Outcome::Reached(shortest) => Outcome::Reached(shortest.clone()),
            Outcome::NotReached => Outcome::NotReached,
            Outcome::NoEndState => Outcome::NoEndState,
        }
    }
}

impl<M: Model> PartialEq for Outcome<M> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Outcome::Holds, Outcome::Holds)
            | (Outcome::NotReached, Outcome::NotReached)
            | (Outcome::NoEndState, Outcome::NoEndState) => true,
            (Outcome::Fails(left), Outcome::Fails(right))
            | (Outcome::Reached(left), Outcome::Reached(right)) => left == right,
            _ => false,
        }
    }
}

impl<M: Model> fmt::Debug for Outcome<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Holds => formatter.write_str("Holds"),
            Outcome::Fails(shortest) => formatter.debug_tuple("Fails").field(shortest).finish(),
            Outcome::Reached(shortest) => formatter.debug_tuple("Reached").field(shortest).finish(),
            Outcome::NotReached => formatter.write_str("NotReached"),
            Outcome::NoEndState => formatter.write_str("NoEndState"),
        }
    }
}

/// A rule and its outcome in one run.
pub struct RuleResult<M: Model> {
    /// The rule's name.
    pub name: String,
    /// Where the rule must hold: everywhere, in at least one place, or in every end state.
    pub kind: RuleKind,
    /// The decision that the rule checks.
    pub decision: String,
    /// What the run must show for the rule.
    pub expectation: Expectation,
    /// What the search found.
    pub outcome: Outcome<M>,
}

impl<M: Model> Clone for RuleResult<M> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            kind: self.kind,
            decision: self.decision.clone(),
            expectation: self.expectation,
            outcome: self.outcome.clone(),
        }
    }
}

impl<M: Model> PartialEq for RuleResult<M> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.kind == other.kind
            && self.decision == other.decision
            && self.expectation == other.expectation
            && self.outcome == other.outcome
    }
}

impl<M: Model> fmt::Debug for RuleResult<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuleResult")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("expectation", &self.expectation)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

/// The limit that stopped a search before the search found every reachable state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitReached {
    /// States exist at more than this number of steps, and the search did not visit them.
    Depth(usize),
    /// The search stopped after finding this many states.
    States(usize),
    /// The search stopped at the end of this time budget.
    Time(Duration),
}

impl fmt::Display for LimitReached {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LimitReached::Depth(depth) => write!(formatter, "the depth limit of {depth} steps"),
            LimitReached::States(states) => {
                write!(formatter, "the limit of {states} states")
            }
            LimitReached::Time(budget) => write!(formatter, "the time budget of {budget:?}"),
        }
    }
}

/// The result of one [`Checker::run`](super::Checker::run).
///
/// Print it with `{}` for a readable summary. Use
/// [`assert_all_pass`](CheckReport::assert_all_pass) in a test, or
/// [`assert_all_pass_within_limits`](CheckReport::assert_all_pass_within_limits) for a bounded
/// check.
#[non_exhaustive]
pub struct CheckReport<M: Model> {
    /// The number of distinct states that the search found. When the model has canonical forms,
    /// this is the number of distinct canonical forms.
    pub states: usize,
    /// The number of steps from an initial state to the deepest state that the search found.
    pub depth: usize,
    /// The number of end states that the search found: states where no choice leads to a next
    /// state. A state that the search did not expand, because it stopped at a limit, is not an
    /// end state.
    pub end_states: usize,
    /// How long the search took.
    pub elapsed: Duration,
    /// The limits of the search.
    pub limits: Limits,
    /// The limit that stopped the search, or `None` when the search found every reachable state.
    pub limit_reached: Option<LimitReached>,
    /// One result for each rule, in the order of the rules in the checker.
    pub rules: Vec<RuleResult<M>>,
}

impl<M: Model> CheckReport<M> {
    /// True when the search found every reachable state. Then an `always` rule that holds is
    /// proven for this model, not only within the limits.
    pub fn is_complete(&self) -> bool {
        self.limit_reached.is_none()
    }

    /// The result of the rule `rule`, or `None` when the run has no rule with its name.
    pub fn rule(&self, rule: impl RuleId) -> Option<&RuleResult<M>> {
        self.rules.iter().find(|result| result.name == rule.name())
    }

    /// Asserts that the search found every reachable state, and that every rule passes, except
    /// the rules with an exception. A rule passes when it is an `always`, `never`, or `at_end` rule
    /// that holds, or a `sometimes` rule that is reached. When the assertion passes, the rules are
    /// proven for this model.
    ///
    /// When a limit stopped the search, the assertion fails, also when every rule passes within
    /// the limit. Then raise or remove the limit. When a bounded check is what the test means, use
    /// [`assert_all_pass_within_limits`](CheckReport::assert_all_pass_within_limits).
    ///
    /// An `at_end` rule also fails the assertion when the search found no end state: then the rule
    /// checks nothing.
    ///
    /// An exception is a "must". Add it to a [`RuleSet`](super::RuleSet) before the run:
    ///
    /// - A failing exception must fail. When it holds, the assertion fails.
    /// - An unreachable exception must not be reached. When it is reached, the assertion fails.
    ///
    /// When the assertion passes, it prints the report. To see the report, run
    /// `cargo test -- --nocapture`. When the assertion fails, it panics with every problem, the
    /// decision and shortest path of each rule that did not do what it must, and the full report.
    ///
    /// ```
    /// # use bitwarden_test::model_check::{Checker, Model, rules};
    /// # struct Counter { bound: u32 }
    /// # #[derive(Debug, PartialEq)]
    /// # struct CounterProjection { count: u32 }
    /// # impl Model for Counter {
    /// #     type State = u32;
    /// #     type Choice = ();
    /// #     type Projection = CounterProjection;
    /// #     type ChoiceProjection = ();
    /// #     fn initial_states(&self) -> Vec<u32> {
    /// #         vec![0]
    /// #     }
    /// #     fn choices(&self, _count: &u32) -> Vec<()> {
    /// #         vec![()]
    /// #     }
    /// #     fn apply(&self, count: &u32, _up: &()) -> Option<u32> {
    /// #         (*count < self.bound).then(|| count + 1)
    /// #     }
    /// #     fn project(&self, count: &u32) -> CounterProjection {
    /// #         CounterProjection { count: *count }
    /// #     }
    /// #     fn project_choice(&self, _choice: &Self::Choice) {}
    /// # }
    /// rules! { CounterRules for CounterProjection;
    ///     /// The counter stays below 3.
    ///     always below_three: |s| s.count < 3;
    ///     /// The counter can reach its bound. Without this, `below_three` could hold only because
    ///     /// the counter never counts up.
    ///     sometimes reaches_bound: |s| s.count == 5;
    /// }
    ///
    /// Checker::new(Counter { bound: 5 })
    ///     .rules(CounterRules::all_rules().with_failing_exception(CounterRules::BelowThree))
    ///     .run()
    ///     .assert_all_pass();
    /// ```
    #[track_caller]
    pub fn assert_all_pass(&self) {
        let limit = self.limit_reached.map(|limit| {
            let states = match self.states {
                1 => "1 state".to_owned(),
                states => format!("{states} states"),
            };
            format!(
                "The search stopped at {limit}, after it found {states}. So the rules are not \
                 proven for this model.\n\
                 - To prove the rules, raise or remove the limit.\n\
                 - When a bounded check is what the test means, call \
                 `assert_all_pass_within_limits()`."
            )
        });
        self.assert_no_problems(limit);
    }

    /// Asserts that every rule passes within the limits of the search, except the rules with an
    /// exception. Exceptions work as in [`assert_all_pass`](CheckReport::assert_all_pass).
    ///
    /// This is a bounded check, not a proof. A rule that passes within the limits can fail in a
    /// state that the search did not find. Use this assertion only when a bounded check is what
    /// the test means. The report marks each result "within limits".
    ///
    /// A limit can stop the search before it reaches any end state. Then an `at_end` rule with no
    /// end state passes, and the report says "no end state within limits".
    ///
    /// ```
    /// # use bitwarden_test::model_check::{Checker, Model, rules};
    /// # struct Counter;
    /// # #[derive(Debug, PartialEq)]
    /// # struct CounterProjection { count: u32 }
    /// # impl Model for Counter {
    /// #     type State = u32;
    /// #     type Choice = ();
    /// #     type Projection = CounterProjection;
    /// #     type ChoiceProjection = ();
    /// #     fn initial_states(&self) -> Vec<u32> {
    /// #         vec![0]
    /// #     }
    /// #     fn choices(&self, _count: &u32) -> Vec<()> {
    /// #         vec![()]
    /// #     }
    /// #     fn apply(&self, count: &u32, _up: &()) -> Option<u32> {
    /// #         count.checked_add(1)
    /// #     }
    /// #     fn project(&self, count: &u32) -> CounterProjection {
    /// #         CounterProjection { count: *count }
    /// #     }
    /// #     fn project_choice(&self, _choice: &Self::Choice) {}
    /// # }
    /// rules! { CounterRules for CounterProjection;
    ///     /// The counter stays below 1000 in the first 100 steps.
    ///     always below_thousand: |s| s.count < 1000;
    /// }
    ///
    /// Checker::new(Counter)
    ///     .rules(CounterRules::all_rules())
    ///     .max_depth(100)
    ///     .run()
    ///     .assert_all_pass_within_limits();
    /// ```
    #[track_caller]
    pub fn assert_all_pass_within_limits(&self) {
        self.assert_no_problems(None);
    }

    /// Panics with `limit` and the problems of the rules, or prints the report when there are none.
    #[track_caller]
    #[allow(
        clippy::print_stdout,
        reason = "the report is test output; the test harness captures it"
    )]
    fn assert_no_problems(&self, limit: Option<String>) {
        let problems = self.problems();
        if limit.is_none() && problems.is_empty() {
            println!("{self}");
            return;
        }
        let mut message = String::new();
        if let Some(limit) = limit {
            message.push_str(&limit);
            message.push_str("\n\n");
        }
        if !problems.is_empty() {
            message.push_str("Not every rule passes:\n");
            for problem in &problems {
                message.push_str("\n- ");
                message.push_str(problem);
                message.push('\n');
            }
            message.push('\n');
        }
        message.push_str(&self.to_string());
        panic!("{message}");
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for rule in &self.rules {
            let (name, decision) = (&rule.name, &rule.decision);
            match (&rule.outcome, rule.expectation) {
                (Outcome::Fails(shortest), Expectation::Pass) => problems.push(format!(
                    "`{name}` fails.\n  Decision: {decision}\n  Shortest failing path:\n{}",
                    indent(&shortest.path.to_string(), "    ")
                )),
                (Outcome::Holds, Expectation::Fail) => problems.push(format!(
                    "Expected `{name}` to fail, but it holds.\n  Decision: {decision}"
                )),
                (Outcome::NotReached, Expectation::Pass) => problems.push(format!(
                    "`{name}` is not reached: no state that the search found satisfies it.\n  \
                     Decision: {decision}"
                )),
                (Outcome::NoEndState, Expectation::Pass) if self.is_complete() => {
                    problems.push(format!(
                        "`{name}` checks nothing: the search found no end state.\n  \
                         Decision: {decision}"
                    ));
                }
                (Outcome::NoEndState, Expectation::Fail) => problems.push(format!(
                    "Expected `{name}` to fail, but the search found no end state.\n  \
                     Decision: {decision}"
                )),
                (Outcome::Reached(shortest), Expectation::NotReached) => problems.push(format!(
                    "Expected `{name}` not to be reached, but it is reached.\n  \
                     Decision: {decision}\n  Shortest path:\n{}",
                    indent(&shortest.path.to_string(), "    ")
                )),
                _ => {}
            }
        }
        problems
    }
}

impl<M: Model> fmt::Debug for CheckReport<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CheckReport")
            .field("states", &self.states)
            .field("depth", &self.depth)
            .field("end_states", &self.end_states)
            .field("elapsed", &self.elapsed)
            .field("limits", &self.limits)
            .field("limit_reached", &self.limit_reached)
            .field("rules", &self.rules)
            .finish()
    }
}

impl<M: Model> fmt::Display for CheckReport<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            formatter,
            "Model check: {} states, depth {}, {:.1?}.",
            self.states, self.depth, self.elapsed
        )?;
        match self.limit_reached {
            None => writeln!(formatter, "The search found every reachable state.")?,
            Some(limit) => writeln!(
                formatter,
                "The search stopped at {limit}. Results hold only within this limit."
            )?,
        }
        let width = self
            .rules
            .iter()
            .map(|rule| rule.name.len())
            .max()
            .unwrap_or(0);
        for rule in &self.rules {
            let verdict = match (&rule.outcome, self.limit_reached) {
                (Outcome::Holds, None) => "holds",
                (Outcome::Holds, Some(_)) => "holds within limits",
                (Outcome::Fails(_), _) => "FAILS",
                (Outcome::Reached(_), _) => "reached",
                (Outcome::NotReached, None) => "NOT REACHED",
                (Outcome::NotReached, Some(_)) => "NOT REACHED within limits",
                (Outcome::NoEndState, None) => "NO END STATE: the rule checks nothing",
                (Outcome::NoEndState, Some(_)) => "no end state within limits",
            };
            writeln!(
                formatter,
                "  {:<width$}  {verdict}",
                rule.name,
                width = width
            )?;
            if let Outcome::Fails(shortest) = &rule.outcome {
                write_shortest_failing_path(formatter, &rule.decision, shortest)?;
            }
        }
        Ok(())
    }
}

fn write_shortest_failing_path<M: Model>(
    formatter: &mut fmt::Formatter<'_>,
    decision: &str,
    shortest: &ShortestPath<M>,
) -> fmt::Result {
    writeln!(formatter, "    Decision: {decision}")?;
    writeln!(
        formatter,
        "    Shortest failing path ({} steps):",
        shortest.path.len()
    )?;
    for line in shortest.path.to_string().lines() {
        writeln!(formatter, "      {line}")?;
    }
    writeln!(formatter, "    Projection at the end:")?;
    for line in shortest.projection.lines() {
        writeln!(formatter, "      {line}")?;
    }
    Ok(())
}

fn indent(text: &str, prefix: &str) -> String {
    text.lines()
        .map(|line| format!("{prefix}{line}"))
        .collect::<Vec<_>>()
        .join("\n")
}
