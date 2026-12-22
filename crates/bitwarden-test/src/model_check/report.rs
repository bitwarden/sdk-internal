use std::{fmt, time::Duration};

use super::{Limits, Model, RuleKind};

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

/// A path that the search found for a rule, and the projection at the end of the path.
pub struct Example<M: Model> {
    /// A shortest path to a state that breaks the `always` rule or satisfies the `sometimes`
    /// rule.
    pub path: Path<M>,
    /// The `Debug` text of the projection at the end of the path.
    pub projection: String,
}

impl<M: Model> Clone for Example<M> {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            projection: self.projection.clone(),
        }
    }
}

impl<M: Model> PartialEq for Example<M> {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.projection == other.projection
    }
}

impl<M: Model> fmt::Debug for Example<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Example")
            .field("path", &self.path)
            .field("projection", &self.projection)
            .finish()
    }
}

/// The result of one rule.
pub enum Outcome<M: Model> {
    /// An `always` rule was true in every state that the search found.
    Holds,
    /// An `always` rule was false in at least one state. The example is a shortest path to one
    /// of these states.
    Fails(Example<M>),
    /// A `sometimes` rule was true in at least one state. The example is a shortest path to one
    /// of these states.
    Reached(Example<M>),
    /// A `sometimes` rule was false in every state that the search found.
    NotReached,
}

impl<M: Model> Outcome<M> {
    /// The example of a failing or reached rule. `None` for a rule that holds or is not
    /// reached.
    pub fn example(&self) -> Option<&Example<M>> {
        match self {
            Outcome::Fails(example) | Outcome::Reached(example) => Some(example),
            Outcome::Holds | Outcome::NotReached => None,
        }
    }
}

impl<M: Model> Clone for Outcome<M> {
    fn clone(&self) -> Self {
        match self {
            Outcome::Holds => Outcome::Holds,
            Outcome::Fails(example) => Outcome::Fails(example.clone()),
            Outcome::Reached(example) => Outcome::Reached(example.clone()),
            Outcome::NotReached => Outcome::NotReached,
        }
    }
}

impl<M: Model> PartialEq for Outcome<M> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Outcome::Holds, Outcome::Holds) | (Outcome::NotReached, Outcome::NotReached) => true,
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
            Outcome::Fails(example) => formatter.debug_tuple("Fails").field(example).finish(),
            Outcome::Reached(example) => formatter.debug_tuple("Reached").field(example).finish(),
            Outcome::NotReached => formatter.write_str("NotReached"),
        }
    }
}

/// A rule and its outcome in one run.
pub struct RuleResult<M: Model> {
    /// The rule's name.
    pub name: String,
    /// Whether the rule must hold in every reachable state or in at least one.
    pub kind: RuleKind,
    /// The spec decision that the rule checks.
    pub decision: String,
    /// What the search found.
    pub outcome: Outcome<M>,
}

impl<M: Model> Clone for RuleResult<M> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            kind: self.kind,
            decision: self.decision.clone(),
            outcome: self.outcome.clone(),
        }
    }
}

impl<M: Model> PartialEq for RuleResult<M> {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.kind == other.kind
            && self.decision == other.decision
            && self.outcome == other.outcome
    }
}

impl<M: Model> fmt::Debug for RuleResult<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuleResult")
            .field("name", &self.name)
            .field("kind", &self.kind)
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
/// Print it with `{}` for a readable summary. Use [`assert`](Report::assert) in a test.
#[non_exhaustive]
pub struct Report<M: Model> {
    /// The number of distinct states that the search found. When the model has canonical forms,
    /// this is the number of distinct canonical forms.
    pub states: usize,
    /// The number of steps from an initial state to the deepest state that the search found.
    pub depth: usize,
    /// How long the search took.
    pub elapsed: Duration,
    /// The limits of the search.
    pub limits: Limits,
    /// The limit that stopped the search, or `None` when the search found every reachable state.
    pub limit_reached: Option<LimitReached>,
    /// One result for each rule, in the order of the rules in the checker.
    pub rules: Vec<RuleResult<M>>,
}

impl<M: Model> Report<M> {
    /// True when the search found every reachable state. Then an `always` rule that holds is
    /// proven for this model, not only within the limits.
    pub fn is_complete(&self) -> bool {
        self.limit_reached.is_none()
    }

    /// The result of the rule with this name.
    pub fn rule(&self, name: &str) -> Option<&RuleResult<M>> {
        self.rules.iter().find(|rule| rule.name == name)
    }

    /// Starts an assertion on the outcomes of the rules. To finish it, call
    /// [`others_hold`](Expectations::others_hold).
    ///
    /// ```
    /// # use bitwarden_test::model_check::{Checker, Model, Rule, rules};
    /// # struct Counter { bound: u32 }
    /// # #[derive(Debug, PartialEq)]
    /// # struct CounterProjection { count: u32 }
    /// # impl Model for Counter {
    /// #     type State = u32;
    /// #     type Choice = ();
    /// #     type Projection = CounterProjection;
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
    /// # }
    /// # fn counter_rules() -> Vec<Rule<CounterProjection>> {
    /// #     rules! { for CounterProjection;
    /// #         /// The counter stays below 3.
    /// #         always below_three: |s| s.count < 3;
    /// #         /// The counter can reach its bound.
    /// #         sometimes reaches_bound: |s| s.count == 5;
    /// #     }
    /// # }
    /// # let report = Checker::new(Counter { bound: 5 }).rules(counter_rules()).run();
    /// report
    ///     .assert()
    ///     .fails(["below_three"])
    ///     .reaches(["reaches_bound"])
    ///     .others_hold();
    /// ```
    pub fn assert(&self) -> Expectations<'_, M> {
        Expectations {
            report: self,
            fails: Vec::new(),
            reaches: Vec::new(),
        }
    }
}

impl<M: Model> fmt::Debug for Report<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Report")
            .field("states", &self.states)
            .field("depth", &self.depth)
            .field("elapsed", &self.elapsed)
            .field("limits", &self.limits)
            .field("limit_reached", &self.limit_reached)
            .field("rules", &self.rules)
            .finish()
    }
}

impl<M: Model> fmt::Display for Report<M> {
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
            };
            writeln!(
                formatter,
                "  {:<width$}  {verdict}",
                rule.name,
                width = width
            )?;
            if let Outcome::Fails(example) = &rule.outcome {
                write_example(formatter, &rule.decision, "Shortest failing path", example)?;
            }
        }
        Ok(())
    }
}

fn write_example<M: Model>(
    formatter: &mut fmt::Formatter<'_>,
    decision: &str,
    heading: &str,
    example: &Example<M>,
) -> fmt::Result {
    writeln!(formatter, "    Decision: {decision}")?;
    writeln!(formatter, "    {heading} ({} steps):", example.path.len())?;
    for line in example.path.to_string().lines() {
        writeln!(formatter, "      {line}")?;
    }
    writeln!(formatter, "    Projection at the end:")?;
    for line in example.projection.lines() {
        writeln!(formatter, "      {line}")?;
    }
    Ok(())
}

/// An assertion on a [`Report`]. To start one, call [`Report::assert`].
///
/// List the `always` rules that must fail and the `sometimes` rules that must be reached. Then
/// call [`others_hold`](Expectations::others_hold). Every `always` rule that is not listed in
/// [`fails`](Expectations::fails) must hold.
#[must_use = "call `others_hold()` to run the assertion"]
pub struct Expectations<'report, M: Model> {
    report: &'report Report<M>,
    fails: Vec<String>,
    reaches: Vec<String>,
}

impl<M: Model> Expectations<'_, M> {
    /// These `always` rules must fail.
    pub fn fails<Name: AsRef<str>>(mut self, names: impl IntoIterator<Item = Name>) -> Self {
        self.fails
            .extend(names.into_iter().map(|name| name.as_ref().to_owned()));
        self
    }

    /// These `sometimes` rules must be reached.
    pub fn reaches<Name: AsRef<str>>(mut self, names: impl IntoIterator<Item = Name>) -> Self {
        self.reaches
            .extend(names.into_iter().map(|name| name.as_ref().to_owned()));
        self
    }

    /// Runs the assertion. The assertion passes when all of these conditions are true:
    ///
    /// - The rules listed in [`fails`](Expectations::fails) fail.
    /// - Every other `always` rule holds.
    /// - The rules listed in [`reaches`](Expectations::reaches) are reached.
    ///
    /// When the assertion passes, it prints the report. To see the report, run
    /// `cargo test -- --nocapture`. When the assertion fails, it panics with every problem, the
    /// decision and shortest path of each failing rule, and the full report.
    #[track_caller]
    #[allow(
        clippy::print_stdout,
        reason = "the report is test output; the test harness captures it"
    )]
    pub fn others_hold(self) {
        let problems = self.problems();
        if problems.is_empty() {
            println!("{}", self.report);
            return;
        }
        let mut message = String::from("The model check did not match the expectations:\n");
        for problem in &problems {
            message.push_str("\n- ");
            message.push_str(problem);
            message.push('\n');
        }
        message.push('\n');
        message.push_str(&self.report.to_string());
        panic!("{message}");
    }

    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for (names, kind, word) in [
            (&self.fails, RuleKind::Always, "fails"),
            (&self.reaches, RuleKind::Sometimes, "reaches"),
        ] {
            for name in names {
                match self.report.rule(name) {
                    None => problems.push(format!(
                        "`{name}` is listed in `{word}`, but no rule has this name."
                    )),
                    Some(rule) if rule.kind != kind => problems.push(format!(
                        "`{name}` is listed in `{word}`, but it is a {:?} rule.",
                        rule.kind
                    )),
                    Some(_) => {}
                }
            }
        }
        for rule in &self.report.rules {
            let listed_as_failing = self.fails.contains(&rule.name);
            match (&rule.outcome, listed_as_failing) {
                (Outcome::Holds, true) => problems.push(format!(
                    "`{}` was expected to fail, but it holds.\n  Decision: {}",
                    rule.name, rule.decision
                )),
                (Outcome::Fails(example), false) => problems.push(format!(
                    "`{}` fails.\n  Decision: {}\n  Shortest failing path:\n{}",
                    rule.name,
                    rule.decision,
                    indent(&example.path.to_string(), "    ")
                )),
                (Outcome::NotReached, _) if self.reaches.contains(&rule.name) => {
                    problems.push(format!(
                        "`{}` was expected to be reached, but no state satisfies it.\n  \
                         Decision: {}",
                        rule.name, rule.decision
                    ));
                }
                _ => {}
            }
        }
        problems
    }
}

fn indent(text: &str, prefix: &str) -> String {
    text.lines()
        .map(|line| format!("{prefix}{line}"))
        .collect::<Vec<_>>()
        .join("\n")
}
