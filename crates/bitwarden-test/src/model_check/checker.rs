use std::{collections::HashSet, time::Duration};

use super::{CheckReport, Model, Rule, search};

/// The limits of one search. When the search reaches a limit, its report says so. The results then
/// hold only within the limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The search does not take more than this many steps from an initial state.
    pub max_depth: Option<usize>,
    /// The search stops after finding this many distinct states.
    pub max_states: Option<usize>,
    /// The search stops after this much time. The checker reads the clock only between depths.
    /// So a run can take longer than the budget, by up to the time of one depth. A run that stops
    /// at this limit is not deterministic.
    pub time_budget: Option<Duration>,
}

impl Limits {
    /// The state limit of a [`Checker`] when you set no other state limit. With this limit, the
    /// search of a model with no upper bound on its states stops, and does not run until memory
    /// runs out.
    pub const DEFAULT_MAX_STATES: usize = 1_000_000;
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: None,
            max_states: Some(Self::DEFAULT_MAX_STATES),
            time_budget: None,
        }
    }
}

/// Checks rules over every reachable state of a [`Model`].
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
/// #     fn project_choice(&self, _up: &()) {}
/// # }
/// # rules! { CounterRules for CounterProjection;
/// #     /// The counter stays below 3.
/// #     always below_three: |s| s.count < 3;
/// #     /// The counter can reach its bound.
/// #     sometimes reaches_bound: |s| s.count == 5;
/// # }
/// Checker::new(Counter { bound: 5 })
///     .rules(CounterRules::all_rules().with_failing_exception(CounterRules::BelowThree))
///     .max_depth(12)
///     .run()
///     .assert_all_pass();
/// ```
///
/// The search is breadth first, one depth at a time, so every reported path is a shortest path.
/// The search computes the successors of each depth in parallel, and adds them in a fixed order.
/// So two runs with the same limits give the same report, unless a time budget stops them.
pub struct Checker<M: Model> {
    model: M,
    rules: Vec<Rule<M::Projection, M::ChoiceProjection>>,
    limits: Limits,
    threads: Option<usize>,
}

impl<M: Model> Checker<M> {
    /// A checker for `model` with no rules and the default [`Limits`].
    pub fn new(model: M) -> Self {
        Self {
            model,
            rules: Vec::new(),
            limits: Limits::default(),
            threads: None,
        }
    }

    /// Adds rules, for example a [`RuleSet`](super::RuleSet). Call it once for each rule set. All
    /// rule sets of a run read the same projection type, and the same choice projection type.
    pub fn rules(
        mut self,
        rules: impl IntoIterator<Item = Rule<M::Projection, M::ChoiceProjection>>,
    ) -> Self {
        self.rules.extend(rules);
        self
    }

    /// Adds one rule.
    pub fn rule(mut self, rule: Rule<M::Projection, M::ChoiceProjection>) -> Self {
        self.rules.push(rule);
        self
    }

    /// Takes no more than `steps` steps from an initial state.
    pub fn max_depth(mut self, steps: usize) -> Self {
        self.limits.max_depth = Some(steps);
        self
    }

    /// Stops after finding `states` distinct states.
    pub fn max_states(mut self, states: usize) -> Self {
        self.limits.max_states = Some(states);
        self
    }

    /// Removes the state limit, including the default one.
    pub fn unlimited_states(mut self) -> Self {
        self.limits.max_states = None;
        self
    }

    /// Stops after `budget`. See [`Limits::time_budget`].
    pub fn time_budget(mut self, budget: Duration) -> Self {
        self.limits.time_budget = Some(budget);
        self
    }

    /// Replaces all limits.
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Runs the search on its own pool of `threads` threads. By default, the search uses the
    /// global rayon pool. The report does not depend on the number of threads.
    pub fn threads(mut self, threads: usize) -> Self {
        self.threads = Some(threads);
        self
    }

    /// Runs the search and returns the report.
    ///
    /// # Panics
    ///
    /// Panics in these cases:
    ///
    /// - Two rules have the same name.
    /// - Rayon cannot build the thread pool.
    /// - [`Model::apply`] is not deterministic.
    pub fn run(&self) -> CheckReport<M> {
        let mut names = HashSet::new();
        for rule in &self.rules {
            assert!(
                names.insert(rule.name()),
                "two rules are named `{}`; rule names must be unique",
                rule.name()
            );
        }
        match self.threads {
            None => search::run(&self.model, &self.rules, self.limits),
            Some(threads) => rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .expect("the model checker's thread pool should build")
                .install(|| search::run(&self.model, &self.rules, self.limits)),
        }
    }
}
