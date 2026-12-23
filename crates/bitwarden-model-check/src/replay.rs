use std::{any::Any, collections::BinaryHeap, fmt, future::Future, panic::AssertUnwindSafe};

use futures::FutureExt;

use super::{CheckReport, Model, Path, fingerprint::fingerprint_with_seed};

/// The real system that a model describes, as the replayer drives it. The replayer starts a new
/// real system for each path.
///
/// You do not implement this trait. Build a system with one of these types:
///
/// - [`RealWorld`](super::RealWorld), for a [`World`](super::World).
/// - [`RealModel`](super::RealModel), for a model that you write by hand.
///
/// A test passes the system to [`Replayer::new`]. A function can return
/// `impl System<Checked>`, with `Checked` a type parameter of the function. Then the same system
/// replays every model with the same projection.
pub trait System<M: Model> {
    /// Starts a new real system, and drives `path` through `model` and the real system at the same
    /// time. Compares their projections before the first step and after each step.
    fn replay(&self, model: &M, path: &Path<M>) -> impl Future<Output = Result<(), Mismatch>>;
}

/// One real system that a [`RealWorld`](super::RealWorld) or a [`RealModel`](super::RealModel)
/// started, for the replay of one path.
pub(super) trait RunningSystem<M: Model> {
    /// Makes `choice` happen in the real system. Returns when
    /// [`project`](RunningSystem::project) can see all effects of the choice.
    fn apply(&mut self, choice: &M::Choice) -> impl Future<Output = ()>;

    /// Reads the projection of the real system.
    fn project(&mut self) -> impl Future<Output = M::Projection>;
}

/// Replays paths of a model against the real system, and reports where they disagree. It has the
/// same shape as the [`Checker`](super::Checker): build it, run it, and assert on the report.
///
/// ```
/// # use bitwarden_model_check::{Finite, RealWorld, Replayer, World};
/// #[derive(Clone, Debug, PartialEq, Eq, Hash)]
/// enum Light {
///     Off,
///     On,
/// }
///
/// #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
/// struct Press;
///
/// fn toggle(light: &Light, _press: &Press) -> Light {
///     match light {
///         Light::Off => Light::On,
///         Light::On => Light::Off,
///     }
/// }
///
/// /// The real light: a switch that the user presses.
/// struct Switch {
///     on: bool,
/// }
///
/// let world = World::single(Light::Off, toggle).state_as_projection();
/// let real = RealWorld::new(async || Switch { on: false })
///     .handle_input(async |switch, _press: &Press| switch.on = !switch.on)
///     .project_with(async |switch| if switch.on { Light::On } else { Light::Off });
///
/// # futures::executor::block_on(async {
/// Replayer::new(world, real)
///     .max_depth(4)
///     .run()
///     .await
///     .assert_all_match();
/// # });
/// ```
///
/// The replayer replays these paths:
///
/// - Every path of up to [`max_depth`](Replayer::max_depth) steps, or a deterministic
///   [`sample`](Replayer::sample) of them.
/// - The paths of a checker report, added with [`paths_from`](Replayer::paths_from).
pub struct Replayer<M: Model, Real> {
    model: M,
    real: Real,
    max_depth: usize,
    sample: Option<usize>,
    seed: u64,
    report_paths: Vec<Path<M>>,
}

impl<M: Model, Real: System<M>> Replayer<M, Real> {
    /// The depth when the test sets none.
    ///
    /// The [`Checker`](super::Checker) has no depth limit by default: it visits each state once,
    /// and its state limit bounds the search. The replayer replays paths, and the number of paths
    /// grows exponentially with the depth. So the replayer needs a depth limit by default.
    pub const DEFAULT_MAX_DEPTH: usize = 8;

    /// A replayer for `model` and the real system `real`, with every path of up to
    /// [`DEFAULT_MAX_DEPTH`](Replayer::DEFAULT_MAX_DEPTH) steps.
    pub fn new(model: M, real: Real) -> Self {
        Self {
            model,
            real,
            max_depth: Self::DEFAULT_MAX_DEPTH,
            sample: None,
            seed: 0,
            report_paths: Vec::new(),
        }
    }

    /// Replays every path of up to `steps` steps. A path that ends earlier, in a state with no
    /// choices, is replayed too. The number of paths grows fast with the depth.
    pub fn max_depth(mut self, steps: usize) -> Self {
        self.max_depth = steps;
        self
    }

    /// Replays a maximum of `count` of the paths up to the depth. The sample depends only on the
    /// model, the depth, and the [`seed`](Replayer::seed). So every run picks the same paths.
    pub fn sample(mut self, count: usize) -> Self {
        self.sample = Some(count);
        self
    }

    /// Sets the seed, which picks a different deterministic sample. The default seed is 0.
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Also replays the path of each failing and each reached rule in `report`. So the real
    /// system must show each failure that the checker found, at any depth.
    pub fn paths_from(mut self, report: &CheckReport<M>) -> Self {
        self.report_paths.extend(
            report
                .rules
                .iter()
                .filter_map(|rule| rule.outcome.shortest_path())
                .map(|shortest| shortest.path.clone()),
        );
        self
    }

    /// Replays every path, each one on a new real system, and returns the report.
    pub async fn run(&self) -> ReplayReport {
        let mut paths = Paths {
            model: &self.model,
            max_depth: self.max_depth,
            sample: self.sample,
            seed: self.seed,
        }
        .list();
        paths.extend(self.report_paths.iter().cloned());
        let mut report = ReplayReport {
            paths: paths.len(),
            mismatches: Vec::new(),
        };
        for path in &paths {
            if let Err(mismatch) = self.real.replay(&self.model, path).await {
                report.mismatches.push(mismatch);
            }
        }
        report
    }
}

/// The result of one [`Replayer::run`].
///
/// Print it with `{}` for a readable summary. Use
/// [`assert_all_match`](ReplayReport::assert_all_match) in a test.
#[non_exhaustive]
pub struct ReplayReport {
    /// The number of paths that the replayer replayed.
    pub paths: usize,
    /// One mismatch for each path where the real system and the model disagree, in the order of
    /// the paths.
    pub mismatches: Vec<Mismatch>,
}

impl ReplayReport {
    /// The number of other mismatches that the report lists, one line each, after the first one.
    const MAX_OTHER_MISMATCHES: usize = 10;

    /// Asserts that the real system and the model agree on every path.
    ///
    /// When the assertion passes, it prints the report: one line. To see it, run
    /// `cargo test -- --nocapture`. When the assertion fails, it panics with the report: the first
    /// mismatch in full, and one line for each of up to 10 other mismatches. One mismatch in full
    /// is often enough to find the cause, and the other lines show how far it reaches.
    #[track_caller]
    #[allow(
        clippy::print_stdout,
        reason = "the report is test output; the test harness captures it"
    )]
    pub fn assert_all_match(&self) {
        if self.mismatches.is_empty() {
            print!("{self}");
            return;
        }
        panic!("\n{self}");
    }
}

impl fmt::Display for ReplayReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some((first, others)) = self.mismatches.split_first() else {
            return writeln!(
                formatter,
                "Replay: the real system matches the model on all {} paths.",
                self.paths
            );
        };
        writeln!(
            formatter,
            "Replay: the real system and the model disagree on {} of {} paths. The first one:",
            self.mismatches.len(),
            self.paths
        )?;
        fmt::Display::fmt(first, formatter)?;
        if others.is_empty() {
            return Ok(());
        }
        writeln!(formatter, "The other paths where they disagree:")?;
        for mismatch in others.iter().take(Self::MAX_OTHER_MISMATCHES) {
            writeln!(formatter, "  - {}", mismatch.summary())?;
        }
        if others.len() > Self::MAX_OTHER_MISMATCHES {
            writeln!(
                formatter,
                "  - and {} more.",
                others.len() - Self::MAX_OTHER_MISMATCHES
            )?;
        }
        Ok(())
    }
}

impl fmt::Debug for ReplayReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter)?;
        fmt::Display::fmt(self, formatter)
    }
}

/// Drives `path` through the model and the real system at the same time. Compares their
/// projections before the first step and after each step. The model calculates each state again
/// from `path.initial`.
///
/// A panic in the real system is a mismatch too. For example, a test double panics when it cannot
/// make a choice of the path happen.
pub(super) async fn replay_path<M>(
    model: &M,
    system: &mut impl RunningSystem<M>,
    path: &Path<M>,
) -> Result<(), Mismatch>
where
    M: Model,
    M::Projection: PartialEq,
{
    let mut state = path.initial.clone();
    let actual = catch_panic(path, 0, system.project()).await?;
    compare(path, 0, &model.project(&state), actual)?;
    for (index, step) in path.steps.iter().enumerate() {
        let Some(next) = model.apply(&state, &step.choice) else {
            return Err(Mismatch {
                step: index + 1,
                path: path.to_string(),
                kind: MismatchKind::ImpossibleChoice,
            });
        };
        state = next;
        catch_panic(path, index + 1, system.apply(&step.choice)).await?;
        let actual = catch_panic(path, index + 1, system.project()).await?;
        compare(path, index + 1, &model.project(&state), actual)?;
    }
    Ok(())
}

/// Runs `future`. Returns a mismatch at `step` when it panics.
async fn catch_panic<M: Model, Output>(
    path: &Path<M>,
    step: usize,
    future: impl Future<Output = Output>,
) -> Result<Output, Mismatch> {
    AssertUnwindSafe(future)
        .catch_unwind()
        .await
        .map_err(|payload| Mismatch {
            step,
            path: path.to_string(),
            kind: MismatchKind::Panic {
                message: panic_message(payload.as_ref()),
            },
        })
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "(no message)".to_owned()
    }
}

fn compare<M: Model>(
    path: &Path<M>,
    step: usize,
    expected: &M::Projection,
    actual: M::Projection,
) -> Result<(), Mismatch>
where
    M::Projection: PartialEq,
{
    if *expected == actual {
        return Ok(());
    }
    Err(Mismatch {
        step,
        path: path.to_string(),
        kind: MismatchKind::Projection {
            diff: line_diff(&format!("{expected:#?}"), &format!("{actual:#?}")),
        },
    })
}

/// The real system and the model disagree on a path.
///
/// The `Display` output is a readable report of the path and the difference.
pub struct Mismatch {
    /// The step after which the two disagree. 0 means before the first step.
    pub step: usize,
    /// The path, as numbered steps.
    pub path: String,
    /// What went wrong.
    pub kind: MismatchKind,
}

/// The kind of a [`Mismatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MismatchKind {
    /// The projections are different. The diff marks lines that only the model has with `-`, and
    /// lines that only the real system has with `+`.
    Projection {
        /// A line diff of the pretty `Debug` text of the two projections.
        diff: String,
    },
    /// The real system panics at the step. For example, a test double cannot make the choice of
    /// the step happen, because the real system did something else before.
    Panic {
        /// The panic message.
        message: String,
    },
    /// The model rejects a choice on the path.
    ImpossibleChoice,
}

impl Mismatch {
    /// The step and the path in one line. For example:
    /// `after step 2: 1. count up; 2. reset to 0; 3. count up`.
    fn summary(&self) -> String {
        let when = match self.kind {
            MismatchKind::Projection { .. } if self.step == 0 => "before the first step".to_owned(),
            MismatchKind::Projection { .. } => format!("after step {}", self.step),
            MismatchKind::Panic { .. } if self.step == 0 => {
                "a panic before the first step".to_owned()
            }
            MismatchKind::Panic { .. } => format!("a panic at step {}", self.step),
            MismatchKind::ImpossibleChoice => format!("the model rejects step {}", self.step),
        };
        let steps: Vec<&str> = self.path.lines().map(str::trim).collect();
        format!("{when}: {}", steps.join("; "))
    }
}

impl fmt::Display for Mismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            MismatchKind::Projection { diff } => {
                let when = if self.step == 0 {
                    "before the first step".to_owned()
                } else {
                    format!("after step {}", self.step)
                };
                writeln!(formatter, "The real system and the model disagree {when}.")?;
                writeln!(formatter, "Path:")?;
                write_indented(formatter, &self.path)?;
                writeln!(formatter, "Projection (- model, + real system):")?;
                write_indented(formatter, diff)
            }
            MismatchKind::Panic { message } => {
                let when = if self.step == 0 {
                    "before the first step".to_owned()
                } else {
                    format!("at step {}", self.step)
                };
                writeln!(formatter, "The real system panics {when}.")?;
                writeln!(formatter, "Path:")?;
                write_indented(formatter, &self.path)?;
                writeln!(formatter, "Panic:")?;
                write_indented(formatter, message)
            }
            MismatchKind::ImpossibleChoice => {
                writeln!(
                    formatter,
                    "The model rejects step {} of the path.",
                    self.step
                )?;
                writeln!(formatter, "Path:")?;
                write_indented(formatter, &self.path)
            }
        }
    }
}

impl fmt::Debug for Mismatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter)?;
        fmt::Display::fmt(self, formatter)
    }
}

fn write_indented(formatter: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    for line in text.lines() {
        writeln!(formatter, "  {line}")?;
    }
    Ok(())
}

/// A line diff based on the longest common subsequence. Each line of the diff starts with one of
/// these prefixes:
///
/// - Two spaces for a line in both texts.
/// - `- ` for a line only in `expected`.
/// - `+ ` for a line only in `actual`.
fn line_diff(expected: &str, actual: &str) -> String {
    let left: Vec<&str> = expected.lines().collect();
    let right: Vec<&str> = actual.lines().collect();
    // common[i][j] is the length of the longest common subsequence of left[i..] and right[j..].
    let mut common = vec![vec![0usize; right.len() + 1]; left.len() + 1];
    for i in (0..left.len()).rev() {
        for j in (0..right.len()).rev() {
            common[i][j] = if left[i] == right[j] {
                common[i + 1][j + 1] + 1
            } else {
                common[i + 1][j].max(common[i][j + 1])
            };
        }
    }
    let mut lines = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < left.len() && j < right.len() {
        if left[i] == right[j] {
            lines.push(format!("  {}", left[i]));
            i += 1;
            j += 1;
        } else if common[i + 1][j] >= common[i][j + 1] {
            lines.push(format!("- {}", left[i]));
            i += 1;
        } else {
            lines.push(format!("+ {}", right[j]));
            j += 1;
        }
    }
    // At most one side still has lines.
    lines.extend(left[i..].iter().map(|line| format!("- {line}")));
    lines.extend(right[j..].iter().map(|line| format!("+ {line}")));
    lines.join("\n")
}

/// Every path of a model up to a depth, or a deterministic sample of them.
///
/// A path ends at the depth limit, or earlier in a state where no choice is possible. The list
/// does not contain the shorter paths that are the start of a longer path. A replay of the long
/// path compares the projection after every step, so it also checks each of these shorter paths.
struct Paths<'model, M: Model> {
    model: &'model M,
    max_depth: usize,
    /// The maximum number of paths, or `None` for every path.
    sample: Option<usize>,
    /// Picks the sample. Every run with the same seed picks the same paths.
    seed: u64,
}

impl<'model, M: Model> Paths<'model, M> {
    /// Lists the paths in depth-first order of the choices of the model.
    fn list(self) -> Vec<Path<M>> {
        let mut collector = Collector {
            sample: self.sample,
            seed: self.seed,
            next_order: 0,
            kept: BinaryHeap::new(),
        };
        for initial in self.model.initial_states() {
            let mut path = Path::new(initial);
            self.walk(&mut path, &mut collector);
        }
        let mut kept = collector.kept.into_vec();
        kept.sort_by_key(|entry| entry.order);
        kept.into_iter().map(|entry| entry.path).collect()
    }

    fn walk(&self, path: &mut Path<M>, collector: &mut Collector<M>) {
        if path.len() < self.max_depth {
            let mut extended = false;
            for choice in self.model.choices(path.end_state()) {
                if let Some(next) = self.model.apply(path.end_state(), &choice) {
                    extended = true;
                    path.push(self.model, choice, next);
                    self.walk(path, collector);
                    path.steps.pop();
                }
            }
            if extended {
                return;
            }
        }
        collector.offer(path);
    }
}

/// Keeps every path, or the `sample` paths with the smallest seeded fingerprints.
struct Collector<M: Model> {
    sample: Option<usize>,
    seed: u64,
    next_order: usize,
    kept: BinaryHeap<Kept<M>>,
}

impl<M: Model> Collector<M> {
    fn offer(&mut self, path: &Path<M>) {
        let order = self.next_order;
        self.next_order += 1;
        let choices: Vec<&M::Choice> = path.choices().collect();
        let rank = fingerprint_with_seed(self.seed, &choices);
        if let Some(sample) = self.sample
            && self.kept.len() >= sample
        {
            match self.kept.peek() {
                Some(largest) if (rank, order) < (largest.rank, largest.order) => {
                    self.kept.pop();
                }
                _ => return,
            }
        }
        self.kept.push(Kept {
            rank,
            order,
            path: path.clone(),
        });
    }
}

/// A kept path, ordered by its rank. So the top of the heap is the first path to remove.
struct Kept<M: Model> {
    rank: u64,
    order: usize,
    path: Path<M>,
}

impl<M: Model> PartialEq for Kept<M> {
    fn eq(&self, other: &Self) -> bool {
        (self.rank, self.order) == (other.rank, other.order)
    }
}

impl<M: Model> Eq for Kept<M> {}

impl<M: Model> PartialOrd for Kept<M> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<M: Model> Ord for Kept<M> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.rank, self.order).cmp(&(other.rank, other.order))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A counter from 0 to `bound`. It counts up below the bound, and resets to 0 above 0.
    struct Counter {
        bound: u8,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    enum Choice {
        Up,
        Reset,
    }

    impl Model for Counter {
        type State = u8;
        type Choice = Choice;
        type Projection = u8;
        type ChoiceProjection = ();

        fn initial_states(&self) -> Vec<u8> {
            vec![0]
        }

        fn choices(&self, _count: &u8) -> Vec<Choice> {
            vec![Choice::Up, Choice::Reset]
        }

        fn apply(&self, count: &u8, choice: &Choice) -> Option<u8> {
            match choice {
                Choice::Up => (*count < self.bound).then(|| count + 1),
                Choice::Reset => (*count > 0).then_some(0),
            }
        }

        fn project(&self, count: &u8) -> u8 {
            *count
        }

        fn project_choice(&self, _choice: &Self::Choice) {}
    }

    fn paths(model: &Counter, max_depth: usize, sample: Option<usize>) -> Vec<Path<Counter>> {
        Paths {
            model,
            max_depth,
            sample,
            seed: 0,
        }
        .list()
    }

    #[test]
    fn paths_up_to_a_depth_are_every_choice_sequence_in_depth_first_order() {
        let paths = paths(&Counter { bound: 2 }, 6, None);

        // At 0, the only possible choice is to count up. At 1, both choices are possible. At 2,
        // only the reset is possible. So from 0, there are 5 sequences of six steps.
        assert_eq!(paths.len(), 5);
        assert!(paths.iter().all(|path| path.len() == 6));
        assert_eq!(
            paths[0].choices().cloned().collect::<Vec<_>>(),
            [
                Choice::Up,
                Choice::Up,
                Choice::Reset,
                Choice::Up,
                Choice::Up,
                Choice::Reset
            ]
        );
    }

    #[test]
    fn a_sample_is_a_deterministic_subset() {
        let model = Counter { bound: 3 };
        let all = paths(&model, 8, None);
        let sample = paths(&model, 8, Some(4));

        assert!(all.len() > 4);
        assert_eq!(sample.len(), 4);
        assert_eq!(sample, paths(&model, 8, Some(4)));
        assert!(sample.iter().all(|path| all.contains(path)));
        assert_eq!(paths(&model, 8, Some(all.len() + 1)), all);
    }
}
