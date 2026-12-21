use std::{collections::BinaryHeap, fmt, future::Future};

use super::{Model, Path, fingerprint::fingerprint_with_seed};

/// The real system behind a model. [`replay`] drives it step by step.
///
/// An implementation contains the real component and the environment that it runs in. The
/// environment can be real or fake. [`apply`](RealSystem::apply) makes one choice happen for
/// real. [`snapshot`](RealSystem::snapshot) reads the same snapshot type that the rules read.
///
/// Both methods return plain futures, so any async runtime can drive them. A tokio test with a
/// paused clock works. The futures can sleep and spawn tasks.
pub trait RealSystem<M: Model> {
    /// Makes `choice` happen in the real system. Returns when
    /// [`snapshot`](RealSystem::snapshot) can see all effects of the choice.
    fn apply(&mut self, choice: &M::Choice) -> impl Future<Output = ()>;

    /// Reads the real system's current snapshot.
    fn snapshot(&mut self) -> impl Future<Output = M::Snapshot>;
}

/// Drives `path` through the model and the real system at the same time. Compares their
/// snapshots before the first step and after each step.
///
/// The model calculates each state again from `path.initial`, so a path made by hand also works.
/// The real system must start in the state that matches `path.initial`.
pub async fn replay<M, System>(
    model: &M,
    system: &mut System,
    path: &Path<M>,
) -> Result<(), ReplayError>
where
    M: Model,
    M::Snapshot: PartialEq,
    System: RealSystem<M>,
{
    let mut state = path.initial.clone();
    compare(path, 0, &model.snapshot(&state), system.snapshot().await)?;
    for (index, step) in path.steps.iter().enumerate() {
        let Some(next) = model.apply(&state, &step.choice) else {
            return Err(ReplayError {
                step: index + 1,
                path: path.to_string(),
                kind: ReplayErrorKind::ImpossibleChoice,
            });
        };
        state = next;
        system.apply(&step.choice).await;
        compare(
            path,
            index + 1,
            &model.snapshot(&state),
            system.snapshot().await,
        )?;
    }
    Ok(())
}

/// Replays every path in `paths`. For each path, `start` makes a new real system from the initial
/// state of the path. Stops at the first mismatch.
///
/// ```
/// # use bitwarden_test::model_check::{Model, Paths, RealSystem, replay_all};
/// # struct Counter { bound: u32 }
/// # #[derive(Debug, PartialEq)]
/// # struct CounterSnapshot { count: u32 }
/// # impl Model for Counter {
/// #     type State = u32;
/// #     type Choice = ();
/// #     type Snapshot = CounterSnapshot;
/// #     fn initial_states(&self) -> Vec<u32> {
/// #         vec![0]
/// #     }
/// #     fn choices(&self, _count: &u32, choices: &mut Vec<()>) {
/// #         choices.push(());
/// #     }
/// #     fn apply(&self, count: &u32, _up: &()) -> Option<u32> {
/// #         (*count < self.bound).then(|| count + 1)
/// #     }
/// #     fn snapshot(&self, count: &u32) -> CounterSnapshot {
/// #         CounterSnapshot { count: *count }
/// #     }
/// # }
/// # struct RealCounter { count: u32 }
/// # impl RealCounter {
/// #     async fn start() -> Self {
/// #         RealCounter { count: 0 }
/// #     }
/// # }
/// # impl RealSystem<Counter> for RealCounter {
/// #     async fn apply(&mut self, _up: &()) {
/// #         self.count += 1;
/// #     }
/// #     async fn snapshot(&mut self) -> CounterSnapshot {
/// #         CounterSnapshot { count: self.count }
/// #     }
/// # }
/// # let model = Counter { bound: 5 };
/// # futures::executor::block_on(async {
/// replay_all(&model, Paths::up_to_depth(&model, 4), async |_initial| RealCounter::start().await)
///     .await
///     .unwrap();
/// # });
/// ```
pub async fn replay_all<M, System, Start>(
    model: &M,
    paths: impl IntoIterator<Item = Path<M>>,
    mut start: Start,
) -> Result<(), ReplayError>
where
    M: Model,
    M::Snapshot: PartialEq,
    System: RealSystem<M>,
    Start: AsyncFnMut(&M::State) -> System,
{
    for path in paths {
        let mut system = start(&path.initial).await;
        replay(model, &mut system, &path).await?;
    }
    Ok(())
}

fn compare<M: Model>(
    path: &Path<M>,
    step: usize,
    expected: &M::Snapshot,
    actual: M::Snapshot,
) -> Result<(), ReplayError>
where
    M::Snapshot: PartialEq,
{
    if *expected == actual {
        return Ok(());
    }
    Err(ReplayError {
        step,
        path: path.to_string(),
        kind: ReplayErrorKind::Snapshot {
            diff: line_diff(&format!("{expected:#?}"), &format!("{actual:#?}")),
        },
    })
}

/// The real system and the model disagree on a path.
///
/// The `Debug` and `Display` output is a readable report. So `replay(..).await.unwrap()` in a
/// test prints the path and the difference.
pub struct ReplayError {
    /// The step after which the two disagree. 0 means before the first step.
    pub step: usize,
    /// The path, as numbered steps.
    pub path: String,
    /// What went wrong.
    pub kind: ReplayErrorKind,
}

/// The kind of a [`ReplayError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayErrorKind {
    /// The snapshots are different. The diff marks lines that only the model has with `-`, and
    /// lines that only the real system has with `+`.
    Snapshot {
        /// A line diff of the pretty `Debug` text of the two snapshots.
        diff: String,
    },
    /// The model rejects a choice on the path.
    ImpossibleChoice,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ReplayErrorKind::Snapshot { diff } => {
                let when = if self.step == 0 {
                    "before the first step".to_owned()
                } else {
                    format!("after step {}", self.step)
                };
                writeln!(formatter, "The real system and the model disagree {when}.")?;
                writeln!(formatter, "Path:")?;
                write_indented(formatter, &self.path)?;
                writeln!(formatter, "Snapshot (- model, + real system):")?;
                write_indented(formatter, diff)
            }
            ReplayErrorKind::ImpossibleChoice => {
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

impl fmt::Debug for ReplayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter)?;
        fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for ReplayError {}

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
    while i < left.len() || j < right.len() {
        if i < left.len() && j < right.len() && left[i] == right[j] {
            lines.push(format!("  {}", left[i]));
            i += 1;
            j += 1;
        } else if i < left.len() && (j == right.len() || common[i + 1][j] >= common[i][j + 1]) {
            lines.push(format!("- {}", left[i]));
            i += 1;
        } else {
            lines.push(format!("+ {}", right[j]));
            j += 1;
        }
    }
    lines.join("\n")
}

/// Every path of a model up to a depth, for replay against the real system.
///
/// A path ends at the depth limit, or earlier in a state where no choice is possible. The list
/// does not contain the shorter paths that are the start of a longer path. A replay of the long
/// path compares the snapshot after every step, so it also checks each of these shorter paths.
///
/// The number of paths grows fast with the depth. To keep a deterministic sample, use
/// [`sample`](Paths::sample).
///
/// ```
/// # use bitwarden_test::model_check::{Model, Paths, RealSystem, replay};
/// # struct Counter { bound: u32 }
/// # #[derive(Debug, PartialEq)]
/// # struct CounterSnapshot { count: u32 }
/// # impl Model for Counter {
/// #     type State = u32;
/// #     type Choice = ();
/// #     type Snapshot = CounterSnapshot;
/// #     fn initial_states(&self) -> Vec<u32> {
/// #         vec![0]
/// #     }
/// #     fn choices(&self, _count: &u32, choices: &mut Vec<()>) {
/// #         choices.push(());
/// #     }
/// #     fn apply(&self, count: &u32, _up: &()) -> Option<u32> {
/// #         (*count < self.bound).then(|| count + 1)
/// #     }
/// #     fn snapshot(&self, count: &u32) -> CounterSnapshot {
/// #         CounterSnapshot { count: *count }
/// #     }
/// # }
/// # struct RealCounter { count: u32 }
/// # impl RealCounter {
/// #     async fn start() -> Self {
/// #         RealCounter { count: 0 }
/// #     }
/// # }
/// # impl RealSystem<Counter> for RealCounter {
/// #     async fn apply(&mut self, _up: &()) {
/// #         self.count += 1;
/// #     }
/// #     async fn snapshot(&mut self) -> CounterSnapshot {
/// #         CounterSnapshot { count: self.count }
/// #     }
/// # }
/// # let model = Counter { bound: 5 };
/// # futures::executor::block_on(async {
/// for path in Paths::up_to_depth(&model, 4).sample(200) {
///     let mut system = RealCounter::start().await;
///     replay(&model, &mut system, &path).await.unwrap();
/// }
/// # });
/// ```
pub struct Paths<'model, M: Model> {
    model: &'model M,
    max_depth: usize,
    sample: Option<usize>,
    seed: u64,
}

impl<'model, M: Model> Paths<'model, M> {
    /// Every path of `model` with up to `max_depth` steps.
    pub fn up_to_depth(model: &'model M, max_depth: usize) -> Self {
        Self {
            model,
            max_depth,
            sample: None,
            seed: 0,
        }
    }

    /// Keeps a maximum of `count` paths. The sample depends only on the model, the depth, and the
    /// [`seed`](Paths::seed). So every run picks the same paths.
    pub fn sample(mut self, count: usize) -> Self {
        self.sample = Some(count);
        self
    }

    /// Sets the seed, which picks a different deterministic sample. The default seed is 0.
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// Lists the paths in depth-first order of the choices of the model.
    pub fn list(self) -> Vec<Path<M>> {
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
            let mut choices = Vec::new();
            self.model.choices(path.end_state(), &mut choices);
            let mut extended = false;
            for choice in choices {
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

impl<M: Model> IntoIterator for Paths<'_, M> {
    type Item = Path<M>;
    type IntoIter = std::vec::IntoIter<Path<M>>;

    fn into_iter(self) -> Self::IntoIter {
        self.list().into_iter()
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
