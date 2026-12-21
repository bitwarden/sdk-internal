# Model check

A model checker for components written as plain state machines. It explores every order in which
things can happen, up to stated limits, and checks rules in every state it reaches. It is for tests
only: production code never depends on it.

It lives behind the `model-check` feature of `bitwarden-test`:

```toml
[dev-dependencies]
bitwarden-test = { workspace = true, features = ["model-check"] }
```

Everything is in one module: `use bitwarden_test::model_check::{...}`.

## What a component needs

The checker can check a component that meets three conditions:

1. **One pure step.** The component's logic is a function that takes the current state and one thing
   that happens (a call, a frame that arrives, a timer that fires) and returns the next state. The
   same state and input always give the same result.
2. **Plain-data state.** The state is a value that can be cloned, compared, and hashed: no tasks,
   channels, locks, or handles inside it.
3. **Time and randomness are inputs.** A timer firing is a choice, not a clock reading. A random
   value comes in with the input or from a seeded source in the state.

A component that keeps its I/O in a thin driver around such a core meets all three. The checker
explores the core; [replay](#replay-against-the-real-system) ties the driver to the model.

## A complete example

The test file below checks a door with a lock. It has four parts:

- **The component**: the door's `step` function. In real code this lives in the production crate.
- **The model**: implements [`Model`] around the real step function. The model owns only the
  environment, here a person who tries every action.
- **The rules**: what must always hold, and what must be reachable. Each rule's doc comment is the
  spec decision it encodes.
- **The tests**: one runs the checker, one replays the model's paths against the real system.

This example is also a test in `crates/bitwarden-test/tests/model_check/readme_example.rs`; a test
checks that both stay the same.

```rust,ignore
use std::time::Duration;

use bitwarden_test::model_check::{
    Checker, Finite, Model, Paths, RealSystem, Rule, replay_all, rules,
};

// The component: a door with a lock, written as a plain state machine.

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Door {
    open: bool,
    locked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
pub enum DoorAction {
    Open,
    Close,
    Lock,
    Unlock,
}

impl Door {
    /// The door's one step. `None` means the action is not possible right now.
    pub fn step(&self, action: &DoorAction) -> Option<Door> {
        let (open, locked) = match action {
            DoorAction::Open if !self.open && !self.locked => (true, false),
            DoorAction::Close if self.open => (false, false),
            DoorAction::Lock if !self.open && !self.locked => (false, true),
            DoorAction::Unlock if self.locked => (false, false),
            _ => return None,
        };
        Some(Door { open, locked })
    }
}

// The model: the real step function, and an environment that tries every action.

struct DoorModel;

#[derive(Debug, PartialEq)]
struct DoorSnapshot {
    open: bool,
    locked: bool,
}

impl Model for DoorModel {
    type State = Door;
    type Choice = DoorAction;
    type Snapshot = DoorSnapshot;

    fn initial_states(&self) -> Vec<Door> {
        vec![Door {
            open: false,
            locked: false,
        }]
    }

    fn choices(&self, _door: &Door, choices: &mut Vec<DoorAction>) {
        choices.extend(DoorAction::all());
    }

    fn apply(&self, door: &Door, action: &DoorAction) -> Option<Door> {
        door.step(action)
    }

    fn snapshot(&self, door: &Door) -> DoorSnapshot {
        DoorSnapshot {
            open: door.open,
            locked: door.locked,
        }
    }
}

// The rules: what must always hold, and what must be reachable.

fn door_rules() -> Vec<Rule<DoorSnapshot>> {
    rules! { for DoorSnapshot;
        /// A locked door is closed.
        always locked_door_is_closed: |s| !(s.locked && s.open);
        /// Someone can lock the door.
        sometimes door_locked: |s| s.locked;
    }
}

#[test]
fn door_rules_hold() {
    Checker::new(DoorModel)
        .rules(door_rules())
        .run()
        .assert()
        .reaches(["door_locked"])
        .others_hold();
}

// The replay: the real system follows every path of the model.

/// The real door has a motor that takes a second to move.
struct RealDoor {
    door: Door,
}

impl RealSystem<DoorModel> for RealDoor {
    async fn apply(&mut self, action: &DoorAction) {
        tokio::time::sleep(Duration::from_secs(1)).await;
        self.door = self
            .door
            .step(action)
            .expect("replay only takes possible actions");
    }

    async fn snapshot(&mut self) -> DoorSnapshot {
        DoorSnapshot {
            open: self.door.open,
            locked: self.door.locked,
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_real_door_follows_the_model() {
    let model = DoorModel;
    replay_all(
        &model,
        Paths::up_to_depth(&model, 6),
        async |initial: &Door| RealDoor {
            door: initial.clone(),
        },
    )
    .await
    .unwrap();
}
```

## Reading a report

A test that passes prints its report, which shows with `cargo test -- --nocapture`:

```text
Model check: 3 states, depth 1, 527.8µs.
The search found every reachable state.
  locked_door_is_closed  holds
  door_locked            reached
```

- **states** is the number of distinct states found. **depth** is the number of steps from an
  initial state to the deepest one.
- **The search found every reachable state** means the results are a proof for this model. When the
  search stops at a limit, the report says "The search stopped at the depth limit of 12 steps.
  Results hold only within this limit." and each result says "within limits".
- An `always` rule **holds** or **FAILS**. A failing rule prints the decision it encodes, a shortest
  path to a state that breaks it (numbered steps, from the model's [`describe`](Model::describe)),
  and the snapshot at the end of the path.
- A `sometimes` rule is **reached** or **NOT REACHED**. A `sometimes` rule guards against an empty
  proof: if the interesting states are never reached, the `always` results mean little.

The report is also data: [`Report`] has the counts, the limit that stopped the search, and one
[`RuleResult`] per rule, with the shortest [`Path`] for each failing or reached rule.

## Assertions

```rust,ignore
report
    .assert()
    .fails(["no_lost_message"])
    .reaches(["session_established"])
    .others_hold();
```

The rules listed in `fails` must fail, every other `always` rule must hold, and the rules listed in
`reaches` must be reached. A `sometimes` rule not listed in `reaches` can have any result, so one
list of rules can serve configurations that reach different states. A name that matches no rule
fails the assertion. On failure the panic message lists every problem with the decision of each
failing rule and its shortest path, then the full report.

## Writing the model

[`Model`] has four required parts and two optional ones:

| Item                   | Purpose                                                                                            |
| ---------------------- | -------------------------------------------------------------------------------------------------- |
| `initial_states`       | Where the search starts.                                                                           |
| `choices`              | Every choice that may happen in a state. Listing a choice that turns out to be impossible is fine. |
| `apply`                | The next state, or `None` when the choice is impossible. Pure and deterministic.                   |
| `snapshot`             | What the rules read.                                                                               |
| `canonical` (optional) | One representative per group of symmetric states, for example with two peers swapped.              |
| `describe` (optional)  | Readable text for a choice in paths and traces. The default is `Debug`.                            |

Keep the model's own logic to the environment: the network and its faults, which timer fires, the
app's script of calls. Delegate the component's logic to the real step function, so the checker
checks the real code and not a copy of it.

### Finite choices with `#[derive(Finite)]`

Most `choices` functions list "every combination of peer, frame kind, and fault". Derive [`Finite`]
on the choice type and its parts, and `choices` becomes one line:

```rust,ignore
#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
enum Choice {
    Send { from: Peer, frame: FrameKind },
    TimerFires(Peer),
    Restart,
}

fn choices(&self, _state: &State, choices: &mut Vec<Choice>) {
    choices.extend(Choice::all());
}
```

The derive lists variants in declaration order, and every combination of a variant's fields with the
first field changing slowest. `bool`, `()`, `Option`, and tuples of up to four `Finite` types
implement the trait too. The [`Finite`] docs show the hand-written equivalent.

### Rules with `rules!`

[`rules!`] declares a list of rules over one snapshot type. Each rule's doc comment becomes its
decision, so a rule cannot exist without one:

```rust,ignore
rules! { for SessionSnapshot;
    /// A message is never delivered twice.
    always no_duplicate_delivery: |s| s.delivered.iter().all_unique();
    /// Two peers can establish a session.
    sometimes session_established: |s| s.sessions.iter().any(|x| x.is_established());
}
```

It evaluates to a `Vec<Rule<SessionSnapshot>>`. Without the macro, write the same list with
[`Rule::always`] and [`Rule::sometimes`]; the [`rules!`] docs show both side by side. Rules depend
only on the snapshot type, so a component's rules can live apart from its model.

### Symmetry

When two states are the same up to a symmetry (two identical peers swapped), return the same value
for both from `canonical`, and the checker counts them as one state. The rules must give the same
result for both. The checker keeps the real states and uses the canonical form only to detect
repeats, so every reported path is a real execution that a replay can follow.

## Limits

```rust,ignore
Checker::new(model)
    .rules(rules)
    .max_depth(12)                       // steps from an initial state
    .max_states(200_000)                 // distinct states
    .time_budget(Duration::from_secs(5)) // checked between levels
    .run();
```

Without a call, the only limit is [`Limits::DEFAULT_MAX_STATES`] (one million states), so a model
with an unbounded state space stops with "limit reached" instead of running until memory runs out.
[`Checker::unlimited_states`] removes it. A depth limit counts as reached only when states beyond it
exist.

## Replay against the real system

The checker proves the rules for the model. Replay ties the model to the real system: it drives the
same path through both and compares their snapshots before the first step and after each step.

1. Implement [`RealSystem`] for the real component and its (fake) environment: `apply` makes one
   choice happen for real, and `snapshot` reads the same snapshot type the rules read.
2. List paths with [`Paths::up_to_depth`]. The number of paths grows fast with the depth;
   [`Paths::sample`] keeps a deterministic sample.
3. Call [`replay_all`] with a function that starts a fresh real system for each path, or
   [`replay()`] for one path.

A mismatch prints the path and a line diff of the two snapshots:

```text
The real system and the model disagree after step 4.
Path:
  1. count up
  2. count up
  3. count up
  4. reset to 0
Snapshot (- model, + real system):
  CounterSnapshot {
-     count: 0,
+     count: 1,
  }
```

The replay functions return plain futures and do not depend on an async runtime. A tokio test with a
paused clock (`#[tokio::test(start_paused = true)]`) works, and skips the real system's sleeps.

## Exporting traces

[`Report::traces`] returns one trace per failing `always` rule and per reached `sometimes` rule.
[`TraceFile::write`] writes them as JSON in the step-text form that the audit page reads from
`traces.json`:

```json
{
  "traces": [
    {
      "id": "no_lost_message",
      "title": "no_lost_message fails",
      "fields": {
        "decision": "Every message that left the sender is in flight or delivered.",
        "end state": "ChannelSnapshot { ... }",
        "invariant": "`no_lost_message`",
        "tool": "bitwarden-test model check"
      },
      "steps": [
        { "n": "1", "text": "the sender sends the next message" },
        { "n": "2", "text": "the channel drops its first frame" }
      ]
    }
  ]
}
```

[`Trace::from_path`] turns any path into a trace. The step texts are the model's `describe` output.
The page parses step texts with wording rules for a two-peer protocol, so it shows a generic trace
as a list of steps and warns where the wording does not match its rules. To draw lanes and frames,
the page would need either step texts in its wording, or a model-specific map from snapshots to its
structured rows and frames.

## How the search works

The search is breadth first, level by level. It computes the successors of each level in parallel
with rayon, then merges them into the set of seen states in a fixed order. So two runs give the same
report on any number of threads (unless a time budget stops them), and the first path found to each
state is a shortest one.

The seen set keeps a 64-bit fingerprint of each state's canonical form, with the fingerprint of its
parent and the choice that led to it. Full states are kept only for the current level. A reported
path is rebuilt by replaying its choices from the initial state. Two different states with the same
fingerprint would count as one; below about six million states, the chance of that is less than one
in a million.

## Extracting

The harness may move into its own crate. It is built for that:

- Nothing in `src/model_check/` imports from the rest of `bitwarden-test`, and nothing else in
  `bitwarden-test` imports from it.
- Its proc macros name the harness through one path, `harness_path()` in
  `crates/bitwarden-test-macro/src/model_check.rs`.

To move it:

1. Create the crate (for example `crates/bitwarden-model-check`) with `rayon`, `serde`, and
   `serde_json` as dependencies, and move `src/model_check/` into its `src/`, with `mod.rs` as
   `lib.rs`.
2. Move its tests from `crates/bitwarden-test/tests/model_check/` and the `tokio` dev-dependency.
3. Move `crates/bitwarden-test-macro/src/model_check.rs` into a new proc macro crate (or keep it),
   and change `harness_path()` to the new crate's path.
4. In `rule.rs`, change `$crate::model_check::` to `$crate::` in the `rules!` macro.
5. Remove the `model-check` feature and the `rayon` dependency from `bitwarden-test`, and replace
   `bitwarden_test::model_check` with the new crate's name in the tests and this README.
