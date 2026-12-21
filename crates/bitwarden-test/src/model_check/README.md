# Model check

A model checker for components that are written as plain state machines. It tries every order of
inputs, up to the limits that you set, and it checks rules in every state that it reaches. Use it in
tests only: production code must not depend on it.

The harness is behind the `model-check` feature of `bitwarden-test`:

```toml
[dev-dependencies]
bitwarden-test = { workspace = true, features = ["model-check"] }
```

All public items are in one module: `use bitwarden_test::model_check::{...}`.

## What a component needs

The checker can check a component that meets three conditions:

1. **One pure step function.** The logic of the component is one function. It takes the current
   state and one input, and it returns the next state. An input is something that happens, for
   example a call, a frame that arrives, or a timer that fires. The same state and input always give
   the same result.
2. **State that is plain data.** You can clone, compare, and hash the state. It contains no tasks,
   channels, locks, or handles.
3. **Time and randomness are inputs.** A timer that fires is an input, not a clock reading. A random
   value comes with the input, or from a seeded source in the state.

A component that keeps its I/O in a thin driver around such a core meets all three conditions. The
checker explores the core. [Replay](#replay-against-the-real-system) checks that the driver and the
core behave like the model.

## A complete example

The test file below checks a door with a lock. It has four parts:

- **The component**: the `step` function of the door. In real code, this function is in the
  production crate.
- **The model**: an implementation of [`Model`] that calls the real step function. The model
  contains only the environment. Here, the environment is a person who tries every action.
- **The rules**: what must always be true, and what must be reachable. The doc comment of each rule
  states the spec decision that the rule checks.
- **The tests**: one test runs the checker. The other test replays the paths of the model against
  the real system.

The example is also the test file `crates/bitwarden-test/tests/model_check/readme_example.rs`.
Another test makes sure that the README and the file stay the same.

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
    /// The step function of the door. `None` means that the action is not possible in this state.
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

A test that passes prints its report. To see the report, run `cargo test -- --nocapture`:

```text
Model check: 3 states, depth 1, 527.8µs.
The search found every reachable state.
  locked_door_is_closed  holds
  door_locked            reached
```

- **states** is the number of distinct states that the search found. **depth** is the number of
  steps from an initial state to the deepest state.
- **The search found every reachable state** means that the results are a proof for this model. When
  the search stops at a limit, the report says "The search stopped at the depth limit of 12 steps.
  Results hold only within this limit." Each result then says "within limits".
- An `always` rule **holds** or **FAILS**. For a failing rule, the report shows the decision of the
  rule, a shortest path to a state that breaks the rule, and the snapshot at the end of the path.
  The path is a list of numbered steps, with the text from [`describe`](Model::describe).
- A `sometimes` rule is **reached** or **NOT REACHED**. A `sometimes` rule shows that the search
  gets to the interesting states. If the search never gets there, an `always` rule can hold only
  because nothing happens.

A test can also read the report as data. [`Report`] has the counts, the limit that stopped the
search, and one [`RuleResult`] for each rule. The result of a failing or reached rule contains its
shortest [`Path`].

## Assertions

```rust,ignore
report
    .assert()
    .fails(["no_lost_message"])
    .reaches(["session_established"])
    .others_hold();
```

The assertion passes when all of these conditions are true:

- The rules listed in `fails` fail.
- Every other `always` rule holds.
- The rules listed in `reaches` are reached.

A `sometimes` rule that is not listed in `reaches` can have any result. So one list of rules can
serve configurations that reach different states. A name that matches no rule fails the assertion.

When the assertion fails, the panic message lists every problem. For each failing rule, it shows the
decision and the shortest path. Then it shows the full report.

## Writing the model

[`Model`] has four required items and two optional items:

| Item                   | Purpose                                                                                               |
| ---------------------- | ----------------------------------------------------------------------------------------------------- |
| `initial_states`       | The states where the search starts.                                                                   |
| `choices`              | Every choice that can happen in a state. A choice that is not possible in the state is allowed.       |
| `apply`                | The next state, or `None` when the choice is not possible. Must be pure and deterministic.            |
| `snapshot`             | The data that the rules read.                                                                         |
| `canonical` (optional) | One representative for each group of symmetric states, for example two states with the peers swapped. |
| `describe` (optional)  | Readable text for a choice in paths and traces. The default is the `Debug` output.                    |

Put only the environment in the logic of the model: the network and its faults, the timer that
fires, and the calls that the app makes. For the logic of the component, call the real step
function. Then the checker checks the real code, not a copy of it.

### Finite choices with `#[derive(Finite)]`

Most `choices` functions list every combination of peer, frame kind, and fault. Derive [`Finite`] on
the choice type and on its parts. Then `choices` is one line:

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

The derive lists the variants in declaration order. For each variant, it lists every combination of
the field values, and the first field changes slowest. `bool`, `()`, `Option`, and tuples of up to
four `Finite` types also implement the trait. The [`Finite`] docs show the same implementation
written by hand.

### Rules with `rules!`

[`rules!`] declares a list of rules for one snapshot type. The doc comment of each rule becomes its
decision. So you cannot declare a rule without a decision:

```rust,ignore
rules! { for SessionSnapshot;
    /// A message is never delivered twice.
    always no_duplicate_delivery: |s| s.delivered.iter().all_unique();
    /// Two peers can establish a session.
    sometimes session_established: |s| s.sessions.iter().any(|x| x.is_established());
}
```

The result is a `Vec<Rule<SessionSnapshot>>`. Without the macro, write the same list with
[`Rule::always`] and [`Rule::sometimes`]. The [`rules!`] docs show both forms. Rules depend only on
the snapshot type, so the rules of a component can be in a different place from its model.

### Symmetry

Two states can be the same up to a symmetry, for example when two identical peers are swapped. For
such states, return the same value from `canonical`. The checker then counts them as one state. The
rules must give the same result for both states.

The checker keeps the real states and uses the canonical form only to find repeats. So every
reported path is a real execution that a replay can follow.

## Limits

```rust,ignore
Checker::new(model)
    .rules(rules)
    .max_depth(12)                       // steps from an initial state
    .max_states(200_000)                 // distinct states
    .time_budget(Duration::from_secs(5)) // checked between levels
    .run();
```

If you set no limits, the only limit is [`Limits::DEFAULT_MAX_STATES`] (one million states). So the
search of a model with no upper bound on its states stops at this limit, and does not run until
memory runs out. [`Checker::unlimited_states`] removes the limit. A depth limit counts as reached
only when states exist beyond it.

## Replay against the real system

The checker proves the rules for the model. Replay checks that the real system behaves like the
model. It drives the same path through both, and compares their snapshots before the first step and
after each step.

1. Implement [`RealSystem`] for the real component and its environment, which can be a fake. `apply`
   makes one choice happen for real. `snapshot` reads the same snapshot type that the rules read.
2. List the paths with [`Paths::up_to_depth`]. The number of paths grows fast with the depth. To
   keep a deterministic sample, use [`Paths::sample`].
3. Call [`replay_all`] with a function that starts a new real system for each path. For one path,
   call [`replay()`].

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
paused clock (`#[tokio::test(start_paused = true)]`) works, and it skips the sleeps in the real
system.

## Exporting traces

[`Report::traces`] returns one trace for each failing `always` rule and for each reached `sometimes`
rule. [`TraceFile::write`] writes the traces to one JSON file. Tools can read this file to show a
path step by step:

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

[`Trace::from_path`] makes a trace from any path. The step texts come from `describe` in the model.

## How the search works

The search is breadth first. It finds every state at one depth (one level) before it goes to the
next level. So the first path that the search finds to a state is a shortest path.

The search computes the successors of each level in parallel with rayon. Then it adds them to the
set of seen states in a fixed order. So two runs give the same report on any number of threads,
unless a time budget stops them.

For each seen state, the search stores three values:

- A 64-bit fingerprint of the canonical form of the state.
- The fingerprint of the parent state.
- The choice that led from the parent state to the state.

The search keeps full states only for the current level. To report a path, the checker replays its
choices from the initial state. Two different states with the same fingerprint count as one state.
Below about six million states, the chance of this is less than one in a million.

## Extracting

The harness can move into its own crate. The code is ready for this move:

- Nothing in `src/model_check/` imports from the rest of `bitwarden-test`. Nothing else in
  `bitwarden-test` imports from `src/model_check/`.
- The proc macros name the harness through one path: `harness_path()` in
  `crates/bitwarden-test-macro/src/model_check.rs`.

To move the harness:

1. Create the crate, for example `crates/bitwarden-model-check`, with `rayon`, `serde`, and
   `serde_json` as dependencies. Move `src/model_check/` into its `src/`, and rename `mod.rs` to
   `lib.rs`.
2. Move the tests from `crates/bitwarden-test/tests/model_check/` and the `tokio` dev-dependency.
3. Move `crates/bitwarden-test-macro/src/model_check.rs` into a new proc macro crate, or keep it.
   Change `harness_path()` to the path of the new crate.
4. In `rule.rs`, change `$crate::model_check::` to `$crate::` in the `rules!` macro.
5. Remove the `model-check` feature and the `rayon` dependency from `bitwarden-test`.
6. In the tests and in this README, replace `bitwarden_test::model_check` with the name of the new
   crate.
