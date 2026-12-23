# Model check

The model checker tests a component that is written as a pure step function. It starts from the
first state, and tries every choice in every state that it reaches, up to the limits that you set.
In each state, it checks your rules. So it finds bugs that need a rare order of inputs, for example
a timer that fires while an acknowledgement is still on the network. A unit test tries only the
orders that you think of.

Use it in tests only. The harness is behind the `model-check` feature of `bitwarden-test`:

```toml
[dev-dependencies]
bitwarden-test = { workspace = true, features = ["model-check"] }
```

All public items are in one module: `use bitwarden_test::model_check::{...}`.

## Key terms

This README uses each word below for one thing only.

| Word                 | Meaning                                                                                                                                |
| -------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| **Component**        | The production code under test. It has a state and one pure step function, which takes the state and an input.                         |
| **Input**            | What arrives at a component, for example a call, a frame, or a timer that fires.                                                       |
| **Output**           | What a component gives back, for example a frame to send or a timer to start.                                                          |
| **Environment part** | A part of everything around the components, for example a network, timers, or the app. It makes inputs, and it handles outputs.        |
| **World**            | The components and the environment parts together.                                                                                     |
| **State**            | The data of the whole world at one moment: the state of each component and of each environment part.                                   |
| **Choice**           | One thing that can happen next in a state, for example "the network delivers this frame". Each choice belongs to one environment part. |
| **Projection**       | The part of a state that the rules read, for example the messages that reached the app.                                                |
| **Rule**             | A check of the projection. An `always` rule must be true in every state. A `sometimes` rule must be true in at least one state.        |
| **Decision**         | What the spec says that a rule checks, in plain words. It is the doc comment of the rule.                                              |
| **Path**             | A list of choices from the first state. A report shows a shortest path to each failure.                                                |
| **Model**            | Anything that the checker can explore: the [`Model`] trait. A world is a model. You can also write a model by hand.                    |
| **System**           | The real code that a model describes, with test doubles for its environment. The text calls it the real system.                        |
| **Replay**           | Drives a path through the model and through the real system at the same time, and compares their projections after each step.          |

## A first check: the door

The example `crates/bitwarden-test/examples/model_check_door/` checks a door with a lock and a
keypad. The keypad blocks after too many wrong codes. The door is a component with three states:

```rust
# use bitwarden_test::model_check::Finite;
const MAX_FAILED_ATTEMPTS: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Door {
    Closed,
    Open,
    Locked { failed_attempts: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
enum DoorInput {
    Open,
    Close,
    Lock,
    Unlock(Code),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Finite)]
enum Code {
    Right,
    Wrong,
}

impl Door {
    fn handle(&self, input: &DoorInput) -> Option<Door> {
        match (self, input) {
            (Door::Closed, DoorInput::Open) => Some(Door::Open),
            (Door::Open, DoorInput::Close) => Some(Door::Closed),
            (Door::Closed, DoorInput::Lock) => Some(Door::Locked { failed_attempts: 0 }),
            (Door::Locked { failed_attempts }, DoorInput::Unlock(_))
                if *failed_attempts >= MAX_FAILED_ATTEMPTS =>
            {
                None
            }
            (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => Some(Door::Closed),
            (Door::Locked { failed_attempts }, DoorInput::Unlock(Code::Wrong)) => {
                Some(Door::Locked {
                    failed_attempts: failed_attempts + 1,
                })
            }
            _ => None,
        }
    }
}
```

`Door::handle` is the step function of the door. The harness calls it the step function. In your
code, it can have any name. It returns `None` when the door cannot take the input, for example a
code after the keypad blocks.

The world, the rules, and the check:

```rust
# use bitwarden_test::model_check::{Checker, Finite, World, rules};
# const MAX_FAILED_ATTEMPTS: u8 = 3;
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Door { Closed, Open, Locked { failed_attempts: u8 } }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum DoorInput { Open, Close, Lock, Unlock(Code) }
# #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Finite)]
# enum Code { Right, Wrong }
# impl Door {
#     fn handle(&self, input: &DoorInput) -> Option<Door> {
#         match (self, input) {
#             (Door::Closed, DoorInput::Open) => Some(Door::Open),
#             (Door::Open, DoorInput::Close) => Some(Door::Closed),
#             (Door::Closed, DoorInput::Lock) => Some(Door::Locked { failed_attempts: 0 }),
#             (Door::Locked { failed_attempts }, DoorInput::Unlock(_))
#                 if *failed_attempts >= MAX_FAILED_ATTEMPTS => None,
#             (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => Some(Door::Closed),
#             (Door::Locked { failed_attempts }, DoorInput::Unlock(Code::Wrong)) => {
#                 Some(Door::Locked { failed_attempts: failed_attempts + 1 })
#             }
#             _ => None,
#         }
#     }
# }
rules! {
    DoorRules for Door;
    /// A locked door counts at most `MAX_FAILED_ATTEMPTS` failed attempts. The type allows any
    /// `u8`, so only the logic of `Door::handle` keeps the count in range.
    always failed_attempts_stay_in_range: |s| match s {
        Door::Locked { failed_attempts } => *failed_attempts <= MAX_FAILED_ATTEMPTS,
        Door::Closed | Door::Open => true,
    };
    /// The door can reach the maximum of failed attempts. Without this,
    /// `failed_attempts_stay_in_range` could hold only because no one enters enough wrong codes.
    sometimes maximum_failed_attempts_reached: |s| {
        *s == Door::Locked { failed_attempts: MAX_FAILED_ATTEMPTS }
    };
}

let world = World::single(Door::Closed, Door::handle).state_as_projection();

Checker::new(world)
    .rules(DoorRules::all_rules())
    .run()
    .assert_all_pass();
```

[`World::single`] makes a world with one component. Every input can arrive in every state, so the
input type must derive [`Finite`]. [`World::state_as_projection`] makes the state of the door the
projection, so the rules read `Door`. The search finds six states: closed, open, and locked with 0
to 3 failed attempts.

### Design the states first

No value of `Door` is a door that is open and locked. The type makes this state impossible, so it
needs no rule. The count of failed attempts is a `u8`, so the type allows values that the door must
never reach. Only the logic of `Door::handle` keeps the count in range, and the rule
`failed_attempts_stay_in_range` checks this logic. The example also checks a copy of the step
function with an off-by-one bug, and there the rule fails. A stricter type, for example an enum of
attempts, could make a count out of range impossible too. But real code usually uses an integer for
a counter. So design the state with enums first, and then write rules for the states that are still
possible.

## A world with environment parts: the retrying sender

The example `crates/bitwarden-test/examples/model_check_retrying_sender/` checks two peers that send
messages over a network that can lose frames. A peer sends a message again until it gets an
acknowledgement. The world has two components and three environment parts:

```rust
# use bitwarden_test::model_check::{Checker, ComponentId, Environment, World, WorldView};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Peer { Idle }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Input;
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Output;
# impl Peer {
#     fn handle(&self, _input: &Input) -> Option<(Peer, Vec<Output>)> { None }
# }
# #[derive(Debug)]
# struct AppProjection { delivered: Vec<u8> }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Delivery { message: u8 }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct AppState { deliveries: Vec<Delivery> }
# struct AppCall;
# fn send(_from: ComponentId, _to: ComponentId, _message: u8) -> AppCall { AppCall }
# struct AppScript;
# impl AppScript {
#     fn new(_calls: impl IntoIterator<Item = AppCall>) -> Self { AppScript }
# }
# struct LossyNetwork;
# impl LossyNetwork {
#     fn new(_capacity: usize) -> Self { LossyNetwork }
# }
# struct RetryTimers;
# const MESSAGES: [u8; 2] = [1, 2];
# const NETWORK_CAPACITY: usize = 2;
# macro_rules! no_choices {
#     ($part:ty, $state:ty, $initial:expr) => {
#         impl Environment for $part {
#             type Input = Input;
#             type Output = Output;
#             type State = $state;
#             type Choice = ();
#             fn initial_state(&self) -> $state { $initial }
#             fn choices(&self, _state: &$state) -> Vec<()> { Vec::new() }
#             fn apply(&self, _state: &mut $state, _choice: &()) -> Option<Vec<(ComponentId, Input)>> {
#                 None
#             }
#         }
#     };
# }
# no_choices!(LossyNetwork, (), ());
# no_choices!(RetryTimers, (), ());
# no_choices!(AppScript, AppState, AppState { deliveries: Vec::new() });
fn project(world: &WorldView<'_, Peer>) -> AppProjection {
    let app = world.environment::<AppScript>();
    AppProjection {
        delivered: app.deliveries.iter().map(|delivery| delivery.message).collect(),
    }
}

let world = World::new(Peer::handle)
    .component("a", Peer::Idle)
    .component("b", Peer::Idle)
    .environment(LossyNetwork::new(NETWORK_CAPACITY))
    .environment(RetryTimers)
    .environment(AppScript::new(MESSAGES.map(|message| send("a", "b", message))))
    .project_with(project);
# assert_eq!(Checker::new(world).run().states, 1);
```

[`World::new`] takes the step function of the components. It returns the next state and a list of
outputs. In each state, the choices of the world are the choices of all environment parts. When a
choice happens:

1. Its environment part applies it, and returns inputs. Each input has the name of the component
   that gets it.
2. Each component takes its input, and returns outputs.
3. Every environment part handles every output, in the order the parts were added. Each part keeps
   the outputs that it cares about. For example, the network keeps "send frame".

When a component cannot take its input, the choice cannot happen in that state. For example, the app
cannot ask a peer to send while the peer waits for an acknowledgement.

The projection function gets a [`WorldView`]. It reads the state of a component by name, and the
state of an environment part by the type of the part. Keep only the data that the rules need, so the
rules do not depend on the internals of the components.

The first version of the peer has a bug: when an acknowledgement is late, the receiver gives the
second copy to the app. The rule `no_message_delivered_twice` fails, and the report shows the
shortest path to the failure (see [Reading a report](#reading-a-report)). A second version,
`DeduplicatingPeer`, fixes the bug, and every rule passes.

### Writing an environment part

The [`Environment`] docs list the items of an environment part.

Put the data that a path must show into the choice. `describe` gets only the choice, not the state.
For example, the choice "deliver" of the network contains the frame, its sender, and its receiver.
So the path says "the network delivers Data(1) from a to b".

Keep the state of each part bounded, so that the search can find every reachable state. For example,
the network of the retrying sender holds up to two frames. It loses a frame that a peer sends while
the network is full.

### The files of an example

Production code is at the top of each example folder. Everything that exists only for the check is
in `tests/`:

| File                              | Contents                                                                                     |
| --------------------------------- | -------------------------------------------------------------------------------------------- |
| `door.rs`, `peer.rs`              | The component: its state, input, and output types, and its step function. Production code.   |
| `motor_door.rs`, `peer_driver.rs` | The async layer around the component, for example a task for each peer. Production code.     |
| `tests/rules.rs`                  | The rules, and the projection type. It depends only on the projection type.                  |
| `tests/world.rs`                  | The world: the components, the environment parts, and the projection function.               |
| `tests/world/`                    | In the retrying sender: `mod.rs` holds the world, and one file holds each environment part.  |
| `tests/replay.rs`                 | The real system behind the world, for replay.                                                |
| `tests/replay/`                   | In the retrying sender: `mod.rs` holds the real system, and one file holds each test double. |
| `tests/mod.rs`                    | The `#[test]` functions, and the functions that `main` calls.                                |

To run an example:

```sh
cargo run --example model_check_retrying_sender -p bitwarden-test --features model-check
```

`cargo test -p bitwarden-test --features model-check` runs the tests in the examples.

### A world or a model written by hand

Use a [`World`] when all of these are true:

- All components have the same type, and each one is a pure step function.
- The components interact only through environment parts.
- The search starts from one state.

When the step function needs configuration that is not part of the state, implement [`Component`] on
a struct that holds the configuration, and give it to [`World::of`].

Write a [`Model`] by hand in these cases:

- The components have different types, for example an IPC client and an RPC handler.
- You need symmetry reduction with [`Model::canonical`]. A world does not support it.
- The search must start from more than one state.

The [`Model`] docs list its items. In `apply`, call the real step function of the component. Then
the checker checks the real code, not a copy of it. Two states with the same canonical form must
give the same rule results. The checker keeps the real states, so every reported path is a real
execution.

## Writing rules

An `always` rule also holds when its situation never happens. For example, "no message is delivered
twice" holds in a world where no message is delivered at all. So for each `always` rule, add
`sometimes` rules that show two things: the risky moment is reachable, and the component still does
its job. The retrying sender has all three:

| Rule                         | Kind        | Says                                                            |
| ---------------------------- | ----------- | --------------------------------------------------------------- |
| `no_message_delivered_twice` | `always`    | The bad outcome never occurs: no message reaches the app twice. |
| `copy_reaches_receiver`      | `sometimes` | The risky moment occurs: a resent copy can reach the receiver.  |
| `all_messages_delivered`     | `sometimes` | The job gets done: every message can reach the app.             |

[`rules!`] declares a set of rules for one projection type. The doc comment of each rule is its
decision, so you cannot declare a rule without one. The doc comment of a `sometimes` rule names the
`always` rules that it supports:

```rust
use std::collections::HashSet;

use bitwarden_test::model_check::{RuleId, rules};
# #[derive(Debug)]
# struct AppProjection { delivered: Vec<u8>, copies_received: u8 }

rules! {
    AppRules for AppProjection;
    /// The app gets no message twice.
    always no_message_delivered_twice: |s| s.delivered.iter().collect::<HashSet<_>>().len() == s.delivered.len();
    /// A resent copy of a message can reach the receiver. Without this,
    /// `no_message_delivered_twice` could hold only because the receiver never sees a copy.
    sometimes copy_reaches_receiver: |s| s.copies_received > 0;
}

assert_eq!(AppRules::NoMessageDeliveredTwice.name(), "no_message_delivered_twice");
```

The macro declares an enum with one variant for each rule, and the function `all_rules`, which
returns a [`RuleSet`]. The [`RuleSet`] docs show the same rule set without the macro.

More guidance:

- Name a rule after the property, for example `no_message_delivered_twice`, not after the check.
- Keep each rule to one property.
- A rule reads only the projection. Put the data that a rule needs into the projection.

### Assertions and exceptions

[`CheckReport::assert_all_pass`] asserts that every `always` rule holds and every `sometimes` rule
is reached. When it fails, the panic message shows the decision and the shortest path of each
problem, and then the full report.

When a rule must not pass, give it an exception in its rule set, before the run:

| Exception                               | Meaning                                   |
| --------------------------------------- | ----------------------------------------- |
| [`RuleSet::with_failing_exception`]     | The `always` rule must fail.              |
| [`RuleSet::with_unreachable_exception`] | The `sometimes` rule must not be reached. |

An exception is binding: when the rule passes, the assertion fails. A failing exception also shows
that the rule can fail at all. A rule that never fails, even on code with a bug, proves nothing. The
retrying sender gives `no_message_delivered_twice` a failing exception for the first version of the
peer.

The enum of a rule set names its rules, so an exception can name only a rule of its own set. A run
can take more than one rule set. Call `rules` once for each set. All sets read the same projection
type:

```rust
# use bitwarden_test::model_check::{Checker, Finite, World, rules};
# const MAX_FAILED_ATTEMPTS: u8 = 3;
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Door { Closed, Open, Locked { failed_attempts: u8 } }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum DoorInput { Open, Close, Lock, Unlock(Code) }
# #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Finite)]
# enum Code { Right, Wrong }
# impl Door {
#     fn handle(&self, input: &DoorInput) -> Option<Door> {
#         match (self, input) {
#             (Door::Closed, DoorInput::Open) => Some(Door::Open),
#             (Door::Open, DoorInput::Close) => Some(Door::Closed),
#             (Door::Closed, DoorInput::Lock) => Some(Door::Locked { failed_attempts: 0 }),
#             (Door::Locked { failed_attempts }, DoorInput::Unlock(_))
#                 if *failed_attempts >= MAX_FAILED_ATTEMPTS => None,
#             (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => Some(Door::Closed),
#             (Door::Locked { failed_attempts }, DoorInput::Unlock(Code::Wrong)) => {
#                 Some(Door::Locked { failed_attempts: failed_attempts + 1 })
#             }
#             _ => None,
#         }
#     }
# }
rules! {
    LockRules for Door;
    /// Someone can lock the door.
    sometimes door_locked: |s| matches!(s, Door::Locked { .. });
}

rules! {
    OpeningRules for Door;
    /// The door is never open. The door can open, so this rule must fail.
    always never_open: |s| *s != Door::Open;
}

let world = World::single(Door::Closed, Door::handle).state_as_projection();

Checker::new(world)
    .rules(LockRules::all_rules())
    .rules(OpeningRules::all_rules().with_failing_exception(OpeningRules::NeverOpen))
    .run()
    .assert_all_pass();
```

## Reading a report

A test that passes prints its report. To see it, run `cargo test -- --nocapture`. This is the report
of the first version of the retrying sender:

```text
Model check: 723 states, depth 18, 5.6ms.
The search found every reachable state.
  no_message_delivered_twice  FAILS
    Decision: The app gets no message twice.
    Shortest failing path (4 steps):
      1. the app asks a to send 1 to b
      2. the network delivers Data(1) from a to b
      3. the retry timer of a fires
      4. the network delivers Data(1) from a to b
    Projection at the end:
      AppProjection {
          messages: [
              1,
              2,
          ],
          delivered: [
              1,
              1,
          ],
          copies_received: 1,
      }
  copy_reaches_receiver       reached
  all_messages_delivered      reached
```

- **states** is the number of distinct states that the search found. **depth** is the number of
  steps to the deepest state.
- **The search found every reachable state** means that the results are a proof for this world. When
  the search stops at a limit, the report says so, and each result says "within limits".
- An `always` rule **holds** or **FAILS**. For a failing rule, the report shows the decision, a
  shortest path to a state that breaks the rule, and the projection at the end of the path.
- A `sometimes` rule is **reached** or **NOT REACHED**.

Read a failing path one step at a time, and ask what each component knows after each step. In the
path above, the timer of `a` fires before the acknowledgement of `b` arrives. So `a` sends message 1
again, and `b` gives the copy to the app.

A test can also read the report as data. [`CheckReport`] has the counts, the limit that stopped the
search, and one [`RuleResult`] for each rule. The result of a failing or reached rule contains its
shortest [`Path`]. [`CheckReport::traces`] and [`TraceFile::write`] export the paths as JSON, for
tools that show a path step by step.

## Replay

The checker proves the rules for the world. Replay checks that the real system behaves like the
world, with the async layer around the component: tasks, channels, timers, and I/O. Replay drives
the same path through the world and the real system, and compares their projections before the first
step and after each step. So it shows that the async layer adds no behavior of its own.

The [`Replayer`] has the same shape as the checker:

```rust
# use bitwarden_test::model_check::{Finite, Model, RealWorld, Replayer, System, World};
# const MAX_FAILED_ATTEMPTS: u8 = 3;
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Door { Closed, Open, Locked { failed_attempts: u8 } }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum DoorInput { Open, Close, Lock, Unlock(Code) }
# #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Finite)]
# enum Code { Right, Wrong }
# impl Door {
#     fn handle(&self, input: &DoorInput) -> Option<Door> {
#         match (self, input) {
#             (Door::Closed, DoorInput::Open) => Some(Door::Open),
#             (Door::Open, DoorInput::Close) => Some(Door::Closed),
#             (Door::Closed, DoorInput::Lock) => Some(Door::Locked { failed_attempts: 0 }),
#             (Door::Locked { failed_attempts }, DoorInput::Unlock(_))
#                 if *failed_attempts >= MAX_FAILED_ATTEMPTS => None,
#             (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => Some(Door::Closed),
#             (Door::Locked { failed_attempts }, DoorInput::Unlock(Code::Wrong)) => {
#                 Some(Door::Locked { failed_attempts: failed_attempts + 1 })
#             }
#             _ => None,
#         }
#     }
# }
# struct MotorDoor { door: Door }
# impl MotorDoor {
#     async fn run(&mut self, input: DoorInput) {
#         if let Some(next) = self.door.handle(&input) { self.door = next; }
#     }
#     async fn open(&mut self) { self.run(DoorInput::Open).await }
#     async fn close(&mut self) { self.run(DoorInput::Close).await }
#     async fn lock(&mut self) { self.run(DoorInput::Lock).await }
#     async fn unlock(&mut self, code: Code) { self.run(DoorInput::Unlock(code)).await }
#     fn state(&self) -> Door { self.door.clone() }
# }
fn real_door<Checked: Model<Projection = Door>>() -> impl System<Checked> {
    RealWorld::new(async || MotorDoor { door: Door::Closed })
        .handle_input(async |door, input: &DoorInput| match input {
            DoorInput::Open => door.open().await,
            DoorInput::Close => door.close().await,
            DoorInput::Lock => door.lock().await,
            DoorInput::Unlock(code) => door.unlock(*code).await,
        })
        .project_with(async |door| door.state())
}

let world = World::single(Door::Closed, Door::handle).state_as_projection();
# futures::executor::block_on(async {
Replayer::new(world, real_door())
    .max_depth(12)
    .run()
    .await
    .assert_all_match();
# });
```

### The real system of a world

[`RealWorld`] builds the real system of a world in the same shape as the world:

| Part of the world | In the real system                                                                                               |
| ----------------- | ---------------------------------------------------------------------------------------------------------------- |
| Components        | The real code, driven through its real API. [`RealWorld::new`] takes a function that starts a new real system.   |
| Environment parts | One counterpart for each part: a function that makes one choice of the part happen ([`RealWorld::environment`]). |
| Projection        | A function that reads the projection from the real system ([`RealWorld::project_with`]).                         |

For a world from [`World::single`], [`RealWorld::handle_input`] says how the real system takes one
input, as in the door above. For a world with environment parts, add one counterpart for each part.
The function gets the real system and the choice, in the choice type of the part:

```rust
# use bitwarden_test::model_check::{ComponentId, Environment, RealWorld};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Frame;
# struct LossyNetwork;
# impl Environment for LossyNetwork {
#     type Input = ();
#     type Output = ();
#     type State = ();
#     type Choice = Frame;
#     fn initial_state(&self) {}
#     fn choices(&self, _state: &()) -> Vec<Frame> { Vec::new() }
#     fn apply(&self, _state: &mut (), _frame: &Frame) -> Option<Vec<(ComponentId, ())>> { None }
# }
# struct RealPeers;
# impl RealPeers {
#     fn start() -> Self { RealPeers }
#     async fn network(&mut self, _frame: &Frame) {}
#     fn projection(&self) -> u8 { 0 }
# }
# let _real =
RealWorld::new(async || RealPeers::start())
    .environment::<LossyNetwork>(async |peers, choice| peers.network(choice).await)
    .project_with(async |peers| peers.projection())
# ;
```

Each counterpart returns when the projection can see all effects of the choice. A function that
builds the real system returns `impl System<Checked>` for a type parameter `Checked`. Then the same
real system replays every world with the same projection type.

The retrying sender has a full real system in `tests/replay/mod.rs`. Each peer runs in a driver
task, and the counterparts are a test network, test timers, and calls to the drivers. The test
network holds the frames that the drivers send, until the replay delivers or loses one. A paused
tokio clock cannot replace the test timers: the world can fire any running timer next, but real
timers fire in the order of their deadlines. So a driver gets its timer from outside, and the replay
fires a test timer.

### Choosing the paths

The [`Replayer`] docs list the methods that choose the paths. The number of paths grows fast with
the depth: the retrying sender has 189 paths of up to 6 steps, and 14,512 of up to 10 steps. So the
replayer has a depth limit by default, [`Replayer::DEFAULT_MAX_DEPTH`], and the checker does not.
Replay the paths of the checker report too, with [`Replayer::paths_from`]. Then the real system must
show each failure that the checker found.

### Reading a replay report

[`ReplayReport::assert_all_match`] panics when the real system and the model disagree on a path. The
message shows how many paths disagree, and the first one in full: the step after which they
disagree, the path, and a line diff of the two projections. This is the start of the report for a
test network with a planted fault, which loses the second data frame:

```text
Replay: the real system and the model disagree on 15 of 65 paths. The first one:
The real system and the model disagree after step 5.
Path:
  1. the app asks a to send 1 to b
  2. the network delivers Data(1) from a to b
  3. the network delivers Ack(1) from b to a
  4. the app asks a to send 2 to b
  5. the network delivers Data(2) from a to b
Projection (- model, + real system):
    AppProjection {
        messages: [
            1,
            2,
        ],
        delivered: [
            1,
  -         2,
        ],
        copies_received: 0,
    }
```

Then the report lists up to 10 other paths where the two disagree, one line for each path:

```text
The other paths where they disagree:
  - after step 4: 1. the app asks a to send 1 to b; 2. the network delivers Data(1) from a to b; 3. the retry timer of a fires; 4. the network delivers Data(1) from a to b; 5. the network delivers Ack(1) from b to a
```

When every path matches, the assertion prints one line, for example "Replay: the real system matches
the model on all 1628 paths."

A panic in the real system is a mismatch too. For example, a test double panics when it cannot make
a choice of the path happen. The report then shows the step and the panic message. A test can also
read the report as data: [`ReplayReport`] has the number of paths and each [`Mismatch`].

### Replay of a model written by hand

For a model written by hand, build the real system with [`RealModel`]. It has the shape of
[`RealWorld`], with one function for every choice of the model: [`RealModel::handle_choice`]. The
tests in `crates/bitwarden-test/tests/model_check/replay.rs` show this.

### Async runtimes

[`Replayer::run`] returns a plain future, and does not depend on an async runtime. A tokio test with
a paused clock (`#[tokio::test(start_paused = true)]`) skips the sleeps in the real system. Outside
a test, build the runtime with `start_paused(true)`, as `main` of the door example does.

## Reference

### Limits

```rust
use std::time::Duration;

# use bitwarden_test::model_check::{Checker, Finite, World};
# const MAX_FAILED_ATTEMPTS: u8 = 3;
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Door { Closed, Open, Locked { failed_attempts: u8 } }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum DoorInput { Open, Close, Lock, Unlock(Code) }
# #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Finite)]
# enum Code { Right, Wrong }
# impl Door {
#     fn handle(&self, _input: &DoorInput) -> Option<Door> { None }
# }
# let world = World::single(Door::Closed, Door::handle).state_as_projection();
Checker::new(world)
    .max_depth(12)                       // steps from the first state
    .max_states(200_000)                 // distinct states
    .time_budget(Duration::from_secs(5)) // checked between depths
    .run();
```

With no limits set, the only limit is [`Limits::DEFAULT_MAX_STATES`] (one million states). So the
search of a world with no upper bound on its states stops there, before memory runs out.
[`Checker::unlimited_states`] removes this limit. A depth limit counts as reached only when states
exist beyond it.

### How the search works

The search is breadth first, so each reported path is a shortest path. It finds the states of each
depth in parallel, but two runs give the same report, unless a time budget stops them. The search
keeps a 64-bit fingerprint of each state: below about six million states, the chance that two states
have the same fingerprint is less than one in a million.

### `Finite`

[`Finite`] lists every value of a type. [`World::single`] needs it for the input type, and a model
written by hand can use it for its choices. Derive it:

```rust
# use bitwarden_test::model_check::Finite;
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum Peer { A, B }
#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
enum Choice {
    Deliver { to: Peer, lose: bool },
    TimerFires(Peer),
    Restart,
}

assert_eq!(Choice::all().len(), 2 * 2 + 2 + 1);
```

The derive lists the variants in declaration order. For each variant, it lists every combination of
the field values, and the first field changes slowest. `bool`, `()`, `Option`, and tuples of up to
four `Finite` types also implement the trait.

Production code must not depend on the harness in a production build. When a production type must
derive [`Finite`], derive it only in test builds: `#[cfg_attr(test, derive(Finite))]`. The door
example uses a plain derive, because its `main` also runs the checker, and `cargo run` does not
build with `cfg(test)`.
