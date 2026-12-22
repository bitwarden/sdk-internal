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

## Examples

Two examples in `crates/bitwarden-test/examples/` show a complete check:

- `model_check_door/` checks a door with a lock. The world has the door and no other parts.
- `model_check_retrying_sender/` checks two peers that send messages over a network that can lose
  frames. The world has three environment parts: the network, the retry timers, and the app. One
  rule fails, and the example reads the shortest failing path from the report.

To run an example:

```sh
cargo run --example model_check_door -p bitwarden-test --features model-check
```

`cargo test -p bitwarden-test --features model-check` runs the tests in the examples.

### The parts of a check

Each example puts each part of a check in its own file:

| File              | Part              | Contents                                                                                                                                                                     |
| ----------------- | ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `production.rs`   | Production        | The component: its state type, its event type, its action type, and its step function. In a real crate, this is production code.                                             |
| `rules.rs`        | Rules             | The rules, and the projection type when the world has one. It depends only on the projection type, so the rules stay the same when the component or the world changes.       |
| `network.rs`, ... | Environment parts | One file for each [`Environment`] part, for example the network, the timers, and the app. Only the retrying sender example has them.                                         |
| `world.rs`        | World             | The [`World`]: the components and the environment parts, and how the world makes the projection.                                                                             |
| `driver.rs`       | Production        | The async layer around the component, for example a task per peer. In a real crate, this is production code.                                                                 |
| `replay.rs`       | Real counterparts | The [`RealWorld`]: the real counterpart of each part of the world, for replay. The retrying sender example keeps its test doubles in `test_network.rs` and `test_timers.rs`. |
| `tests.rs`        | Tests             | The `#[test]` functions that run the checker and the replay.                                                                                                                 |
| `main.rs`         | Example binary    | The module declarations and `main`, which calls the functions in `tests.rs`.                                                                                                 |

A projection is the part of the world state that the rules read and that replay compares. The
projection function, set with [`World::project_with`], keeps the data that the spec cares about and
drops the rest.

A world with one component can use the state of the component as the projection, with
[`World::state_as_projection`]. Use it when the state of the component is exactly what the spec
talks about. Otherwise, write a projection, so that the rules do not depend on the internals of the
component.

Production code must not depend on the harness in a production build. When a production type must
derive [`Finite`], derive it only in test builds: `#[cfg_attr(test, derive(Finite))]`. The door
example uses a plain derive, because its `main` also runs the checker and `cargo run` does not build
with `cfg(test)`.

### Design the states first

The door is an enum with three states: closed, open, and locked. No value of this type is a door
that is open and locked. A state that the type makes impossible needs no rule. So design the states
as an enum first, and then write rules for the states that are still possible. The door example has
no `always` rule for this reason.

The world of the door is one line. [`World::single`] makes a world with one component, and every
event of the component can happen in every state. [`World::state_as_projection`] makes the state of
the door the projection, so the rules read `Door`:

```rust
# use bitwarden_test::model_check::{Checker, Finite, World, rules};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Door { Closed, Open, Locked }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum DoorAction { Open, Close, Lock, Unlock }
# impl Door {
#     fn step(&self, action: &DoorAction) -> Option<Door> {
#         match (self, action) {
#             (Door::Closed, DoorAction::Open) => Some(Door::Open),
#             (Door::Open, DoorAction::Close) => Some(Door::Closed),
#             (Door::Closed, DoorAction::Lock) => Some(Door::Locked),
#             (Door::Locked, DoorAction::Unlock) => Some(Door::Closed),
#             _ => None,
#         }
#     }
# }
rules! {
    DoorRules for Door;
    /// Someone can lock the door.
    sometimes door_locked: |s| *s == Door::Locked;
}

let world = World::single(Door::Closed, Door::step).state_as_projection();

Checker::new(world)
    .rules(DoorRules::all_rules())
    .run()
    .assert_all_pass();
```

## Building a world

A [`World`] is the thing that the checker explores. It has two kinds of parts:

- **Components**: the production code under test. All components of one world have the same type,
  for example two peers of the same protocol. A component is a plain state machine with one pure
  step function (see [`Component`]). The step function takes a state and an event. It returns the
  next state and a list of actions, or `None` when the component cannot take the event.
- **Environment parts**: everything around the components, for example a network, timers, and the
  app. You write each part in the test code. An [`Environment`] part has its own state and its own
  choices. A choice makes events for components. The part also handles the actions of the
  components.

This is the world of the retrying sender example:

```rust
# use bitwarden_test::model_check::{Checker, ComponentId, Environment, World, WorldView};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Peer { Idle }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Event;
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Action;
# impl Peer {
#     fn handle(&self, _event: &Event) -> Option<(Peer, Vec<Action>)> { None }
# }
# #[derive(Debug)]
# struct AppProjection { delivered: Vec<u8> }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Delivery { message: u8 }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct AppState { deliveries: Vec<Delivery> }
# struct Send;
# fn send(_from: ComponentId, _to: ComponentId, _message: u8) -> Send { Send }
# struct AppScript;
# impl AppScript {
#     fn new(_calls: impl IntoIterator<Item = Send>) -> Self { AppScript }
# }
# struct LossyNetwork;
# impl LossyNetwork {
#     fn new(_capacity: usize) -> Self { LossyNetwork }
# }
# struct RetryTimers;
# macro_rules! no_choices {
#     ($part:ty, $state:ty, $initial:expr) => {
#         impl Environment for $part {
#             type Event = Event;
#             type Action = Action;
#             type State = $state;
#             type Choice = ();
#             fn initial_state(&self) -> $state { $initial }
#             fn choices(&self, _state: &$state) -> Vec<()> { Vec::new() }
#             fn apply(&self, _state: &mut $state, _choice: &()) -> Option<Vec<(ComponentId, Event)>> {
#                 None
#             }
#         }
#     };
# }
# no_choices!(LossyNetwork, (), ());
# no_choices!(RetryTimers, (), ());
# no_choices!(AppScript, AppState, AppState { deliveries: Vec::new() });
# fn project(_world: &WorldView<'_, Peer>) -> AppProjection {
#     AppProjection { delivered: Vec::new() }
# }
# let world =
World::new(Peer::handle)
    .component("a", Peer::Idle)
    .component("b", Peer::Idle)
    .environment(LossyNetwork::new(2))
    .environment(RetryTimers)
    .environment(AppScript::new([send("a", "b", 1), send("a", "b", 2)]))
    .project_with(project)
# ;
# assert_eq!(Checker::new(world).run().states, 1);
```

In each state, the choices of the world are the choices of all environment parts. When a choice
happens:

1. The environment part applies the choice. It returns events, each with the name of the component
   that gets it.
2. Each component handles its event, and returns actions.
3. Every environment part handles every action, in the order the parts were added. Each part keeps
   the actions it cares about. For example, the network keeps "send frame", and the timers keep
   "start timer".

When a component cannot handle its event, the choice cannot happen in that state. For example, the
app cannot ask a peer to send while the peer waits for an acknowledgement.

### Writing an environment part

[`Environment`] has four required items and two optional items:

| Item                       | Purpose                                                                                     |
| -------------------------- | ------------------------------------------------------------------------------------------- |
| `initial_state`            | The state of the part at the start.                                                         |
| `choices`                  | Every choice that can happen in a state.                                                    |
| `apply`                    | Makes a choice happen, and returns the events for the components. `None` when not possible. |
| `handle_action` (optional) | Handles one action of one component. The default ignores every action.                      |
| `describe` (optional)      | Readable text for a choice in paths. The default is the `Debug` output.                     |

Put the data that a path must show into the choice. `describe` gets only the choice, not the state.
For example, the network choice "deliver" contains the frame and its sender and receiver, so the
path says "the network delivers Data(1) from a to b".

Keep the state of each part bounded, so that the search can find every reachable state. For example,
the network of the retrying sender example holds up to two frames. It loses a frame that a peer
sends while the network is full.

### The projection

[`World::project_with`] sets the function that makes the projection for the rules. The function gets
a [`WorldView`]. It reads the state of a component by name, and the state of an environment part by
the type of the part:

```rust
# use bitwarden_test::model_check::{Checker, ComponentId, Environment, World, WorldView};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Peer { Idle }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Event;
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Action;
# impl Peer {
#     fn handle(&self, _event: &Event) -> Option<(Peer, Vec<Action>)> { None }
# }
# #[derive(Debug)]
# struct AppProjection { delivered: Vec<u8> }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Delivery { message: u8 }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct AppState { deliveries: Vec<Delivery> }
# struct Send;
# fn send(_from: ComponentId, _to: ComponentId, _message: u8) -> Send { Send }
# struct AppScript;
# impl AppScript {
#     fn new(_calls: impl IntoIterator<Item = Send>) -> Self { AppScript }
# }
# struct LossyNetwork;
# impl LossyNetwork {
#     fn new(_capacity: usize) -> Self { LossyNetwork }
# }
# struct RetryTimers;
# macro_rules! no_choices {
#     ($part:ty, $state:ty, $initial:expr) => {
#         impl Environment for $part {
#             type Event = Event;
#             type Action = Action;
#             type State = $state;
#             type Choice = ();
#             fn initial_state(&self) -> $state { $initial }
#             fn choices(&self, _state: &$state) -> Vec<()> { Vec::new() }
#             fn apply(&self, _state: &mut $state, _choice: &()) -> Option<Vec<(ComponentId, Event)>> {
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
# let world = World::new(Peer::handle)
#     .component("a", Peer::Idle)
#     .environment(AppScript::new([send("a", "b", 1)]))
#     .project_with(project);
# assert!(Checker::new(world).run().states == 1);
```

A world is a [`Model`], so the checker, the limits, the rules, the report, and the assertions work
the same for a world and for a model that you write by hand.

## Writing rules

An `always` rule says what must be true in every reachable state. It also holds when its situation
never happens. For example, "no message is delivered twice" holds in a world where no message is
delivered at all.

So for each `always` rule, add `sometimes` rules for two things: the risky moment where the `always`
rule could break is reachable, and the component still does its job. The retrying sender example
shows all three rules:

- The bad outcome must never occur: `no_message_delivered_twice` says that a message never reaches
  the app twice.
- The risky moment must occur: `copy_reaches_receiver` says that a resent copy can reach the
  receiver. So the test really exercises the duplicate check.
- The job still gets done: `all_messages_delivered` says that every message can reach the app. So
  the duplicate check does not drop too much.

The doc comment of a `sometimes` rule names the `always` rules that it supports:

```text
/// A resent copy of a message can reach the receiver. Without this,
/// `no_message_delivered_twice` could hold only because the receiver never sees a copy.
sometimes copy_reaches_receiver: |s| s.copies_received > 0;
```

More guidance:

- The doc comment of a rule states the spec decision in plain words.
- Name a rule after the property, for example `no_message_delivered_twice`, not after the check.
- A rule reads only the projection. Put the data that a rule needs into the projection.
- Keep each rule to one property.
- To show that a rule can fail, break the component on purpose, and give the rule a failing
  exception (see [Assertions](#assertions)).

## Reading a report

A test that passes prints its report. To see the report, run `cargo test -- --nocapture`. This is
the report of the first check in the retrying sender example:

```text
Model check: 723 states, depth 18, 3.1ms.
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
  steps from an initial state to the deepest state.
- **The search found every reachable state** means that the results are a proof for this model. When
  the search stops at a limit, the report says "The search stopped at the depth limit of 12 steps.
  Results hold only within this limit." Each result then says "within limits".
- An `always` rule **holds** or **FAILS**. For a failing rule, the report shows the decision of the
  rule, a shortest path to a state that breaks the rule, and the projection at the end of the path.
  The path is a list of numbered steps, with the text from [`Environment::describe`] or
  [`Model::describe`].
- A `sometimes` rule is **reached** or **NOT REACHED**. A `sometimes` rule shows that the search
  gets to the interesting states. If the search never gets there, an `always` rule can hold only
  because nothing happens.

A test can also read the report as data. [`Report`] has the counts, the limit that stopped the
search, and one [`RuleResult`] for each rule. The result of a failing or reached rule contains its
shortest [`Path`].

## Assertions

A rule passes when it is an `always` rule that holds, or a `sometimes` rule that is reached.
[`Report::assert_all_pass`] asserts that every rule passes. It is the only assertion.

When a rule must not pass, give it an exception in its rule set, before the run. An exception is a
"must":

- [`RuleSet::with_failing_exception`]: the `always` rule must fail. When it holds, the assertion
  fails.
- [`RuleSet::with_unreachable_exception`]: the `sometimes` rule must not be reached. When it is
  reached, the assertion fails.

The exception methods chain, and you can call them more than once. The enum of the rule set names
the rule, so an exception can name only a rule of its own set. A failing exception on a `sometimes`
rule, or an unreachable exception on an `always` rule, panics when the rule set is built.

A run can take more than one rule set. Call `rules` once for each set. All sets read the same
projection type:

```rust
# use bitwarden_test::model_check::{Checker, Finite, Model, rules};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Channel { sent: u8, in_flight: Vec<u8>, delivered: Vec<u8> }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum ChannelChoice { Send, Deliver, Drop }
# struct LossyChannel { messages: u8 }
# impl Model for LossyChannel {
#     type State = Channel;
#     type Choice = ChannelChoice;
#     type Projection = Channel;
#     fn initial_states(&self) -> Vec<Channel> {
#         vec![Channel { sent: 0, in_flight: Vec::new(), delivered: Vec::new() }]
#     }
#     fn choices(&self, _state: &Channel) -> Vec<ChannelChoice> {
#         ChannelChoice::all()
#     }
#     fn apply(&self, state: &Channel, choice: &ChannelChoice) -> Option<Channel> {
#         let mut next = state.clone();
#         match choice {
#             ChannelChoice::Send if next.sent < self.messages => {
#                 next.sent += 1;
#                 next.in_flight.push(next.sent);
#             }
#             ChannelChoice::Deliver if !next.in_flight.is_empty() => {
#                 let message = next.in_flight.remove(0);
#                 next.delivered.push(message);
#             }
#             ChannelChoice::Drop if !next.in_flight.is_empty() => {
#                 next.in_flight.remove(0);
#             }
#             _ => return None,
#         }
#         Some(next)
#     }
#     fn project(&self, state: &Channel) -> Channel {
#         state.clone()
#     }
# }
rules! {
    ChannelRules for Channel;
    /// Every message that left the sender is in flight or delivered.
    always no_lost_message: |s| s.in_flight.len() + s.delivered.len() == usize::from(s.sent);
    /// Every message can reach the receiver. Without this, `no_lost_message` could hold only
    /// because nothing is sent.
    sometimes all_delivered: |s| s.delivered.len() == 2;
}

rules! {
    OrderRules for Channel;
    /// The receiver gets messages in the order they were sent.
    always delivered_in_order: |s| s.delivered.windows(2).all(|pair| pair[0] < pair[1]);
}

Checker::new(LossyChannel { messages: 2 })
    .rules(ChannelRules::all_rules().with_failing_exception(ChannelRules::NoLostMessage))
    .rules(OrderRules::all_rules())
    .run()
    .assert_all_pass();
```

When the assertion passes, it prints the report. When it fails, the panic message lists every
problem. For each rule that does not do what it must, it shows the decision and the shortest path.
Then it shows the full report.

## Writing a model by hand

A world covers components that talk through their environment. For other cases, implement [`Model`]
directly. It has four required items and two optional items:

| Item                   | Purpose                                                                                               |
| ---------------------- | ----------------------------------------------------------------------------------------------------- |
| `initial_states`       | The states where the search starts.                                                                   |
| `choices`              | Every choice that can happen in a state. A choice that is not possible in the state is allowed.       |
| `apply`                | The next state, or `None` when the choice is not possible. Must be pure and deterministic.            |
| `project`              | The data that the rules read.                                                                         |
| `canonical` (optional) | One representative for each group of symmetric states, for example two states with the peers swapped. |
| `describe` (optional)  | Readable text for a choice in paths and traces. The default is the `Debug` output.                    |

In a model, put only the environment in the logic of the model: the network and its faults, the
timer that fires, and the calls that the app makes. For the logic of the component, call the real
step function. Then the checker checks the real code, not a copy of it.

### Finite choices with `#[derive(Finite)]`

Most `choices` functions list every combination of peer, frame kind, and fault. Derive [`Finite`] on
the choice type and on its parts. Then `choices` is one line:

```rust
# use bitwarden_test::model_check::{Finite, Model};
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum Peer { A, B }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum FrameKind { Hello, Data }
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct State;
# struct Network;
#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
enum Choice {
    Send { from: Peer, frame: FrameKind },
    TimerFires(Peer),
    Restart,
}

impl Model for Network {
#     type State = State;
#     type Choice = Choice;
#     type Projection = State;
#     fn initial_states(&self) -> Vec<State> {
#         vec![State]
#     }
#     fn apply(&self, _state: &State, _choice: &Choice) -> Option<State> {
#         None
#     }
#     fn project(&self, state: &State) -> State {
#         state.clone()
#     }
    fn choices(&self, _state: &State) -> Vec<Choice> {
        Choice::all()
    }
}
# assert_eq!(Network.choices(&State).len(), 2 * 2 + 2 + 1);
```

The derive lists the variants in declaration order. For each variant, it lists every combination of
the field values, and the first field changes slowest. `bool`, `()`, `Option`, and tuples of up to
four `Finite` types also implement the trait. The [`Finite`] docs show the same implementation
written by hand.

### Rules with `rules!`

[`rules!`] declares a set of rules for one projection type. It declares an enum with one variant for
each rule, and the function `all_rules`, which returns a [`RuleSet`]. The variant of a rule is its
name in camel case. Reports show the snake case name. The doc comment of each rule becomes its
decision, so you cannot declare a rule without a decision:

```rust
use std::collections::HashSet;

use bitwarden_test::model_check::{RuleId, rules};
# #[derive(Debug)]
# struct Session { established: bool }
# impl Session {
#     fn is_established(&self) -> bool {
#         self.established
#     }
# }
# #[derive(Debug)]
# struct SessionProjection { delivered: Vec<u32>, sessions: Vec<Session> }

rules! {
    SessionRules for SessionProjection;
    /// A message is never delivered twice.
    always no_duplicate_delivery: |s| s.delivered.iter().collect::<HashSet<_>>().len() == s.delivered.len();
    /// Two peers can establish a session. Without this, `no_duplicate_delivery` could hold only
    /// because no session exists.
    sometimes session_established: |s| s.sessions.iter().any(Session::is_established);
}

let rules = SessionRules::all_rules();
assert_eq!(rules.rules()[0].decision(), "A message is never delivered twice.");
assert_eq!(SessionRules::NoDuplicateDelivery.name(), "no_duplicate_delivery");
```

Without the macro, write the enum, its [`RuleId`] implementation, and `all_rules` by hand. The
[`RuleSet`] docs show this form. Rules depend only on the projection type, so the rules of a
component can be in a different place from its model.

### Symmetry

Two states can be the same up to a symmetry, for example when two identical peers are swapped. For
such states, return the same value from `canonical`. The checker then counts them as one state. The
rules must give the same result for both states.

The checker keeps the real states and uses the canonical form only to find repeats. So every
reported path is a real execution that a replay can follow.

## Limits

```rust
use std::time::Duration;

# use bitwarden_test::model_check::{Checker, Finite, Model, rules};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Channel { sent: u8, in_flight: Vec<u8>, delivered: Vec<u8> }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum ChannelChoice { Send, Deliver, Drop }
# struct LossyChannel { messages: u8 }
# impl Model for LossyChannel {
#     type State = Channel;
#     type Choice = ChannelChoice;
#     type Projection = Channel;
#     fn initial_states(&self) -> Vec<Channel> {
#         vec![Channel { sent: 0, in_flight: Vec::new(), delivered: Vec::new() }]
#     }
#     fn choices(&self, _state: &Channel) -> Vec<ChannelChoice> {
#         ChannelChoice::all()
#     }
#     fn apply(&self, state: &Channel, choice: &ChannelChoice) -> Option<Channel> {
#         let mut next = state.clone();
#         match choice {
#             ChannelChoice::Send if next.sent < self.messages => {
#                 next.sent += 1;
#                 next.in_flight.push(next.sent);
#             }
#             ChannelChoice::Deliver if !next.in_flight.is_empty() => {
#                 let message = next.in_flight.remove(0);
#                 next.delivered.push(message);
#             }
#             ChannelChoice::Drop if !next.in_flight.is_empty() => {
#                 next.in_flight.remove(0);
#             }
#             _ => return None,
#         }
#         Some(next)
#     }
#     fn project(&self, state: &Channel) -> Channel {
#         state.clone()
#     }
# }
# rules! {
#     ChannelRules for Channel;
#     /// Every message that left the sender is in flight or delivered.
#     always no_lost_message: |s| s.in_flight.len() + s.delivered.len() == usize::from(s.sent);
# }
# let model = LossyChannel { messages: 2 };
# let rules = ChannelRules::all_rules();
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

The checker proves the rules for the world. Replay checks that the real system behaves like the
world. The real system is the component with its async layer around it: tasks, channels, timers, and
I/O. Replay drives the same path through the world and the real system, and compares their
projections before the first step and after each step. So it shows that the async layer adds no
behavior of its own.

### Replaying a world

[`RealWorld`] gives each part of the world a real counterpart:

- The components: the real code, driven through its real API.
- Each environment part: a function that makes one choice of the part happen in the real system. It
  usually calls a test double, for example a network that holds frames until the replay delivers or
  loses one.
- The projection: a function that reads the projection from the real system.

The real counterpart of the door example is the motor door of `driver.rs`:

```rust
# use bitwarden_test::model_check::{Finite, Paths, RealWorld, Replay, World};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# enum Door { Closed, Open, Locked }
# #[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
# enum DoorAction { Open, Close, Lock, Unlock }
# impl Door {
#     fn step(&self, action: &DoorAction) -> Option<Door> {
#         match (self, action) {
#             (Door::Closed, DoorAction::Open) => Some(Door::Open),
#             (Door::Open, DoorAction::Close) => Some(Door::Closed),
#             (Door::Closed, DoorAction::Lock) => Some(Door::Locked),
#             (Door::Locked, DoorAction::Unlock) => Some(Door::Closed),
#             _ => None,
#         }
#     }
# }
# struct MotorDoor { door: Door }
# impl MotorDoor {
#     async fn run(&mut self, action: DoorAction) {
#         if let Some(next) = self.door.step(&action) { self.door = next; }
#     }
#     async fn open(&mut self) { self.run(DoorAction::Open).await }
#     async fn close(&mut self) { self.run(DoorAction::Close).await }
#     async fn lock(&mut self) { self.run(DoorAction::Lock).await }
#     async fn unlock(&mut self) { self.run(DoorAction::Unlock).await }
#     fn state(&self) -> Door { self.door.clone() }
# }
fn real_door() -> impl Replay<Door> {
    RealWorld::new(async || MotorDoor { door: Door::Closed })
        .every_event(async |door, action: &DoorAction| match action {
            DoorAction::Open => door.open().await,
            DoorAction::Close => door.close().await,
            DoorAction::Lock => door.lock().await,
            DoorAction::Unlock => door.unlock().await,
        })
        .project_with(async |door| door.state())
}

let world = World::single(Door::Closed, Door::step).state_as_projection();
# futures::executor::block_on(async {
real_door()
    .replay_all(&world, Paths::up_to_depth(&world, 12))
    .await
    .unwrap();
# });
```

[`RealWorld::new`] takes a function that starts a new real system. Replay starts one for each path.
For a world with environment parts, add one counterpart for each part with
[`RealWorld::environment`]. The function gets the real system and the choice of the part, in the
type of the part:

```rust
# use bitwarden_test::model_check::{ComponentId, Environment, RealWorld};
# #[derive(Clone, Debug, PartialEq, Eq, Hash)]
# struct Frame;
# struct LossyNetwork;
# impl Environment for LossyNetwork {
#     type Event = ();
#     type Action = ();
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

Each counterpart returns when the projection can see all effects of the choice. A replay that finds
a part with no counterpart panics, and names the part.

The retrying sender example shows a full real system in `replay.rs`: two drivers, a test network,
test timers, and the app. A paused tokio clock cannot fire the timers of the world: the world can
fire any running timer next, but real timers fire in the order of their deadlines. So the drivers
get their timers from outside, and the replay fires a test timer.

### Choosing the paths

[`Paths::up_to_depth`] lists every path up to a depth. The number of paths grows fast with the
depth. To keep a deterministic sample, use [`Paths::sample`]. Replay a failing path from a report
too: the real system must show the same failure. The retrying sender example does both.

A mismatch prints the path and a line diff of the two projections:

```text
The real system and the model disagree after step 5.
Path:
  1. the app asks a to send 1 to b
  2. the network delivers Data(1) from a to b
  3. the network delivers Ack(1) from b to a
  4. the app asks a to send 2 to b
  5. the network delivers Data(2) from a to b
  6. the network delivers Ack(2) from b to a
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

### Replaying a model written by hand

For a [`Model`] that you write by hand, implement [`RealSystem`]. Its `apply` makes one choice of
the model happen for real, and its `project` reads the projection. Then call [`replay_all`] with a
function that starts a new real system for each path. For one path, call [`replay()`]. The tests in
`crates/bitwarden-test/tests/model_check/replay.rs` show this.

### Async runtimes

The replay functions return plain futures and do not depend on an async runtime. A tokio test with a
paused clock (`#[tokio::test(start_paused = true)]`) works, and it skips the sleeps in the real
system. Outside a test, build the runtime with `start_paused(true)`, as `main` of the door example
does.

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
        "end state": "ChannelProjection { ... }",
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
2. Move the tests from `crates/bitwarden-test/tests/model_check/`, the `model_check_*` examples from
   `crates/bitwarden-test/examples/` with their `[[example]]` entries, and the `tokio`
   dev-dependency.
3. Move `crates/bitwarden-test-macro/src/model_check.rs` into a new proc macro crate, or keep it.
   Change `harness_path()` to the path of the new crate.
4. Remove the `model-check` feature and the `rayon` dependency from `bitwarden-test`.
5. In the tests, in the examples, and in this README, replace `bitwarden_test::model_check` with the
   name of the new crate.
