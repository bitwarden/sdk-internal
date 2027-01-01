# Model check

The model checker tests a component that is written as a pure step function. It starts from the
first state, and tries every choice in every state that it reaches, up to the limits that you set.
In each state, it checks your rules. So it finds bugs that need a rare order of inputs, for example
a timer that fires while an acknowledgement is still on the network. A unit test tries only the
orders that you think of.

The checker runs in tests only.

## Setup

The setup depends on whether a production type derives [`Finite`]. [`Finite`] lists every value of a
type, and the checker needs it for inputs and choices.

### Only tests use the crate

Add the crate to the dev-dependencies, with the `checker` feature:

```toml
[dev-dependencies]
bitwarden-model-check = { workspace = true, features = ["checker"] }
```

The workspace entry of the crate turns off its default features. So you must name `checker`.

### A production type derives `Finite`

1. Add the crate as an optional dependency, without features, behind a feature of your crate.
2. Add the crate as a dev-dependency, with the `checker` feature, for your tests.
3. Derive [`Finite`] only when your feature is on.

```toml
[features]
model-check = ["dep:bitwarden-model-check"]

[dependencies]
bitwarden-model-check = { workspace = true, optional = true }

[dev-dependencies]
bitwarden-model-check = { workspace = true, features = ["checker"] }
```

```rust
#[derive(Clone)]
#[cfg_attr(feature = "model-check", derive(bitwarden_model_check::Finite))]
enum Phase {
    Idle,
    Waiting,
}
```

The derive is in production code, so a dev-dependency is not enough. But a production build must not
contain the checker. The `checker` feature adds the checker, the rules, and replay. It also adds
their dependencies, for example rayon. Without `checker`, the crate has only [`Finite`] and its
derive.

A test in another crate must turn on the `model-check` feature of the production crate. When only
the unit tests of the production crate check the type, the dev-dependency is enough:
`#[cfg_attr(test, derive(bitwarden_model_check::Finite))]`. The door example uses a plain derive,
because its `main` also runs the checker, and `cargo run` does not build with `cfg(test)`.

### Imports

All public items are in the crate root: `use bitwarden_model_check::{...}`.

## Key terms

This README uses each word below for one thing only.

| Word                  | Meaning                                                                                                                                                          |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Component**         | The production code under test. It has a state and one pure step function, which takes the state and an input.                                                   |
| **Input**             | What arrives at a component, for example a call, a frame, or a timer that fires.                                                                                 |
| **Output**            | What a component gives back, for example a frame to send or a timer to start.                                                                                    |
| **Environment part**  | A part of everything around the components, for example a network, timers, or the app. It makes inputs, and it handles outputs.                                  |
| **World**             | The components and the environment parts together.                                                                                                               |
| **State**             | The data of the whole world at one moment: the state of each component and of each environment part.                                                             |
| **Choice**            | One thing that can happen next in a state, for example "the network delivers this frame". Each choice belongs to one environment part.                           |
| **Projection**        | The part of a state that the rules read, for example the messages that reached the app.                                                                          |
| **Choice projection** | The part of a choice that a step rule reads. In a world from [`World::single`], it is the input that the component gets.                                         |
| **Rule**              | A check of the projection. A state rule reads one state. A step rule reads the states before and after one step, and can read the choice projection of the step. |
| **Decision**          | What the spec says that a rule checks, in plain words. It is the doc comment of the rule.                                                                        |
| **End state**         | A state where no choice leads to a next state, for example when the app made all its calls and nothing is in flight.                                             |
| **Path**              | A list of choices from the first state. A report shows a shortest path to each failure.                                                                          |
| **Model**             | Anything that the checker can explore: the [`Model`] trait. A world is a model. You can also write a model by hand.                                              |
| **System**            | The real code that a model describes, with test doubles for its environment. The text calls it the real system.                                                  |
| **Replay**            | Drives a path through the model and through the real system at the same time, and compares their projections after each step.                                    |

## A first check: the door

The example [`door/`](examples/door/) checks a door with a lock and a keypad. The keypad blocks
after too many wrong codes. The door is a component with three states. This is the door, its rules,
and the check:

```rust
use bitwarden_model_check::{Checker, Finite, World, rules};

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
    fn handle(&self, input: &DoorInput) -> Door {
        match (self, input) {
            (Door::Closed, DoorInput::Open) => Door::Open,
            (Door::Open, DoorInput::Close) => Door::Closed,
            (Door::Closed, DoorInput::Lock) => Door::Locked { failed_attempts: 0 },
            (Door::Locked { failed_attempts }, DoorInput::Unlock(_))
                if *failed_attempts >= MAX_FAILED_ATTEMPTS =>
            {
                self.clone()
            }
            (Door::Locked { .. }, DoorInput::Unlock(Code::Right)) => Door::Closed,
            (Door::Locked { failed_attempts }, DoorInput::Unlock(Code::Wrong)) => Door::Locked {
                failed_attempts: failed_attempts + 1,
            },
            _ => self.clone(),
        }
    }
}

rules! {
    DoorRules for Door, DoorInput;
    /// A locked door counts at most `MAX_FAILED_ATTEMPTS` failed attempts. The type allows any
    /// `u8`, so only the logic of `Door::handle` keeps the count in range.
    always failed_attempts_stay_in_range: |s| match s {
        Door::Locked { failed_attempts } => *failed_attempts <= MAX_FAILED_ATTEMPTS,
        Door::Closed | Door::Open => true,
    };
    /// The door can reach the maximum of failed attempts. Without this,
    /// `failed_attempts_stay_in_range` and `failed_attempts_never_go_down` could hold only because
    /// no one enters enough wrong codes.
    sometimes maximum_failed_attempts_reached: |s| {
        *s == Door::Locked { failed_attempts: MAX_FAILED_ATTEMPTS }
    };
    /// While the door stays locked, its count of failed attempts never goes down. Only the right
    /// code, entered before the maximum is reached, unlocks the door and ends the count.
    always step failed_attempts_never_go_down: |before, after| match (before, after) {
        (Door::Locked { failed_attempts: before }, Door::Locked { failed_attempts: after }) => {
            after >= before
        }
        _ => true,
    };
    /// The right code can unlock a locked door. Without this, `failed_attempts_stay_in_range`
    /// could hold for a keypad that never unlocks the door. It must be a step rule: a closed door
    /// at the start and a closed door after an unlock are the same state, so a state rule cannot
    /// tell them apart.
    sometimes step right_code_unlocks_door: |before, input, after| {
        matches!(
            (before, input, after),
            (Door::Locked { .. }, DoorInput::Unlock(Code::Right), Door::Closed)
        )
    };
    /// A wrong code never unlocks the door. The rule reads the input of the step: the states
    /// before and after an unlock do not show which code the person entered.
    never step wrong_code_unlocks_door: |before, input, after| {
        matches!(
            (before, input, after),
            (Door::Locked { .. }, DoorInput::Unlock(Code::Wrong), Door::Closed)
        )
    };
}

let world = World::single(Door::Closed, Door::handle).state_as_projection();

Checker::new(world)
    .rules(DoorRules::all_rules())
    .run()
    .assert_all_pass();
```

`Door::handle` is the step function of the door. The harness calls it the step function. In your
code, it can have any name. It returns the next state. When the door does not act on an input, for
example a code after the keypad blocks, it returns the same state.

[`World::single`] makes a world with one component. Every input can arrive in every state, so the
input type must derive [`Finite`]. [`World::state_as_projection`] makes the state of the door the
projection, so the rules read `Door`. In a world from [`World::single`], the choice projection of a
step is the input of the step, so the step rules can read `DoorInput`. The first line of the rule
set names both types. The search finds six states: closed, open, and locked with 0 to 3 failed
attempts.

In the example, the door is in [`door.rs`](examples/door/door.rs), the rules are in
[`tests/rules.rs`](examples/door/tests/rules.rs), and the world is in
[`tests/world.rs`](examples/door/tests/world.rs).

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

The example [`retrying_sender/`](examples/retrying_sender/) checks two peers that send messages over
a network that can lose frames. A peer sends a message again until it gets an acknowledgement. The
world has two components and three environment parts.
[`tests/world/mod.rs`](examples/retrying_sender/tests/world/mod.rs) builds the world: the two peers,
the network, the retry timers, the app, and the projection function.

[`World::new`] takes the step function of the components. It returns the next state and a list of
outputs. In each state, the choices of the world are the choices of all environment parts. When a
choice happens:

1. Its environment part applies it, and returns inputs. Each input has the name of the component
   that gets it.
2. Each component takes its input, and returns outputs.
3. Every environment part handles every output, in the order the parts were added. Each part keeps
   the outputs that it cares about. For example, the network keeps "send frame".

A component accepts whatever its callers pass, so its step function always decides an outcome:

- Ignore the input: return the same state and no outputs. For example, a peer ignores an
  acknowledgement of a message that it does not wait for.
- Reject the input: return an output that tells the caller. For example, a peer that waits for an
  acknowledgement rejects a send, and the app part records the rejection.

Only the environment parts decide what cannot happen: their choices, and their `apply`, which
returns `None` for a choice that cannot happen in a state. For example, a retry timer fires only
while it runs. A step function that returns no next state would hide a branch from everything that
the checker proves.

The projection function gets a [`WorldView`]. It reads the state of a component by name, and the
state of an environment part by the type of the part. Keep only the data that the rules need, so the
rules do not depend on the internals of the components.

The first version of the peer has a bug: when an acknowledgement is late, the receiver gives the
second copy to the app. The rule `message_delivered_twice` fails, and the report shows the shortest
path to the failure (see [Reading a report](#reading-a-report)). A second version,
`DeduplicatingPeer`, fixes the bug, and every rule passes.

### A caller that waits for an outcome

The app calls `PeerDriver::send` in [`peer_driver.rs`](examples/retrying_sender/peer_driver.rs), and
the call returns when the outcome of the send is known. The outcome arrives later, after other
steps: the peer returns the output `Acknowledged` when the acknowledgement arrives, or `GiveUp`
after its last attempt. Until then, the driver keeps the reply channel of the caller. A rejected
send returns at once. IPC's RPC works in the same way: the caller waits for the response. IPC's
plain send returns when the message is written. In the world, the app part records each outcome in
the projection. In replay, the app counterpart returns when the peer took the send, and the
projection reads the outcome of each waiting send after each step. So replay checks that the real
`send` returns the same result after the same step.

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

To run the examples:

```sh
cargo run --example door -p bitwarden-model-check
cargo run --example retrying_sender -p bitwarden-model-check
```

`cargo test -p bitwarden-model-check` runs the tests in the examples.

### A world or a model written by hand

Use a [`World`] when all of these are true:

- All components have the same type, and each one is a pure step function.
- The components interact only through environment parts.
- The search starts from one state.

When the step function needs configuration that is not part of the state, implement [`Component`] on
a struct that holds the configuration, and give it to [`World::of`].

Write a [`Model`] by hand in these cases:

- The components have different types, for example an IPC client and an RPC handler.
- You need symmetry reduction. When components are identical and the world treats them the same,
  mirror-image states (`a` waits and `b` is idle, or `b` waits and `a` is idle) lead to the same
  results. [`Model::canonical`] merges them into one state. [`World`] cannot do this yet, so a world
  with such symmetry explores every mirror image.
- The search must start from more than one state.

The [`Model`] docs list its items. In `apply`, call the real step function of the component. Then
the checker checks the real code, not a copy of it. Two states with the same canonical form must
give the same rule results. The checker keeps the real states, so every reported path is a real
execution.

## Writing rules

A state rule reads the projection of one state. Its check takes one argument, as in
`always failed_attempts_stay_in_range: |s| ...`. A step rule reads one step: the projection before
the step and the projection after it. Its check takes two arguments, and the marker `step` follows
its kind, as in `always step failed_attempts_never_go_down: |before, after| ...`. Use a step rule
when the rule is about a change. For example, a closed door at the start and a closed door after an
unlock are the same state, so only a step rule can see the unlock.

| Kind             | Must be true                                  |
| ---------------- | --------------------------------------------- |
| `always`         | In every state that the search finds.         |
| `sometimes`      | In at least one state.                        |
| `never`          | In no state. The check names the bad outcome. |
| `always step`    | For every step that the search takes.         |
| `sometimes step` | For at least one step.                        |
| `never step`     | For no step. The check names the bad step.    |
| `at_end`         | In every end state.                           |

When a bad outcome must never occur, write a `never` rule, and let its check name the bad outcome:
`never message_delivered_twice: |s| ...`. A `never` rule is an `always` rule with the opposite
check. Reports, exceptions, and assertions treat it as an `always` rule.

The search checks a step rule on every step, also on a step back to the same state or to a state
that it found before. For a step rule, a report shows a shortest path that ends with the step.

A step rule can also read the choice projection of the step. See
[When a step rule must read the input](#when-a-step-rule-must-read-the-input).

When a result must hold once everything has settled, write an `at_end` rule. It reads the end
states: the states where no choice leads to a next state. For example, the retrying sender has
`every_send_has_an_outcome`: in an end state, the other peer acknowledged each send, or a peer
rejected it, or the peer gave it up. Reports, exceptions, and assertions treat an `at_end` rule as
an `always` rule. When the search finds every reachable state and no end state, the rule checks
nothing, and [`CheckReport::assert_all_pass`] fails. A search that stops at a limit can stop before
any end state. Then the report says "no end state within limits", and
[`CheckReport::assert_all_pass_within_limits`] passes. A state that the search did not expand,
because it stopped at a limit, is not an end state.

An `always` or `never` rule also holds when its situation never happens. For example, "no message is
delivered twice" holds in a world where no message is delivered at all. So for each such rule, add
`sometimes` rules that show two things: the risky moment is reachable, and the component still does
its job. The retrying sender has all three:

| Rule                      | Kind        | Says                                                            |
| ------------------------- | ----------- | --------------------------------------------------------------- |
| `message_delivered_twice` | `never`     | The bad outcome never occurs: no message reaches the app twice. |
| `copy_reaches_receiver`   | `sometimes` | The risky moment occurs: a resent copy can reach the receiver.  |
| `all_messages_delivered`  | `sometimes` | The job gets done: every message can reach the app.             |

It also has `rejected_message_delivered`, a `never` rule, and `send_rejected`, the `sometimes` rule
that shows that a peer can reject a send. For the outcome of a send, it has
`acknowledged_means_delivered`, an `always` rule, and `every_send_has_an_outcome`, an `at_end` rule.
The `sometimes` rules `send_acknowledged` and `send_gave_up` show that both outcomes happen.

[`rules!`] declares a set of rules for one projection type. The doc comment of each rule is its
decision, so you cannot declare a rule without one. When a step rule reads the choice projection,
the first line also names the choice projection type, as in `DoorRules for Door, DoorInput;`. The
doc comment of a `sometimes` rule names the `always` rules that it supports. These are the
projection and the rules of the retrying sender, from
[`tests/rules.rs`](examples/retrying_sender/tests/rules.rs):

```rust
use std::collections::HashSet;

use bitwarden_model_check::{RuleId, rules};

#[derive(Debug, PartialEq)]
struct AppProjection {
    messages: Vec<u8>,
    delivered: Vec<u8>,
    copies_received: u8,
    rejected: Vec<u8>,
    acknowledged: Vec<u8>,
    gave_up: Vec<u8>,
}

rules! {
    AppRules for AppProjection;
    /// The app gets no message twice.
    never message_delivered_twice: |s| s.delivered.iter().collect::<HashSet<_>>().len() < s.delivered.len();
    /// A resent copy of a message can reach the receiver. Without this, `message_delivered_twice`
    /// could hold only because the receiver never sees a copy.
    sometimes copy_reaches_receiver: |s| s.copies_received > 0;
    /// Every message that the app sends can reach the app at the other peer. Without this, a
    /// duplicate check that drops too much passes the test, for example a check that drops every
    /// frame after the first.
    sometimes all_messages_delivered: |s| s.delivered == s.messages;
    /// The app gets no message whose send a peer rejected. A rejected send has no effect.
    never rejected_message_delivered: |s| s.rejected.iter().any(|message| s.delivered.contains(message));
    /// A peer can reject a send, because it still waits for an acknowledgement. Without this,
    /// `rejected_message_delivered` could hold only because no peer rejects a send.
    sometimes send_rejected: |s| !s.rejected.is_empty();
    /// A send that returns `Ok` delivered its message: the other peer acknowledges only a message
    /// that it gave to the app.
    always acknowledged_means_delivered: |s| s.acknowledged.iter().all(|message| s.delivered.contains(message));
    /// The other peer can acknowledge a send. Without this, `acknowledged_means_delivered` could
    /// hold only because no send ends with an acknowledgement.
    sometimes send_acknowledged: |s| !s.acknowledged.is_empty();
    /// A peer can give up a send after `MAX_ATTEMPTS` attempts. Without this,
    /// `every_send_has_an_outcome` could hold only because every send ends with an
    /// acknowledgement or a rejection.
    sometimes send_gave_up: |s| !s.gave_up.is_empty();
    /// When everything has settled, every send has an outcome: the other peer acknowledged it, or
    /// a peer rejected it, or the peer gave it up. So no caller of `send` waits forever.
    at_end every_send_has_an_outcome: |s| s.messages.iter().all(|message| {
        s.acknowledged.contains(message) || s.rejected.contains(message) || s.gave_up.contains(message)
    });
}

assert_eq!(AppRules::MessageDeliveredTwice.name(), "message_delivered_twice");
```

The macro declares an enum with one variant for each rule, and the function `all_rules`, which
returns a [`RuleSet`]. The [`RuleSet`] docs show a rule set written without the macro.

More guidance:

- Name a rule after the property, for example `message_delivered_twice`, not after the check.
- Keep each rule to one property.
- A rule reads only the projection and the choice projection. Put the data that a rule needs into
  them.

### When a step rule must read the input

A step rule can read what caused the step: the choice projection of the step. Its check then takes
three arguments, as in `never step wrong_code_unlocks_door: |before, input, after| ...`. The first
line of the rule set names the choice projection type after the projection type:
`DoorRules for Door, DoorInput;`.

| Model                          | Choice projection                                                                                                                              |
| ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| A world from [`World::single`] | The input that the component gets, for example `DoorInput`.                                                                                    |
| A world with environment parts | What the function of [`World::project_choice_with`] returns. The function gets a [`ChoiceView`], which gives the choice of a part by its type. |
| A model written by hand        | What [`Model::project_choice`] returns.                                                                                                        |

A world with environment parts and no [`World::project_choice_with`] has the choice projection `()`.
A rule set that names another choice projection type then does not compile with the world. A rule
set whose first line names only the projection type works with every choice projection, and its
rules cannot read it.

A check of the states alone can pass for the wrong reason. The check
`|before, after| matches!((before, after), (Door::Locked { .. }, Door::Closed))` finds a step that
unlocks the door. A door that accepts any code makes this step too, so the check also passes for a
door with a bug. When the property is about what caused a step, the rule must read the cause. So
`right_code_unlocks_door` and `wrong_code_unlocks_door` read the code from the input. The example
checks a door that accepts any code, and there `wrong_code_unlocks_door` fails.

### Assertions and exceptions

[`CheckReport::assert_all_pass`] asserts that every `always` and `never` rule holds and every
`sometimes` rule is reached. When it fails, the panic message shows the decision and the shortest
path of each problem, and then the full report.

[`CheckReport::assert_all_pass`] means that the rules are proven for this world. So a search that a
limit stopped fails it, also when every rule passes within the limit. Use
[`CheckReport::assert_all_pass_within_limits`] only when a bounded check is what the test means.

When a rule must not pass, give it an exception in its rule set, before the run:

| Exception                               | Meaning                                   |
| --------------------------------------- | ----------------------------------------- |
| [`RuleSet::with_failing_exception`]     | The `always` or `never` rule must fail.   |
| [`RuleSet::with_unreachable_exception`] | The `sometimes` rule must not be reached. |

An exception is binding: when the rule passes, the assertion fails. A failing exception also shows
that the rule can fail at all. A rule that never fails, even on code with a bug, proves nothing. The
retrying sender gives `message_delivered_twice` a failing exception for the first version of the
peer.

The enum of a rule set names its rules, so an exception can name only a rule of its own set. A run
can take more than one rule set. Call `rules` once for each set. All sets read the same projection
type and the same choice projection type. In this toy world, the projection is a light, and each
press of the switch turns the light on or off:

```rust
use bitwarden_model_check::{Checker, World, rules};

fn press(on: &bool, _press: &()) -> bool {
    !*on
}

rules! {
    SwitchRules for bool;
    /// Someone can turn the light on.
    sometimes light_on: |s| *s;
}

rules! {
    DarkRules for bool;
    /// The light is never on. The light can turn on, so this rule must fail.
    never on: |s| *s;
}

let world = World::single(false, press).state_as_projection();

Checker::new(world)
    .rules(SwitchRules::all_rules())
    .rules(DarkRules::all_rules().with_failing_exception(DarkRules::On))
    .run()
    .assert_all_pass();
```

## Reading a report

A test that passes prints its report. To see it, run `cargo test -- --nocapture`. This is the report
of the first version of the retrying sender:

```text
Model check: 1402 states, depth 20, 5.5ms.
The search found every reachable state.
  message_delivered_twice       FAILS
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
          rejected: [],
          acknowledged: [],
          gave_up: [],
      }
  copy_reaches_receiver         reached
  all_messages_delivered        reached
  rejected_message_delivered    holds
  send_rejected                 reached
  acknowledged_means_delivered  holds
  send_acknowledged             reached
  send_gave_up                  reached
  every_send_has_an_outcome     holds
```

- **states** is the number of distinct states that the search found. **depth** is the number of
  steps to the deepest state.
- **The search found every reachable state** means that the results are a proof for this world. When
  the search stops at a limit, the report says so, each result says "within limits", and
  [`CheckReport::assert_all_pass`] fails.
- An `always` or `never` rule **holds** or **FAILS**. For a failing rule, the report shows the
  decision, a shortest path to a state that breaks the rule, and the projection at the end of the
  path.
- A `sometimes` rule is **reached** or **NOT REACHED**.
- An `at_end` rule **holds** or **FAILS**, like an `always` rule. When the search found no end
  state, it says **NO END STATE**.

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
use bitwarden_model_check::{Model, Replayer, System};

async fn replay<Checked: Model>(world: Checked, real: impl System<Checked>) {
    Replayer::new(world, real)
        .max_depth(12)
        .run()
        .await
        .assert_all_match();
}
```

The door example replays its world against a motor door, which takes a second for each move.
[`tests/replay.rs`](examples/door/tests/replay.rs) builds the real system, and `replay_door` in
[`tests/mod.rs`](examples/door/tests/mod.rs) runs the replay.

### The real system of a world

[`RealWorld`] builds the real system of a world in the same shape as the world:

| Part of the world | In the real system                                                                                               |
| ----------------- | ---------------------------------------------------------------------------------------------------------------- |
| Components        | The real code, driven through its real API. [`RealWorld::new`] takes a function that starts a new real system.   |
| Environment parts | One counterpart for each part: a function that makes one choice of the part happen ([`RealWorld::environment`]). |
| Projection        | A function that reads the projection from the real system ([`RealWorld::project_with`]).                         |

For a world from [`World::single`], [`RealWorld::handle_input`] says how the real system takes one
input, as in [`tests/replay.rs`](examples/door/tests/replay.rs) of the door. For a world with
environment parts, add one counterpart for each part. The function gets the real system and the
choice, in the choice type of the part.

Each counterpart returns when the projection can see all effects of the choice. A function that
builds the real system returns `impl System<Checked>` for a type parameter `Checked`. Then the same
real system replays every world with the same projection type.

The retrying sender has a full real system in
[`tests/replay/mod.rs`](examples/retrying_sender/tests/replay/mod.rs), with one counterpart for each
of its three environment parts. Each peer runs in a driver task, and the counterparts are a test
network, test timers, and calls to the drivers. The test network holds the frames that the drivers
send, until the replay delivers or loses one. A paused tokio clock cannot replace the test timers:
the world can fire any running timer next, but real timers fire in the order of their deadlines. So
a driver gets its timer from outside, and the replay fires a test timer.

### Choosing the paths

The [`Replayer`] docs list the methods that choose the paths. The number of paths grows fast with
the depth: the retrying sender has 459 paths of up to 6 steps, and 19,446 of up to 10 steps. So the
replayer has a depth limit by default, [`Replayer::DEFAULT_MAX_DEPTH`], and the checker does not.
Replay the paths of the checker report too, with [`Replayer::paths_from`]. Then the real system must
show each failure that the checker found.

### Reading a replay report

[`ReplayReport::assert_all_match`] panics when the real system and the model disagree on a path. The
message shows how many paths disagree, and the first one in full: the step after which they
disagree, the path, and a line diff of the two projections. This is the start of the report for a
test network with a planted fault, which loses the second data frame:

```text
Replay: the real system and the model disagree on 23 of 144 paths. The first one:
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
        rejected: [],
        acknowledged: [
            1,
        ],
        gave_up: [],
    }
```

Then the report lists up to 10 other paths where the two disagree, one line for each path:

```text
The other paths where they disagree:
  - after step 5: 1. the app asks a to send 1 to b; 2. the network delivers Data(1) from a to b; 3. the network loses Ack(1) from b to a; 4. the retry timer of a fires; 5. the network delivers Data(1) from a to b
```

When every path matches, the assertion prints one line, for example "Replay: the real system matches
the model on all 3516 paths."

A panic in the real system is a mismatch too. For example, a test double panics when it cannot make
a choice of the path happen. The report then shows the step and the panic message. A test can also
read the report as data: [`ReplayReport`] has the number of paths and each [`Mismatch`].

### Replay of a model written by hand

For a model written by hand, build the real system with [`RealModel`]. It has the shape of
[`RealWorld`], with one function for every choice of the model: [`RealModel::handle_choice`]. The
tests in [`tests/model_check/replay.rs`](tests/model_check/replay.rs) show this.

### Async runtimes

[`Replayer::run`] returns a plain future, and does not depend on an async runtime. A tokio test with
a paused clock (`#[tokio::test(start_paused = true)]`) skips the sleeps in the real system. Outside
a test, build the runtime with `start_paused(true)`, as `main` of the door example does.

## Reference

### Limits

```rust
use std::time::Duration;

use bitwarden_model_check::{Checker, Model};

fn check(world: impl Model) {
    Checker::new(world)
        .max_depth(12)                       // steps from the first state
        .max_states(200_000)                 // distinct states
        .time_budget(Duration::from_secs(5)) // checked between depths
        .run();
}
```

With no limits set, the only limit is [`Limits::DEFAULT_MAX_STATES`] (one million states). So the
search of a world with no upper bound on its states stops there, before memory runs out.
[`Checker::unlimited_states`] removes this limit. A depth limit counts as reached only when states
exist beyond it. At the depth limit, the search still checks the step rules on the steps between
states that it found. So the path of a step rule can be one step longer than the limit.

### How the search works

The search is breadth first, so each reported path is a shortest path. It finds the states of each
depth in parallel, but two runs give the same report, unless a time budget stops them. When a run
has a step rule, the search projects each state that it expands once, and the state and the choice
of each step once. It stops when every step rule has its result: an `always step` rule fails, or a
`sometimes step` rule is reached. The search keeps a 64-bit fingerprint of each state: below about
six million states, the chance that two states have the same fingerprint is less than one in a
million.

### `Finite`

[`Finite`] lists every value of a type. [`World::single`] needs it for the input type, and a model
written by hand can use it for its choices. Derive it:

```rust
use bitwarden_model_check::Finite;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Finite)]
enum Peer {
    A,
    B,
}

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

To derive [`Finite`] on a production type, see
[A production type derives `Finite`](#a-production-type-derives-finite).
