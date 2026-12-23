//! Tests of `World`: how inputs reach components, and how outputs reach environment parts.

use bitwarden_test::model_check::{Checker, ComponentId, Environment, Model, World, rules};

/// A counter that counts up on `Up` and reports each new count with an output. It ignores `Up`
/// at 2.
fn count(count: &u8, _up: &Up) -> (u8, Vec<Counted>) {
    if *count < 2 {
        (count + 1, vec![Counted(count + 1)])
    } else {
        (*count, Vec::new())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Up;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Counted(u8);

/// Sends `Up` to the component `to`, at any time.
struct Pusher {
    to: ComponentId,
}

impl Environment for Pusher {
    type Input = Up;
    type Output = Counted;
    type State = ();
    type Choice = ();

    fn initial_state(&self) {}

    fn choices(&self, _state: &()) -> Vec<()> {
        vec![()]
    }

    fn apply(&self, _state: &mut (), _choice: &()) -> Option<Vec<(ComponentId, Up)>> {
        Some(vec![(self.to, Up)])
    }
}

/// Keeps every output that it handles.
struct Log;

impl Environment for Log {
    type Input = Up;
    type Output = Counted;
    type State = Vec<(ComponentId, u8)>;
    type Choice = std::convert::Infallible;

    fn initial_state(&self) -> Self::State {
        Vec::new()
    }

    fn choices(&self, _state: &Self::State) -> Vec<Self::Choice> {
        Vec::new()
    }

    fn apply(
        &self,
        _state: &mut Self::State,
        choice: &Self::Choice,
    ) -> Option<Vec<(ComponentId, Up)>> {
        match *choice {}
    }

    fn handle_output(&self, log: &mut Self::State, from: ComponentId, Counted(count): &Counted) {
        log.push((from, *count));
    }
}

#[test]
fn every_environment_part_handles_every_output() {
    let world = World::new(count)
        .component("counter", 0)
        .environment(Pusher { to: "counter" })
        .environment(Log)
        .project_with(|world| world.environment::<Log>().clone());
    let state = &world.initial_states()[0];
    let choice = world.choices(state).remove(0);
    let next = world.apply(state, &choice).expect("the pusher pushes");
    assert_eq!(world.project(&next), vec![("counter", 1)]);
}

#[test]
fn a_component_that_ignores_its_input_keeps_its_state() {
    let world = World::new(count)
        .component("counter", 0)
        .environment(Pusher { to: "counter" })
        .project_with(|world| *world.only());
    let state = &world.initial_states()[0];
    let choice = world.choices(state).remove(0);
    let mut state = world.apply(state, &choice).expect("the pusher pushes");
    state = world.apply(&state, &choice).expect("the pusher pushes");
    let ignored = world.apply(&state, &choice).expect("the pusher pushes");
    assert_eq!(ignored, state);

    let report = Checker::new(world).run();
    // The counts 0, 1, and 2. The counter ignores a third `Up`.
    assert_eq!(report.states, 3);
    assert!(report.is_complete());
}

#[test]
#[should_panic(expected = "the world has no component named `missing`")]
fn an_input_for_an_unknown_component_panics() {
    let world = World::new(count)
        .component("counter", 0)
        .environment(Pusher { to: "missing" })
        .project_with(|world| *world.only());
    let state = &world.initial_states()[0];
    let choice = world.choices(state).remove(0);
    world.apply(state, &choice);
}

#[test]
#[should_panic(
    expected = "the world already has an environment part of type `Pusher`. A world \
                           can have one part of each type."
)]
fn a_second_part_of_one_type_panics() {
    let _world = World::new(count)
        .component("first", 0)
        .component("second", 0)
        .environment(Pusher { to: "first" })
        .environment(Pusher { to: "second" });
}

#[test]
fn the_choice_view_gives_the_choice_only_to_its_own_part() {
    let world = World::new(count)
        .component("counter", 0)
        .environment(Pusher { to: "counter" })
        .environment(Log)
        .project_with(|world| *world.only())
        .project_choice_with(|choice| {
            (
                choice.environment::<Pusher>().is_some(),
                choice.environment::<Log>().is_some(),
            )
        });
    let state = &world.initial_states()[0];
    let choice = world.choices(state).remove(0);
    assert_eq!(world.project_choice(&choice), (true, false));
}

rules! {
    /// The rules of a counter that the pusher pushes.
    PushRules for u8, bool;
    /// The counter counts up only on a push.
    always step counts_up_only_on_a_push: |before, pushed, after| after <= before || *pushed;
    /// A push can count up the counter.
    sometimes step push_counts_up: |before, pushed, after| *pushed && after > before;
}

#[test]
fn a_step_rule_reads_the_choice_projection_of_a_world() {
    let world = World::new(count)
        .component("counter", 0)
        .environment(Pusher { to: "counter" })
        .project_with(|world| *world.only())
        .project_choice_with(|choice| choice.environment::<Pusher>().is_some());
    Checker::new(world)
        .rules(PushRules::all_rules())
        .run()
        .assert_all_pass();
}

#[test]
#[should_panic(expected = "the world has no environment part of type")]
fn the_choice_of_a_part_that_the_world_does_not_have_panics() {
    let world = World::new(count)
        .component("counter", 0)
        .environment(Pusher { to: "counter" })
        .project_with(|world| *world.only())
        .project_choice_with(|choice| choice.environment::<Log>().is_some());
    let state = &world.initial_states()[0];
    let choice = world.choices(state).remove(0);
    world.project_choice(&choice);
}
