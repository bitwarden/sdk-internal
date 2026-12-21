//! Tests for the model-check harness. They use the harness in the same way as the tests of a
//! component.

mod counter;
mod determinism;
mod finite;
mod limits;
mod lossy_channel;
mod readme_example;
mod replay;
mod rules_macro;
mod symmetric;
mod trace;

/// The README shows `readme_example.rs` as its complete example. This test makes sure that the two
/// stay the same.
#[test]
fn the_readme_shows_the_example_test_file() {
    let readme = include_str!("../../src/model_check/README.md");
    let example = include_str!("readme_example.rs");
    assert!(
        readme.contains(&format!("```rust,ignore\n{example}```")),
        "update the example in src/model_check/README.md to match tests/model_check/readme_example.rs"
    );
}
