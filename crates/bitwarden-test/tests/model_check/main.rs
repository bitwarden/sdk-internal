//! Tests for the model-check harness, written the way a component's tests use it.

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

/// The README shows `readme_example.rs` as its complete example. This test keeps the two equal.
#[test]
fn the_readme_shows_the_example_test_file() {
    let readme = include_str!("../../src/model_check/README.md");
    let example = include_str!("readme_example.rs");
    assert!(
        readme.contains(&format!("```rust,ignore\n{example}```")),
        "update the example in src/model_check/README.md to match tests/model_check/readme_example.rs"
    );
}
