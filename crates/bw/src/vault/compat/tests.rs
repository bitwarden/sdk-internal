//! Snapshot tests: the output must match, byte for byte, what the TypeScript CLI prints with
//! `--pretty` for the same item. See `snapshots/README.md`.

use bitwarden_vault::CipherView;

use super::ItemResponse;

/// Renders `input` the way `bw get item --pretty` does and compares it with the TypeScript
/// output.
fn assert_matches_typescript(input: &str, expected: &str) {
    let view: CipherView = serde_json::from_str(input).expect("snapshot input is a CipherView");
    let response = ItemResponse::try_from(&view).expect("item renders");
    let actual = serde_json::to_string_pretty(&response).expect("response serializes") + "\n";
    assert_eq!(actual, expected);
}

macro_rules! snapshot_test {
    ($name:ident) => {
        #[test]
        fn $name() {
            assert_matches_typescript(
                include_str!(concat!("snapshots/", stringify!($name), ".input.json")),
                include_str!(concat!("snapshots/", stringify!($name), ".ts-cli.json")),
            );
        }
    };
}

snapshot_test!(login);
snapshot_test!(login_view_password_false);
snapshot_test!(login_minimal);
snapshot_test!(secure_note);
snapshot_test!(card);
snapshot_test!(identity);
snapshot_test!(ssh_key);
