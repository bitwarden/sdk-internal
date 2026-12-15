# Project Wycheproof vectors

Unmodified copies of the `testvectors_v1/` files that the `bitwarden-crypto-primitives` Wycheproof
suite (`crates/bitwarden-crypto-primitives/tests/wycheproof/`) reads, taken from
[C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit
`c0cfeee0654850a5f407628a00381e6e685227cd`. Licensed under Apache-2.0; see [LICENSE](LICENSE).

To update, copy the same files from a newer upstream commit, record that commit here, and run
`cargo test -p bitwarden-crypto-primitives --test wycheproof`.
