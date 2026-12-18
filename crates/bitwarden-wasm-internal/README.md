# bitwarden-wasm-internal

**Note:** This is only for internal use. Bitwarden will not provide any support for this crate.

Bitwarden WASM internal exposes WebAssembly bindings for the Bitwarden SDK. This crate should
contain no logic but rather only handle WASM unique conversions and bindings. Business logic
**MUST** be placed in the relevant feature crates.

## Getting Started

### Requirements

- `wasm32-unknown-unknown` rust target.
- `binaryen` for `wasm-opt` and `wasm2js`. `build.sh` uses the copy installed by `pnpm install` at
  the repository root.
- Run `pnpm install --frozen-lockfile` in the repository root.
- Node packages must be installed in the `npm` folder. Run `pnpm install --frozen-lockfile` inside:
  - **OSS:** `crates/bitwarden-wasm-internal/npm`
  - **Commercial:** `crates/bitwarden-wasm-internal/bitwarden_license/npm`

```bash
rustup target add wasm32-unknown-unknown
```

### Building

```bash
# dev
./build.sh

# dev with commercial license
./build.sh -b

# release
./build.sh -r

# release with commercial license
./build.sh -r -b
```
