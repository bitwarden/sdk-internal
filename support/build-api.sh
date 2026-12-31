#!/usr/bin/env bash
set -eo pipefail

cd "$(dirname "$0")"

# Move to the root of the repository
cd ../

mkdir -p ./artifacts
cp ../server/api.json ./artifacts/api.json
cp ../server/identity.json ./artifacts/identity.json

./support/generate-api-bindings-ci.sh
./support/generate-identity-bindings-ci.sh

# Format with the pinned nightly (rust-toolchain.toml `nightly-channel`), matching CI. A different
# nightly reflows doc comments differently and produces a noisy diff.
RUST_NIGHTLY_TOOLCHAIN="$(awk -F'"' '/^nightly-channel/ {print $2}' rust-toolchain.toml)"
rustup toolchain install "$RUST_NIGHTLY_TOOLCHAIN" --profile minimal --component rustfmt
cargo "+$RUST_NIGHTLY_TOOLCHAIN" fmt
