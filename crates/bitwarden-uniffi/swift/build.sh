#!/usr/bin/env bash
set -eo pipefail

cd "$(dirname "$0")"

# Generate an xcframework for the Swift bindings.

# Parse flags
# Also builds the x86_64 simulator slice, for Intel Macs. Off by default to save build time.
X86_SIM=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --x86)
      X86_SIM="1"
      ;;
  esac
  shift
done

if [ -n "$X86_SIM" ]; then
  echo "Build will include the x86_64 simulator"
fi

# Cleanup dirs
rm -rf BitwardenFFI.xcframework
rm -rf tmp

# Build native library
export IPHONEOS_DEPLOYMENT_TARGET="13.0"
# Fail if a commercial bitwarden_license crate leaks in (see bitwarden-commercial-marker).
export RUSTFLAGS="-C link-arg=-Wl,-application_extension --cfg bitwarden_ensure_non_commercial"
if [[ $DEBUG_MODE = "true" ]]; then
  PROFILE="debug"
  PROFILE_FLAG=""
else
  PROFILE="release"
  PROFILE_FLAG="--release"
fi
echo "$PROFILE_FLAG"

X86_SIM_TARGET=""
if [ -n "$X86_SIM" ]; then
  X86_SIM_TARGET="--target x86_64-apple-ios"
fi

# One invocation for all targets, so Cargo can build them in parallel.
cargo build --package bitwarden-uniffi \
  --target aarch64-apple-ios-sim \
  --target aarch64-apple-ios \
  $X86_SIM_TARGET \
  $PROFILE_FLAG

SIM_LIB=../../../target/aarch64-apple-ios-sim/$PROFILE/libbitwarden_uniffi.a
if [ -n "$X86_SIM" ]; then
  # Create universal simulator library
  mkdir -p tmp/target/universal-ios-sim/$PROFILE
  SIM_LIB=./tmp/target/universal-ios-sim/$PROFILE/libbitwarden_uniffi.a
  lipo -create ../../../target/aarch64-apple-ios-sim/$PROFILE/libbitwarden_uniffi.a \
    ../../../target/x86_64-apple-ios/$PROFILE/libbitwarden_uniffi.a \
    -output $SIM_LIB
fi

# Generate swift bindings
cargo run -p uniffi-bindgen generate \
  ../../../target/aarch64-apple-ios-sim/$PROFILE/libbitwarden_uniffi.dylib \
  --language swift \
  --no-format \
  --out-dir tmp/bindings

# Move generated swift bindings
mv ./tmp/bindings/*.swift ./Sources/BitwardenSdk/

# Massage the generated files to fit xcframework
mkdir tmp/Headers
mv ./tmp/bindings/*.h ./tmp/Headers/
cat ./tmp/bindings/*.modulemap > ./tmp/Headers/module.modulemap

# Build xcframework
xcodebuild -create-xcframework \
  -library ../../../target/aarch64-apple-ios/$PROFILE/libbitwarden_uniffi.a \
  -headers ./tmp/Headers \
  -library $SIM_LIB \
  -headers ./tmp/Headers \
  -output ./BitwardenFFI.xcframework

# Cleanup temporary files
rm -rf tmp
