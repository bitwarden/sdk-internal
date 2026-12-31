#!/usr/bin/env bash
set -eo pipefail

cd "$(dirname "$0")"

# Generate an xcframework for the Swift bindings.

# Parse flags
# Also builds the x86_64 simulator slice, for Intel Macs. Off by default to save build time.
X86_SIM=""
# Builds only the simulator slice, or only the device slice. Both are built by default.
SIMULATOR_ONLY=""
DEVICE_ONLY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --x86)
      X86_SIM="1"
      ;;
    --simulator-only)
      SIMULATOR_ONLY="1"
      ;;
    --device-only)
      DEVICE_ONLY="1"
      ;;
    *)
      echo "error: unknown argument: $1 (expected --x86, --simulator-only, or --device-only)" >&2
      exit 1
      ;;
  esac
  shift
done

if [ -n "$SIMULATOR_ONLY" ] && [ -n "$DEVICE_ONLY" ]; then
  echo "error: --simulator-only and --device-only can't be used together" >&2
  exit 1
fi

if [ -n "$X86_SIM" ] && [ -n "$DEVICE_ONLY" ]; then
  echo "error: --x86 only affects the simulator slice, so it can't be used with --device-only" >&2
  exit 1
fi

BUILD_SIM=""
BUILD_DEVICE=""
if [ -z "$DEVICE_ONLY" ]; then
  BUILD_SIM="1"
fi
if [ -z "$SIMULATOR_ONLY" ]; then
  BUILD_DEVICE="1"
fi

if [ -n "$SIMULATOR_ONLY" ]; then
  echo "Building the simulator slice only"
elif [ -n "$DEVICE_ONLY" ]; then
  echo "Building the device slice only"
fi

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

TARGETS=()
if [ -n "$BUILD_SIM" ]; then
  TARGETS+=(--target aarch64-apple-ios-sim)
  if [ -n "$X86_SIM" ]; then
    TARGETS+=(--target x86_64-apple-ios)
  fi
fi
if [ -n "$BUILD_DEVICE" ]; then
  TARGETS+=(--target aarch64-apple-ios)
fi

# One invocation for all targets, so Cargo can build them in parallel.
cargo build --package bitwarden-uniffi \
  "${TARGETS[@]}" \
  $PROFILE_FLAG

XCFRAMEWORK_LIBS=()
if [ -n "$BUILD_DEVICE" ]; then
  XCFRAMEWORK_LIBS+=(-library ../../../target/aarch64-apple-ios/$PROFILE/libbitwarden_uniffi.a -headers ./tmp/Headers)
  # The bindings are the same for every target, so any built dylib will do
  BINDGEN_DYLIB=../../../target/aarch64-apple-ios/$PROFILE/libbitwarden_uniffi.dylib
fi
if [ -n "$BUILD_SIM" ]; then
  SIM_LIB=../../../target/aarch64-apple-ios-sim/$PROFILE/libbitwarden_uniffi.a
  if [ -n "$X86_SIM" ]; then
    # Create universal simulator library
    mkdir -p tmp/target/universal-ios-sim/$PROFILE
    SIM_LIB=./tmp/target/universal-ios-sim/$PROFILE/libbitwarden_uniffi.a
    lipo -create ../../../target/aarch64-apple-ios-sim/$PROFILE/libbitwarden_uniffi.a \
      ../../../target/x86_64-apple-ios/$PROFILE/libbitwarden_uniffi.a \
      -output $SIM_LIB
  fi
  XCFRAMEWORK_LIBS+=(-library $SIM_LIB -headers ./tmp/Headers)
  BINDGEN_DYLIB=../../../target/aarch64-apple-ios-sim/$PROFILE/libbitwarden_uniffi.dylib
fi

# Generate swift bindings
cargo run -p uniffi-bindgen generate \
  $BINDGEN_DYLIB \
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
  "${XCFRAMEWORK_LIBS[@]}" \
  -output ./BitwardenFFI.xcframework

# Cleanup temporary files
rm -rf tmp
