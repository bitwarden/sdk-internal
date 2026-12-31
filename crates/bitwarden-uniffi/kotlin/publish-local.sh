#!/usr/bin/env bash
set -eo pipefail

cd "$(dirname "$0")"

SDK_REPO_ROOT="$(git rev-parse --show-toplevel)"

# Usage: build_target <rust target> <jniLibs ABI dir>
build_target() {
    ./build-android.sh "$1"
    mkdir -p "./sdk/src/main/jniLibs/$2"
    mv "$SDK_REPO_ROOT/target/$1/release/libbitwarden_uniffi.so" "./sdk/src/main/jniLibs/$2/libbitwarden_uniffi.so"
}

# Build arm64 for emulator
build_target aarch64-linux-android arm64-v8a

# Build other archs
if [ "$1" = "all" ]; then
    echo "Building for all architectures"

    build_target armv7-linux-androideabi armeabi-v7a
    build_target x86_64-linux-android x86_64
    build_target i686-linux-android x86
fi

# Generate latest bindings
./build-schemas.sh

# Publish to local maven (~/.m2/repository/com/bitwarden/sdk-android)
./gradlew sdk:publishToMavenLocal -Pversion=LOCAL
