#!/usr/bin/env bash
# Builds libbitwarden_uniffi.so in release for each given Android target with the host's Android NDK.
# Usage: build-android.sh <target>...
set -eo pipefail

# Matches minSdk in sdk/build.gradle.
ANDROID_API=28

if [ -z "$ANDROID_NDK_HOME" ]; then
    for ndk_root in "${ANDROID_HOME:+$ANDROID_HOME/ndk}" "$HOME/Library/Android/sdk/ndk"; do
        if [ -n "$ndk_root" ] && [ -d "$ndk_root" ]; then
            newest="$(ls -1 "$ndk_root" | sort -V | tail -n 1)"
            if [ -n "$newest" ]; then
                ANDROID_NDK_HOME="$ndk_root/$newest"
                break
            fi
        fi
    done
fi

if [ -z "$ANDROID_NDK_HOME" ] || [ ! -d "$ANDROID_NDK_HOME" ]; then
    echo "Android NDK not found. Install it through the Android Studio SDK Manager or set ANDROID_NDK_HOME." >&2
    exit 1
fi

case "$(uname -s)" in
    Darwin) NDK_HOST=darwin-x86_64 ;;
    Linux) NDK_HOST=linux-x86_64 ;;
    *) echo "Unsupported host: $(uname -s)" >&2; exit 1 ;;
esac

NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$NDK_HOST/bin"
echo "Using Android NDK at $ANDROID_NDK_HOME"

for target in "$@"; do
    case "$target" in
        aarch64-linux-android) clang_target=aarch64-linux-android ;;
        armv7-linux-androideabi) clang_target=armv7a-linux-androideabi ;;
        x86_64-linux-android) clang_target=x86_64-linux-android ;;
        i686-linux-android) clang_target=i686-linux-android ;;
        *) echo "Unsupported target: $target" >&2; exit 1 ;;
    esac

    clang="$NDK_BIN/$clang_target$ANDROID_API-clang"
    target_env="${target//-/_}"
    target_upper="$(echo "$target_env" | tr '[:lower:]' '[:upper:]')"

    rustup target add "$target"

    env "CC_$target_env=$clang" \
        "AR_$target_env=$NDK_BIN/llvm-ar" \
        "CARGO_TARGET_${target_upper}_LINKER=$clang" \
        cargo build -p bitwarden-uniffi --release --target="$target"
done
