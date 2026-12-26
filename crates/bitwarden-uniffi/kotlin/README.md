# Android

Android builds compile on the host with the [Android NDK](https://developer.android.com/ndk), which
Android Studio doesn't install by default. Install it from Settings > Languages & Frameworks >
Android SDK > SDK Tools > NDK (Side by side). `build-android.sh` uses `ANDROID_NDK_HOME` if set,
otherwise the newest NDK under `$ANDROID_HOME/ndk` or `~/Library/Android/sdk/ndk`.

## Development

When building the Android SDK using Android Studio on MacOS you will need access to the local
`$PATH`, where cargo is installed. This can be done by starting Android Studio from the terminal.

```bash
open -a /Applications/Android\ Studio.app
```

## Building

Depending on which CPU architecture you will need to specify different targets. Please refer to the
[Android ABIs](https://developer.android.com/ndk/guides/abis) for more details.

`publish-local.sh` builds the arm64 library, generates the bindings, and publishes them to the local
Maven repository. Pass `all` to also build the armv7, x86_64, and x86 libraries.

```bash
./publish-local.sh all
```

The libraries land in `sdk/src/main/jniLibs/<abi>/`. To build libraries without publishing, run
`build-android.sh` with one or more Rust targets; CI builds each target this way. For each target,
it installs the Rust target with `rustup` and points `CC_<target>`, `AR_<target>`, and
`CARGO_TARGET_<TARGET>_LINKER` at the NDK's API 28 clang wrapper and `llvm-ar`.

```bash
./build-android.sh aarch64-linux-android
```

### Schemas

```bash
./build-schemas.sh
```

### JVM bindings

`./build-jvm.sh` builds the library for the host and generates bindings for a desktop JVM into
`jvm/`. The e2e tests in [`e2e/kotlin`](../../../e2e/kotlin/) run against them.

### Publish

```bash
export GITHUB_ACTOR=username
export GITHUB_TOKEN=token

./gradlew sdk:publish
```
