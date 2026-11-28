#!/usr/bin/env bash
set -euo pipefail

: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the Android NDK directory}"
case "$(uname -s):$(uname -m)" in
    Linux:x86_64) ndk_host=linux-x86_64 ;;
    Darwin:x86_64|Darwin:arm64) ndk_host=darwin-x86_64 ;;
    *) printf 'This build script requires an Android NDK host supported by Google.\n' >&2; exit 1 ;;
esac

ndk_bin="$(cd -- "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$ndk_host/bin" && pwd)"
compiler="$ndk_bin/aarch64-linux-android24-clang"
if [[ ! -x "$compiler" || ! -x "$ndk_bin/llvm-ar" ]]; then
    printf 'Android NDK compiler or archiver is missing from %s\n' "$ndk_bin" >&2
    exit 1
fi

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$compiler"
export CC_aarch64_linux_android="$compiler"
export AR_aarch64_linux_android="$ndk_bin/llvm-ar"

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
exec cargo build --release --locked --target aarch64-linux-android "$@"
