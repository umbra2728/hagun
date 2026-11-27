#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["packages"][0]["version"])')
DIST="$ROOT/dist"
mkdir -p "$DIST"
rm -f "$DIST/hagun-v$VERSION-"* "$DIST/SHA256SUMS"

if [ "$#" -gt 0 ]; then
    TARGETS=("$@")
else
    TARGETS=("x86_64-unknown-linux-musl")
    if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ]; then
        TARGETS+=("aarch64-apple-darwin")
    fi
fi

ARTIFACTS=()
for TARGET in "${TARGETS[@]}"; do
    case "$TARGET" in
        x86_64-unknown-linux-musl|aarch64-unknown-linux-musl)
            cargo zigbuild --release -p hagun --target "$TARGET"
            ;;
        aarch64-apple-darwin|x86_64-apple-darwin)
            cargo build --release -p hagun --target "$TARGET"
            ;;
        *)
            printf 'unsupported release target: %s\n' "$TARGET" >&2
            exit 1
            ;;
    esac
    ARTIFACT="$DIST/hagun-v$VERSION-$TARGET"
    cp "$ROOT/target/$TARGET/release/hagun" "$ARTIFACT"
    chmod 0755 "$ARTIFACT"
    ARTIFACTS+=("$(basename "$ARTIFACT")")
done

cd "$DIST"
for ARTIFACT in "${ARTIFACTS[@]}"; do
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$ARTIFACT"
    else
        sha256sum "$ARTIFACT"
    fi
done > SHA256SUMS

printf 'release artifacts:\n'
for ARTIFACT in "${ARTIFACTS[@]}"; do
    printf '  %s\n' "$DIST/$ARTIFACT"
done
printf '  %s\n' "$DIST/SHA256SUMS"
