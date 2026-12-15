#!/usr/bin/env bash
set -euo pipefail

export MACOSX_DEPLOYMENT_TARGET=11.0
export TARGET_DIR="${GITHUB_WORKSPACE:-.}/target"

mkdir -p dist

BINARY_NAME="freeeuicc"
TARGETS=(x86_64-apple-darwin aarch64-apple-darwin)
BINARIES=()

for TARGET in "${TARGETS[@]}"; do
  cargo build --locked --release --package freeeuicc-host --bin "$BINARY_NAME" --target "$TARGET"
done

for TARGET in "${TARGETS[@]}"; do
  BINARIES+=("target/$TARGET/release/$BINARY_NAME")
done

lipo -create "${BINARIES[@]}" -output "dist/$BINARY_NAME"
lipo -info "dist/$BINARY_NAME"

zip -j -9 "dist/${BINARY_NAME}-universal-apple-darwin.zip" "dist/$BINARY_NAME"
