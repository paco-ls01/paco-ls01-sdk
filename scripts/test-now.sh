#!/usr/bin/env bash
# Workstation tests. No browser. No boot image. No chapter signature in the fast half.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if find microkit examples crates -type f \( -name '*.img' -o -name '*.elf' \) | grep -q .; then
  echo "Refusing to test: a boot image or ELF is inside the SDK. Delete it." >&2
  exit 1
fi

OFFLINE=()
if cargo metadata --offline --locked --format-version 1 >/dev/null 2>&1; then
  OFFLINE=(--offline)
else
  echo "Lockfile needs a crate that is not cached. Fetching once."
fi

echo "PACO LS-01 v1.13.0 — workstation tests"
echo "Fast gate leaves out paco-pqc-ledger. The next command tests that crate. It does not mint the long signature."
cargo test --workspace --locked "${OFFLINE[@]}" --exclude paco-pqc-ledger
cargo test --locked "${OFFLINE[@]}" -p paco-pqc-ledger --lib
echo "Passed. Frame 109 bytes. Chapter 128736 bytes. Headroom 33248 bytes."
echo "Three boards cover one crash and zero liars. A latched human stop is not cleared."
