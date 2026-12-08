#!/usr/bin/env bash
# Check the rules crates on bare metal. They do not allocate.
# examples/plant-bsp links the flight recorder, which needs an allocator,
# so it is not part of this target. The host tests cover that crate.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

need() {
  if ! rustup target list --installed | grep -qx "$1"; then
    echo "Missing Rust target $1" >&2
    echo "Install it with: rustup target add $1" >&2
    exit 1
  fi
}

need riscv64imac-unknown-none-elf
need x86_64-unknown-none

cargo check --offline \
  -p paco-frame-109 \
  -p paco-authority-fsm \
  -p paco-zerocopy-sched \
  -p paco-tamper-physics \
  -p paco-tee-adapter \
  --target riscv64imac-unknown-none-elf

cargo check --offline \
  -p paco-frame-109 \
  -p paco-authority-fsm \
  -p paco-zerocopy-sched \
  -p paco-tamper-physics \
  -p paco-tee-adapter \
  --target x86_64-unknown-none

echo "Bare-metal check passed for the crates that do not allocate."
echo "plant-bsp stays on the host until the plant supplies an allocator."
