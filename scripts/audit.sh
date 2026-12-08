#!/usr/bin/env bash
# Fail if a boot image landed in the source tree, or if a core crate
# touches MMIO. Hex sizes such as 0x3200000 are not addresses.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "Images and ELFs in the source tree"
if find crates examples microkit scripts qemu-harness docs -type f \( -name '*.img' -o -name '*.elf' \) | grep -q .; then
  echo "Refusing: a .img or .elf is in the SDK. Delete it." >&2
  find crates examples microkit scripts qemu-harness docs -type f \( -name '*.img' -o -name '*.elf' \) >&2
  exit 1
fi

echo "Volatile MMIO in the core crates"
if grep -RInE 'read_volatile|write_volatile' crates; then
  echo "Refusing: a core crate reads or writes a device register." >&2
  exit 1
fi

echo "Hardware-root claims in the core crates"
if grep -RIn 'hardware_root_enforced: true' crates; then
  echo "Refusing: a core crate claims a hardware root. The plant sets that after it checks a quote." >&2
  exit 1
fi

echo "PASS: source only, no MMIO in the core, hardware root stays off there."
