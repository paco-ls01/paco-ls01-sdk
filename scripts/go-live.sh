#!/usr/bin/env bash
# Check the tree you will vendor. This does not boot hardware and does not
# set hardware_root_enforced.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if find microkit examples crates -type f \( -name '*.img' -o -name '*.elf' \) | grep -q .; then
  echo "Refusing: this SDK ships source, not a boot image." >&2
  exit 1
fi

cargo test --offline -p plant-bsp --lib

cat << 'EOF'

Go live — three steps, on your machine, not on this one.

1. Vendor this directory. Do not copy a .img or an ELF.
2. In examples/plant-bsp, replace HostWitness with PlantBoard and fill
   attest, read_ns, and rewind. Leave hardware_root_enforced false until
   that code has checked a quote. Do not put register addresses in
   crates/paco-frame-109 or crates/paco-tee-adapter.
3. From your control loop:

       let mut paco = IndustrialMount::attach(your_board);
       paco.commit(&mut frame, operator_stopped)?;

The Microkit file is a map of three rooms. It is not a kernel. The ring it
draws is 0x3200000 bytes, which is 50 MiB: 407 chapters, 33248 bytes left.

EOF
