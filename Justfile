# Run from paco-ls01-sdk. `just` is optional. The scripts are the commands.
set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Frame, fingerprint, 33248-byte headroom. No signature and no QEMU.
test:
    ./scripts/test-now.sh

# Plant template and the three wire-up steps. Does not set a hardware root.
go-live:
    ./scripts/go-live.sh

# One SLH-DSA signature from source. Refuses a prebuilt image.
witness:
    ./qemu-harness/run-witness.sh

# no_std check. Not the plant crate: that one needs an allocator.
check-bsp:
    ./scripts/check-bsp.sh

# No boot image, no MMIO, no hardware-root claim in the core crates.
audit:
    ./scripts/audit.sh

# The gate a laptop can run. The signature is `just witness`, and it is slow.
ci: audit test check-bsp
    @echo "PACO LS-01 checks passed."
