# Test now, then go live

PACO LS-01 `1.13.0` is a standalone SDK. An evaluator does not open a browser. The command is `cargo test`. The scripts add one refusal: they stop if a boot image was dropped into the tree.

## The one command

From `paco-ls01-sdk`, with Rust stable:

```bash
cargo test --workspace --locked --exclude paco-pqc-ledger
```

| Machine | Script that wraps that command |
| --- | --- |
| Linux or macOS | `./scripts/test-now.sh` |
| Windows PowerShell, Rust installed on Windows | `.\scripts\test-now.ps1` |
| Windows, Rust only in WSL2 | Tree under `~/projects/`, not `/mnt/c`, then `./scripts/test-now.sh` |

Do not keep the checkout on the Windows drive if you are using WSL. Cargo across `/mnt/c` is slow. `.gitattributes` forces LF for the shell scripts. A CRLF shell script fails with `\r: command not found`. The PowerShell script is CRLF on purpose.

`just test` calls the shell script. You do not need `just`, Docker, or QEMU for the fast check.

## If you want one container

Open this folder in VS Code and choose Reopen in Container. The file is `.devcontainer/devcontainer.json`. That container is optional. Native Rust on Linux, macOS, or Windows is enough for `cargo test`.

`rust-toolchain.toml` selects stable and the two bare-metal targets. This tree was verified with rustc 1.99.0. Do not pin 1.83.

If `just` is installed, the shell checks are single words. Windows PowerShell uses `.\scripts\test-now.ps1` instead. The scripts do not need `just`.

```bash
just test       # ./scripts/test-now.sh
just go-live    # ./scripts/go-live.sh
just audit      # no image, no MMIO in the core, no hardware-root claim there
just check-bsp  # bare metal, for the crates that do not allocate
just ci         # audit, then test, then the bare-metal check
```

`just check-bsp` does not compile `examples/plant-bsp` for RISC-V. That crate links the flight recorder, and the recorder needs an allocator. The plant supplies one. The host tests cover the crate. The rules crates (`paco-frame-109`, the authority gate, the scheduler, the physics model, the TEE seam) are the ones checked with no allocator.

`hardware_root_enforced` stays false on a developer machine. Nothing in this container flips it. The plant returns true only after `attest` has checked a quote.

There is no chip address in this repository. A timer register belongs in the plant's `attest` / `read_ns` / `rewind` functions, not in `crates/`.

## Test now

From `paco-ls01-sdk`:

```bash
./scripts/test-now.sh
```

That runs the workspace tests. It checks the 109-byte frame, the Merkle fingerprint, and the recorder budget. It does not sign a chapter and it does not look for QEMU.

```
sealed epoch = 1024 * 109 + 32 + 17088 = 128736
epochs       = floor(52428800 / 128736) = 407
used         = 407 * 128736 = 52395552
headroom     = 52428800 - 52395552 = 33248
ring in microkit/paco.system = 0x3200000 = 52428800
```

The cold signature, when you want it, is a separate command. It takes longer because SLH-DSA-SHA2-128f is large:

```bash
./qemu-harness/run-witness.sh
```

If `microkit/build/paco_sel4_riscv.img` is present, that command stops. This tree does not boot an image it did not build from a plant toolchain.

## Go live

```bash
./scripts/go-live.sh
```

That checks `examples/plant-bsp` and prints the wire-up. It does not turn a flag on.

1. Vendor this directory into the plant repo. Depend on the crates by path. Do not commit an `.img` or an ELF into this tree.
2. Keep `paco-frame-109` and `paco-tee-adapter` free of board addresses. Put the chip in `examples/plant-bsp`. `PlantBoard` takes three functions: `attest`, `read_ns`, `rewind`.
3. Call `IndustrialMount::attach(your_board)` and then `commit`. Return `hardware_root_enforced: true` only after `attest` has checked a quote. The laptop `HostWitness` always returns false.

`microkit/paco.system` draws three protection domains and leaves the radio unwired. Linking those domains to ELFs is a plant toolchain step. It is not a file this SDK downloads.

## What stays where

| Layer | Crate | Holds |
| --- | --- | --- |
| Rules | `paco-frame-109`, `paco-pqc-ledger`, `paco-flight-recorder` | Frame, Merkle chapter, 50 MiB budget |
| Seam | `paco-tee-adapter` | The six functions. No register map |
| Board | `examples/plant-bsp` | Your clock, your quote, your stop |
