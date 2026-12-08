# PACO LS-01 — Technical verification record

| | |
| --- | --- |
| Document | AUD-T · AROE-LS01-AUD-1.13.0 |
| Tree | PACO LS-01 `1.13.0` |
| Date | 6 December 2026 |
| Kind | Internal verification of the shipped tree |
| Not | A third-party laboratory audit, a FIPS certification, or a seL4 proof |

Method: every figure below is an identity in source, or it is labeled as not enforced. No finding promotes a model to a measurement.

## Findings

| ID | Claim | Result |
| --- | --- | --- |
| T-01 | The hot frame is 109 bytes, 872 bits, index range `[0, 871]`. | Holds |
| T-02 | Bit 871 is the high bit of byte 108 (`0x80`). | Holds |
| T-03 | Field widths sum to 109: `1+8+8+24+8+4+4+4+4+16+16+11+1`. | Holds |
| T-04 | Recorder budget is `0x3200000` = 52,428,800 bytes. | Holds |
| T-05 | A sealed epoch is `1024×109 + 32 + 17088` = 128,736 bytes. | Holds |
| T-06 | `floor(52428800 / 128736) = 407` epochs, 416,768 frames. | Holds |
| T-07 | Used bytes 52,395,552. Headroom 33,248. | Holds |
| T-08 | The earlier 46,272-byte headroom omitted `407×32` roots. `46272 − 13024 = 33248`. | Corrected |
| T-09 | Raw frame ceiling `floor(52428800 / 109) = 480998`, remainder 18. | Holds |
| T-10 | A physics breach sets bit 871 and forces revoke. A second call is idempotent. | Holds |
| T-11 | Human revoke with healthy physics sets bit 869 and does not set bit 871. | Holds |
| T-12 | Leaf is `SHA-256(0x00 ‖ frame)`. Node is `SHA-256(0x01 ‖ left ‖ right)`. | Holds |
| T-13 | Epoch preimage is 18-byte `PACO-LS01-EPOCH-V4`, `u64` LE index, 32-byte root. 58 bytes. | Holds |
| T-14 | Canonical surgical Merkle root is `b48659d21d1427001895e08df65ac8d670d0ed89488da0febb08fa1c1b7543dd`. | Holds |
| T-15 | `slh_dsa_sha2_128f::SIG_LEN` is asserted equal to 17,088 at compile time. `hedged = false`. | Holds |
| T-16 | Revoke is terminal inside an epoch. A later permit does not reopen it. | Holds |
| T-17 | `data_movement != 0` is rejected before a commit. Radio is not a scheduler arm. | Holds |
| T-18 | `IndustrialMount::attach` takes a host `PacoTeeAdapter`. The crate does not construct the TEE. | Holds |
| T-19 | `hardware_root_enforced` is false on the software witness, including when the substrate enum is seL4, TDX, or SEV-SNP. | Corrected |
| T-20 | seL4 Microkit XML describes three protection domains and no radio MMIO. | Disclosed |
| T-21 | No seL4 image, no PD ELF, and no `libsel4` link are in this tree. The harness does not pretend QEMU booted. | Not in this build |
| T-22 | `SeL4RiscVAdapter` reads RISC-V `rdtime` only. The page map is a typed pointer, not a kernel capability. | Not in this build |
| T-23 | SRAM PUF, photon shot noise, and the 0.005 W pace are tagged modelled. The rational epoch energy is `1024 × 0.000005 = 0.00512 J`. The `f64` field is the nearest IEEE value, not a coulomb counter. | Disclosed |
| T-24 | Record check is Apache-2.0. Allow-or-stop rule and the chip seam are BSL-1.1 until 2030-01-22. The company that could license them is not formed; it is scheduled for January 2027. | Disclosed |

## Geometry

Byte 108 layout, low bit first:

| Bits | Mask | Meaning |
| --- | --- | --- |
| 864–865 | `0x03` | `00` execute, `01` pause, `10` proceed, `11` revoke |
| 866 | `0x04` | Guided photonic. Copper is the clear bit. |
| 867 | `0x08` | NO RADIO lock |
| 868 | `0x10` | Chronometric glitch |
| 869 | `0x20` | Monotonic rewind |
| 870 | `0x40` | Data-movement breach |
| 871 | `0x80` | Tripwire |

Binding is `SHA-256(bytes[0..97] ‖ previous leaf)[0..11]`.

## What a host integrates

```rust
let mut paco = IndustrialMount::attach(plant_tee);
paco.commit(&mut frame, hitl_revoked)?;
```

`plant_tee` implements `PacoTeeAdapter`. Named substrates (`SeL4RiscV`, `IntelTdx`, `AmdSevSnp`, `QemuRiscVWitness`) are labels on the attestation, not a switch inside the commit path.

## Residual risk

1. Isolation between propose and act is a software gate and a Microkit description. It is not a running seL4 capability space.
2. The NO RADIO bit is a policy latch. This tree does not measure the spectrum.
3. The Ed25519 hot anchor in the console is a published witness key. It is not a production identity.
4. SLH-DSA-SHA2-128f here is a deterministic signature over the epoch preimage. It is not a CMVP certificate.
5. The BSL-1.1 surfaces are not for sale until 2030-01-22 unless a commercial license is signed. The company that would sign it is scheduled for January 2027 and does not exist yet. A grant cannot be issued before that.

## Sign-off

This record matches the constants and tests in the `1.13.0` tree. A result of **Holds** means the identity is in source and covered by a unit test or a compile-time assert. **Corrected** means an earlier public figure or flag was wrong and the tree now states the smaller claim. **Not in this build** means the document refuses the claim.
