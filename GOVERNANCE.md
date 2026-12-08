# PACO LS-01 Governance

Schema `aroe.governance.v2`. This charter is part of the v1.13.0 witness, not a slogan beside it.

- Product: PACO
- Designation: LS-01
- Release: 1.13.0
- Licensor named for this window: Joel Upanga Tsuma, project name Ambient Reality Orchestration Engine (AROE) Sovereign Systems
- Lead systems architect: Joel Upanga Tsuma
- Origin: aroesovereign.net
- Company that can sign a commercial license: not formed. Scheduled for January 2027. No assignment to that company has been signed. No purchase order can be accepted before it exists.

## Dual license

| Surface | License |
| --- | --- |
| Record size, chapter budget, signature crate | Apache-2.0 |
| Allow-or-stop rule, adapter seam, room drawing | BSL-1.1 |

Apache-2.0 may be used, changed, and shipped, including in a product. BSL-1.1 may be read and run in these tests. It may not be sold, hosted as a service, or built into a product you charge for, until 2030-01-22, unless a commercial license is signed. That license cannot be signed before the January 2027 company exists.

Through 31 December 2026 the repository is a public verification window. No NDA is required to run the tests.

## Epistemic invariants

1. `NO_RADIO_IN_THIS_BUILD`. Wireless is not a selectable medium. A missing NO RADIO lock clears bit 867, sets bit 871, and forces revoke.
2. `ZERO_MOVEMENT_MANDATE`. `dataMovement != 0` sets bit 870 and bit 871 and forces revoke.
3. `DECOUPLED_AUTHORITY`. The compute domain does not hold the actuator transition or the epoch signing key.
4. `TRUTH_MODE_DISCLOSURE`. Modelled quantities are labeled `MODELLED`. A software witness is not a silicon PUF reading and must not be described as one. Readiness for the laboratory witness is TRL 4. Readiness for a vehicle is TRL 2. There is no TRL 0.

## Capacity identity

The flight recorder is `0x3200000` = 52,428,800 bytes.

A sealed epoch is `(1024 × 109) + 32 + 17088` = 128,736 bytes.

`floor(52428800 / 128736) = 407` epochs = 416,768 frames.

Used bytes = 52,395,552. Headroom = 33,248.

An earlier public sum reported 46,272 bytes of headroom. That figure omitted `407 × 32` Merkle roots. The omission is 13,024 bytes, and `46272 − 13024 = 33248`.
