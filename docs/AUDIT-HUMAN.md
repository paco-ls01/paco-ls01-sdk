# PACO LS-01 — Reading for the room

| | |
| --- | --- |
| Document | AUD-H · AROE-LS01-AUD-1.13.0 |
| Date | 6 December 2026 |
| Audience | Plant lead, counsel, regulator, board |
| Pair | Read with the technical record. That record is the evidence. This page is the meaning. |

PACO is a small ledger you bolt beside an AI you already run. The AI may propose. It does not hold the permission to act, and it does not hold the key that seals the log. Every decision that matters is written as one 109-byte record. A thousand and twenty-four of those records make one sealed chapter.

This page does not ask you to trust the screen. The file you download is the record. If the file and the screen disagree, keep the file.

## What you can rely on in this release

The record is a fixed size. One hundred and nine bytes, not “about a hundred.” The last byte carries the alarm. If the physics is wrong — a copied byte, a radio, a backwards clock, heat past the cap — that alarm comes on and the decision is closed. Closing it again does not change the answer. A person can also close it. A person’s close is marked as a rewind, and it does not pretend to be a physics alarm.

The log has a budget you can check with a calculator. The recorder holds 52,428,800 bytes. One sealed chapter takes 128,736. That fits 407 chapters, with 33,248 bytes left over. An earlier public number said 46,272 bytes were left. That number forgot to store the chapter fingerprints. The smaller number is the true one.

Each chapter is fingerprinted, then signed with a post-quantum signature (SLH-DSA-SHA2-128f, 17,088 bytes) when you ask for the seal. A shorter everyday signature (Ed25519) can sit on the same fingerprint. The everyday key in this console is a published witness key, so anyone can recompute it. It is not your plant’s identity.

## What you must not say

Do not say this build runs seL4. The drawing of three rooms is in the box: the proposer, the checker, and the vault. The drawing says the radio is not wired. There is no seL4 system image in the box, and the tool that would boot one says so and runs the check on the host instead.

Do not say a chip identity was measured. The software stand-in is now forbidden from claiming a hardware root, even if you label it “seL4” or “Intel” or “AMD” on the form. Those names are slots. Your TEE fills the slot. Until it does, the form says the root was not enforced.

Do not say the energy figure is a meter reading. The model uses 0.000005 joules a frame, which is 0.00512 joules for a chapter, at a pace of 0.005 watts. That is a label for the model. It is not a sensor on a rail.

Do not say wireless is “turned off in software, so we are fine.” Wireless is not a choice in this design. That is a rule, not a spectrum scan.

## How it mounts on a line you already have

You do not replace the model. You place PACO next to it.

1. Take the SDK as it is. Seven Rust crates, no cloud account.
2. Write a small adapter for the TEE you already trust — seL4, Intel TDX, AMD SEV-SNP, or the one your vendor ships. Six functions. The SDK does not pick the chip.
3. Hand that adapter to the mount, and pass each proposed frame through it. A copy, a radio, or a human stop comes back as a closed record.

```rust
let mut paco = IndustrialMount::attach(your_tee);
paco.commit(&mut frame, operator_stopped)?;
```

If you have no TEE yet, use the included witness adapter on one machine and say that you did. The record will say the hardware root was not enforced. That sentence is the product.

## The four rules, in plain speech

1. No radio in this build.
2. Do not move the bytes. Read them where they already sit.
3. The system that proposes does not hold the key and does not hold the actuator.
4. A model is labeled a model. A browser is not a chip.

## What you hand a regulator

Hand both pages of this audit, the governance charter, and one witness file. The witness file carries the chapter fingerprint and, when sealed, the 17,088-byte signature. Invite them to recompute the fingerprint. Do not invite them to trust a dashboard.

Single-host evaluation is allowed on both licenses. The record check is Apache-2.0 and may be shipped. The allow-or-stop rule is BSL-1.1. It is not for sale until 22 January 2030 unless a commercial license is signed. The company that could sign that license does not exist yet. It is scheduled for January 2027.

## One line for the minutes

Run the test on a workstation. The fingerprint either matches or it does not. A laptop run is not a chip result, and this release does not include a flight computer.
