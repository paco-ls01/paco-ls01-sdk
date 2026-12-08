# PACO LS-01

Version 1.13.0. A person keeps the stop. A program may propose the act. It may not be the thing that commits it.

The record of that decision has a fixed size. Another machine can recompute it. No chip is required to check that, and this page does not ask you to open a browser.

Architect: Joel Upanga Tsuma. Project name: Ambient Reality Orchestration Engine (AROE) Sovereign Systems.

## What a defense team can use it for

A flight computer, a weapon-control computer, or an autonomous vehicle already has software that can be wrong or taken over. This SDK is the check that sits beside that software. It does not fly the vehicle. It answers four questions, and the tests answer them again on your machine:

1. The act is one record of 109 bytes. It does not grow.
2. A person can stop the act. The other computers cannot vote that stop away.
3. If one of three computers crashes, the other two still have a rule. Three computers cover that one crash. They do not cover a computer that lies.
4. The stored chapter stays inside a fixed memory budget. A chapter is 1,024 records plus its seal. 407 chapters fit. 33,248 bytes are left.

## What you are not being sold

No board. No kernel. No flight release. The laboratory record is TRL 4. A vehicle is TRL 2. There is no TRL 0. The gap between those two numbers is a later contract. It is not hidden in this download.

| Claim | TRL | Why it stops there |
| --- | --- | --- |
| Record size, chapter size, bytes left, fingerprint | 4 | A workstation reruns it. A flight computer has not. |
| Person's stop, and the three-computer crash rule | 3 | Proven in these tests. Not proven on three physical boards. |
| The long signature on a chapter | 3 | 17,088 bytes, from source. Not a certified module. |
| A place to connect a trusted chip later | 2 | A seam. This download does not contain the chip, and it does not pretend to. |

## Check it

Rust stable. From this directory:

```bash
cargo test --workspace --locked --exclude paco-pqc-ledger
```

`paco-pqc-ledger` is left out of that one line on purpose. That crate is the signature. The fast line is the record and the stop, at the laboratory level above. It does not hide the crate. The scripts run the fast line, then this second line, which checks the fingerprint and does not mint the long signature:

```bash
cargo test --locked -p paco-pqc-ledger --lib
```

Minting the 17,088-byte signature is `./qemu-harness/run-witness.sh`. It is slow. It is the TRL 3 item. It is not required for the fast check.

| Machine | Script |
| --- | --- |
| Linux or macOS | `./scripts/test-now.sh` |
| Windows PowerShell, Rust installed | `.\scripts\test-now.ps1` |
| Windows, Rust only inside WSL | Tree in the Linux home directory, not on `C:`, then the shell script |

The script stops if a `.img` or an `.elf` has been placed in the tree. A prebuilt boot image is not accepted.

A passed run has checked these integers:

```text
chapter = 1024 * 109 + 32 + 17088 = 128736
fits    = floor(52428800 / 128736) = 407
used    = 407 * 128736 = 52395552
left    = 52428800 - 52395552 = 33248
crashes = (3 - 1) / 2 = 1
liars   = (3 - 1) / 3 = 0
```

Four computers would be the smallest set that covers one liar. This tree seats three. After a failed computer is marked out, the other two hold. They do not invent a route home. The fingerprint the tests recompute is `b48659d21d1427001895e08df65ac8d670d0ed89488da0febb08fa1c1b7543dd`.

## The chip seam

You do not install a chip to run the tests. When a program later has a trusted module, that module is connected through one adapter that your team writes. PACO does not choose the chip and does not ship a register map. The adapter included for the laboratory reports that a hardware root was not enforced. That sentence is the correct result on a laptop. Do not brief it as a chip result.

## License

Two licenses, on purpose.

| What | License | What you may do now |
| --- | --- | --- |
| The record check | Apache-2.0 | Use it, change it, and ship it, including in a product. |
| The allow-or-stop rule, and the chip seam | BSL-1.1 | Read it and run these tests. Do not sell it, host it as a service, or build it into a product you charge for, until 22 January 2030, unless a commercial license is signed. |

The commercial license cannot be signed this month. The company that would sign it is scheduled for January 2027. It does not exist today. Copyright in the code written so far belongs to Joel Upanga Tsuma. The project name is Ambient Reality Orchestration Engine (AROE) Sovereign Systems. That name is not a company. When a company exists, the copyright is to be assigned to it. This repository does not claim the assignment has been signed.

The same three facts are written in [LICENSE-BSL](LICENSE-BSL). The short index a visitor sees first is [LICENSE.md](LICENSE.md). GitHub may show no single license badge. That is correct: this tree is two licenses, not one.

| | |
| --- | --- |
| Licensor | Joel Upanga Tsuma |
| Change Date | 22 January 2030, written `2030-01-22` |
| Change License | Apache-2.0 |

Additional Use Grant: None. That word is required by the license. It adds no production right. Copying, modification, and non-production use are already granted in the terms of [LICENSE-BSL](LICENSE-BSL), and that covers a laboratory run, a benchmark, and a witness check. Production use is not granted. The license also converts on the fourth anniversary of the first public distribution of this version, if that day is earlier. For a first public distribution in December 2026, 22 January 2030 is the earlier date. The Apache-2.0 paths are listed in [LICENSE-APACHE](LICENSE-APACHE). The BSL-1.1 paths are listed in [LICENSE-BSL](LICENSE-BSL).

`docs/reference-report.v10-pqc.json` is an old sealed report kept for comparison. The fast test does not read it and does not write it. A slow witness run writes a new file under `witness-out/`, and that folder is not part of the source.

Through 31 December 2026 this is a public verification window. No NDA. No purchase order.

## The ask

December 2026: run the command.

January 2027, after the company exists: a commercial license for the BSL-1.1 pieces, and a separate contract if you want this on real boards. That second contract is how the laboratory witness moves toward TRL 5 or TRL 6. It is not this download.
