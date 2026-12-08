# Mount PACO beside an existing AI

PACO LS-01 `1.13.0` is a library, not a platform you migrate onto. The model, the PLC, and the TEE stay yours. You throw in one adapter.

## Depend

From a host crate, path or git as you vendor it:

```toml
[dependencies]
paco-tee-adapter = { path = "paco-ls01-sdk/crates/paco-tee-adapter" }
paco-frame-109 = { path = "paco-ls01-sdk/crates/paco-frame-109" }
```

Both crates are `no_std`. The ledger and the witness example are separate. You do not need them to refuse a copied byte.

## Implement six functions

`PacoTeeAdapter` is the whole seam.

| Method | You provide |
| --- | --- |
| `attest_substrate` | Which TEE this is, whether a hardware root was actually checked, whether a radio is absent |
| `map_read_only_capability` | A read of the page without copying it |
| `read_chronometric_ns` | A clock that errors if time runs backwards |
| `trigger_monotonic_rewind` | What your plant does when a person stops the act |
| `commit_or_revoke_frame` | Already implemented. Do not override it unless you must. |
| `IndustrialMount::commit` | The call your control loop makes |

`hardware_root_enforced` must be true only after your code checked an attestation. A label is not a check. The included software witness always returns false.

## Attested message, beside the witness seal

The witness still signs 58 bytes: domain, little-endian chapter index, Merkle root. That message is unchanged, and so is the stored chapter: 128,736 bytes, 407 chapters, 33,248 bytes left.

`AttestedMount` builds a second message of 90 bytes when the plant has a quote:

```
domain (18) || index as u64 little-endian (8) || SHA-256(quote) (32) || Merkle root (32)
```

The quote hash sits between the same two ends as the 58-byte seal. The index is little-endian because that is the frozen witness. A big-endian index would not verify. The quote is not stored inside the 128,736-byte chapter. An auditor needs the detached quote, hashes it, and checks it against bytes 26..58 of the message the vault signed.

The 109-byte frame does not grow. A boot nonce can be mixed into the 11-byte binding. The canonical surgical chapter does not do that, so its fingerprint stays `b48659d21d1427001895e08df65ac8d670d0ed89488da0febb08fa1c1b7543dd`.

`AttestedMount::attach` refuses a quote that says the PUF was not measured, unless the crate is built with `software-witness`. An unlocked bus fails closed. This crate does not read ARM, RISC-V, or TPM registers. Those offsets belong to the plant's adapter. A guessed register map would be a false claim.

Named substrates are `SeL4RiscV`, `IntelTdx`, `AmdSevSnp`, and `QemuRiscVWitness`. Add none of them to get a working mount. They are words on the attestation struct.

## Attach

```rust
use paco_frame_109::{AuthorityState, PacoFrame109};
use paco_tee_adapter::{IndustrialMount, PacoTeeAdapter};

fn on_proposal(plant: &mut IndustrialMount<impl PacoTeeAdapter>, frame: &mut PacoFrame109, operator_stopped: bool) {
    match plant.commit(frame, operator_stopped) {
        Ok(AuthorityState::Proceed) => { /* your actuator path */ }
        Ok(_) => { /* held, not released */ }
        Err(_) => { /* frame bits already carry the reason */ }
    }
}
```

The default thermal cap is 850,000 ppm. Override with `IndustrialMount::attach(tee).with_thermal_limit(ppm)`.

## What the adapter must refuse

- `data_movement != 0` — a copy. Bit 870 and bit 871, then revoke.
- A radio reported present — bit 871, then revoke.
- A human stop — bit 869, revoke, and your rewind hook. Bit 871 stays clear if the physics is healthy.

## What this SDK does not boot

`microkit/paco.system` is the seL4 room drawing: untrusted compute, interpretability gate, authority vault, no radio MMIO. `qemu-harness/run-witness.sh` boots `microkit/build/paco_sel4_riscv.img` only when that image is already on the machine. It is not in this archive. Absent the image, the script says so and runs the host witness.

Build your own protection-domain ELFs against that system file when you are ready. Point `map_read_only_capability` at the seL4 capability you were granted. Until that function takes a kernel cap, leave `hardware_root_enforced` false.
