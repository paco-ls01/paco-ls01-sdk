# Optional wrap

The witness budget does not change. A wrapped epoch is a different object, counted here so the two cannot be confused.

The hot frame stays 109 bytes. Byte 0 is the domain. Bytes 1 through 8 are the sequence, little-endian. Byte 108 is the status register: one byte, not a three-byte flag field. Remapping those bytes onto a blob hash and a quorum bitmap would keep the width and break the surgical fingerprint `b48659d21d1427001895e08df65ac8d670d0ed89488da0febb08fa1c1b7543dd`. That remap is not in this tree.

## Two budgets

The ring is `0x3200000` = 52,428,800 bytes.

| Object | Formula | Count | Used | Left |
| --- | --- | --- | --- | --- |
| Witness epoch | 1,024 × 109 + 32 + 17,088 = 128,736 | 407 | 52,395,552 | 33,248 |
| Wrapped epoch | 128,736 + 12 + 16 + 1,088 = 129,852 | 403 | 52,330,356 | 98,444 |

The 12 and 16 are an AES-256-GCM nonce and tag. The 1,088 is an ML-KEM-768 ciphertext (FIPS 203). Adding them costs 4 epochs. This crate does not perform that encryption. The file `docs/reference-report.v10-pqc.json` is an unwrapped reference report. The fast test does not read it. A fresh run of the slow witness writes `witness-out/`, which is not part of the source archive.

## What a large file uses

A blob that does not fit in a frame is not copied into the frame. `external_anchor` is SHA-256 of `PACO-NEXUS-ANCHOR-V1`, the 32-byte blob hash, and the length as a little-endian `u64`. The result is 32 bytes. It is not written into bytes 18 through 50 of the frame, because those bytes are a centroid, not a hash.

## What this upgrade does not add

- No optical diode, no second site, and no durability figure.
- No t-of-n signature. One human stop is still bit 869.
- No claim that the SLH-DSA implementation here is a side-channel review.
- `hardware_root_enforced` stays false until the plant checks a quote.
