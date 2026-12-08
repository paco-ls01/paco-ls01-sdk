//! Optional wrap beside the frozen witness.
//!
//! The 109-byte frame is not remapped. A wrapped epoch is the same frames,
//! root, and signature, plus an AES-256-GCM nonce and tag and an ML-KEM-768
//! ciphertext. This crate does not encrypt. It fixes the sizes so a later
//! wrap cannot silently change the witness budget.
#![no_std]

use sha2::{Digest, Sha256};

pub const AES_GCM_NONCE_BYTES: usize = 12;
pub const AES_GCM_TAG_BYTES: usize = 16;
/// FIPS 203 ML-KEM-768 ciphertext length.
pub const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1_088;
pub const WRAP_OVERHEAD_BYTES: usize =
    AES_GCM_NONCE_BYTES + AES_GCM_TAG_BYTES + ML_KEM_768_CIPHERTEXT_BYTES;
pub const WRAPPED_SEALED_EPOCH_BYTES: usize =
    paco_flight_recorder::SEALED_EPOCH_BYTES + WRAP_OVERHEAD_BYTES;
pub const WRAPPED_EPOCHS: usize =
    paco_flight_recorder::FLIGHT_RECORDER_MAX_BYTES / WRAPPED_SEALED_EPOCH_BYTES;
pub const WRAPPED_USED_BYTES: usize = WRAPPED_EPOCHS * WRAPPED_SEALED_EPOCH_BYTES;
pub const WRAPPED_HEADROOM_BYTES: usize =
    paco_flight_recorder::FLIGHT_RECORDER_MAX_BYTES - WRAPPED_USED_BYTES;

pub const ANCHOR_DOMAIN: &[u8] = b"PACO-NEXUS-ANCHOR-V1";

const _: () = {
    assert!(paco_frame_109::FRAME_BYTES == 109);
    assert!(paco_frame_109::FRAME_BYTES * 8 == 872);
    assert!(paco_flight_recorder::SEALED_EPOCH_BYTES == 128_736);
    assert!(paco_flight_recorder::MAX_PQC_EPOCHS == 407);
    assert!(paco_flight_recorder::PQC_USED_BYTES == 52_395_552);
    assert!(paco_flight_recorder::PQC_HEADROOM_BYTES == 33_248);
    assert!(WRAP_OVERHEAD_BYTES == 1_116);
    assert!(WRAPPED_SEALED_EPOCH_BYTES == 129_852);
    assert!(WRAPPED_EPOCHS == 403);
    assert!(WRAPPED_USED_BYTES == 52_330_356);
    assert!(WRAPPED_HEADROOM_BYTES == 98_444);
    assert!(WRAPPED_EPOCHS < paco_flight_recorder::MAX_PQC_EPOCHS);
};

/// Bind an external blob without writing into the 109-byte frame.
/// `blob_len` is little-endian, the same endianness as the chapter index.
pub fn external_anchor(blob_sha256: &[u8; 32], blob_len: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ANCHOR_DOMAIN);
    hasher.update(blob_sha256);
    hasher.update(blob_len.to_le_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use paco_frame_109::{PacoFrame109, FRAME_BYTES};

    #[test]
    fn the_witness_budget_does_not_move_when_the_wrap_is_counted() {
        assert_eq!(paco_flight_recorder::PQC_HEADROOM_BYTES, 33_248);
        assert_eq!(WRAPPED_HEADROOM_BYTES, 98_444);
        assert_ne!(
            paco_flight_recorder::SEALED_EPOCH_BYTES,
            WRAPPED_SEALED_EPOCH_BYTES
        );
    }

    #[test]
    fn encoding_a_frame_is_still_109_bytes_and_the_status_is_one_byte() {
        let frame = PacoFrame109 {
            domain: 1,
            seq: 1,
            timestamp_ns: 1,
            centroid: [0.0, 0.0, 0.0],
            energy_joules: 0.0,
            coherence: 1.0,
            peak_jerk: 1.0,
            thermal_ppm: 1,
            data_movement: 0,
            interp_commit: [0; 16],
            permit_commit: [0; 16],
            frame_binding: [0; 11],
            status_control: 0x0a,
        };
        let raw = frame.encode();
        assert_eq!(raw.len(), FRAME_BYTES);
        assert_eq!(raw[108], 0x0a);
    }

    #[test]
    fn an_external_anchor_is_32_bytes_and_matches_an_independent_digest() {
        let digest = external_anchor(&[0x11; 32], 123_456_789);
        assert_eq!(
            digest,
            [
                0x31, 0x1c, 0x0e, 0x18, 0x45, 0x0a, 0xe2, 0xd7, 0x94, 0xd2, 0x63, 0xfc, 0x55, 0x1c,
                0xea, 0x9c, 0xe7, 0x8b, 0x8d, 0x61, 0xc0, 0x94, 0x84, 0xa7, 0xad, 0x75, 0x00, 0x7e,
                0x85, 0x21, 0x37, 0x85,
            ]
        );
        assert_ne!(
            external_anchor(&[0x11; 32], 123_456_789),
            external_anchor(&[0x12; 32], 123_456_789)
        );
    }
}
