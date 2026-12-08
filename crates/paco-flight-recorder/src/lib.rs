//! Sub-50 MiB flight recorder and the sealed-epoch capacity proof.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;

pub const FLIGHT_RECORDER_MAX_BYTES: usize = 50 * 1024 * 1024;
pub const FRAME_BYTES: usize = 109;
pub const EPOCH_FRAME_COUNT: usize = 1024;
pub const MERKLE_ROOT_BYTES: usize = 32;
pub const SLH_DSA_SHA2_128F_SIG_BYTES: usize = 17_088;
pub const SEALED_EPOCH_BYTES: usize =
    EPOCH_FRAME_COUNT * FRAME_BYTES + MERKLE_ROOT_BYTES + SLH_DSA_SHA2_128F_SIG_BYTES;
pub const MAX_PQC_EPOCHS: usize = FLIGHT_RECORDER_MAX_BYTES / SEALED_EPOCH_BYTES;
pub const PQC_USED_BYTES: usize = MAX_PQC_EPOCHS * SEALED_EPOCH_BYTES;
pub const PQC_HEADROOM_BYTES: usize = FLIGHT_RECORDER_MAX_BYTES - PQC_USED_BYTES;
pub const RAW_FRAME_CAPACITY: usize = FLIGHT_RECORDER_MAX_BYTES / FRAME_BYTES;
pub const RAW_FRAME_REMAINDER: usize = FLIGHT_RECORDER_MAX_BYTES % FRAME_BYTES;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RecorderFull;

/// Fixed-capacity append-only ring content. Bytes are stored, never grown past `cap`.
#[derive(Clone, Debug)]
pub struct FlightRecorder {
    cap: usize,
    buf: Vec<u8>,
}

impl FlightRecorder {
    pub fn new(cap: usize) -> Self {
        Self { cap, buf: Vec::new() }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<(), RecorderFull> {
        if self.buf.len().saturating_add(bytes.len()) > self.cap {
            return Err(RecorderFull);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn remaining(&self) -> usize {
        self.cap - self.buf.len()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacity_proof_matches_integer_arithmetic() {
        assert_eq!(FLIGHT_RECORDER_MAX_BYTES, 52_428_800);
        assert_eq!(0x3200000, FLIGHT_RECORDER_MAX_BYTES);
        assert_eq!(EPOCH_FRAME_COUNT * FRAME_BYTES, 111_616);
        assert_eq!(MERKLE_ROOT_BYTES + SLH_DSA_SHA2_128F_SIG_BYTES, 17_120);
        assert_eq!(SEALED_EPOCH_BYTES, 128_736);
        assert_eq!(MAX_PQC_EPOCHS, 407);
        assert_eq!(MAX_PQC_EPOCHS * EPOCH_FRAME_COUNT, 416_768);
        assert_eq!(PQC_USED_BYTES, 52_395_552);
        assert_eq!(PQC_HEADROOM_BYTES, 33_248);
        // The 46,272-byte figure omitted 407 Merkle roots (13,024 bytes).
        assert_eq!(46_272 - 407 * MERKLE_ROOT_BYTES, PQC_HEADROOM_BYTES);
        assert_eq!(RAW_FRAME_CAPACITY, 480_998);
        assert_eq!(RAW_FRAME_REMAINDER, 18);
        assert!(PQC_USED_BYTES < FLIGHT_RECORDER_MAX_BYTES);
        assert!(PQC_HEADROOM_BYTES < SEALED_EPOCH_BYTES);
    }

    #[test]
    fn ring_refuses_to_cross_its_cap() {
        let mut ring = FlightRecorder::new(SEALED_EPOCH_BYTES + 10);
        let epoch = [0xA5u8; 64];
        // Push until one more chunk would not fit, using the real epoch size.
        ring.push(&[0u8; SEALED_EPOCH_BYTES]).unwrap();
        assert_eq!(ring.remaining(), 10);
        assert!(ring.push(&epoch).is_err());
        ring.push(&[1u8; 10]).unwrap();
        assert_eq!(ring.remaining(), 0);
        assert!(ring.push(&[0u8; 1]).is_err());
    }
}
