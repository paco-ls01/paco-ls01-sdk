//! Merkle epoch sealer. Hot frames are 109 bytes. The cold anchor is
//! NIST FIPS 205 SLH-DSA-SHA2-128f (17,088-byte signature), deterministic.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use fips205::slh_dsa_sha2_128f;
use fips205::traits::{SerDes, Signer, Verifier};
use paco_flight_recorder::{
    EPOCH_FRAME_COUNT, FLIGHT_RECORDER_MAX_BYTES, MERKLE_ROOT_BYTES, SEALED_EPOCH_BYTES,
    SLH_DSA_SHA2_128F_SIG_BYTES,
};
use paco_frame_109::{
    AuthorityState, PacoFrame109, BIT_866_PHOTONIC_MASK, BIT_867_NO_RADIO_MASK, BIT_869_REWIND_MASK,
    BIT_870_MOVEMENT_MASK, BIT_871_TRIPWIRE_MASK, FRAME_BYTES,
};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

pub const EPOCH_DOMAIN: &[u8] = b"PACO-LS01-EPOCH-V4";

const _: () = assert!(slh_dsa_sha2_128f::SIG_LEN == SLH_DSA_SHA2_128F_SIG_BYTES);
const _: () = assert!(slh_dsa_sha2_128f::SIG_LEN == 17_088);
const _: () = assert!(EPOCH_DOMAIN.len() == 18);
const _: () = assert!(18 + 8 + 32 == 58);
const _: () = assert!(18 + 8 + 32 + 32 == 90);

pub fn attested_epoch_preimage(
    epoch_index: u64,
    tee_quote_sha256: &[u8; 32],
    merkle_root: &[u8; 32],
) -> [u8; 90] {
    let mut preimage = [0u8; 90];
    preimage[..18].copy_from_slice(EPOCH_DOMAIN);
    // Same little-endian index as `epoch_preimage`. A big-endian index would
    // not verify against a v1.13.0 witness.
    preimage[18..26].copy_from_slice(&epoch_index.to_le_bytes());
    preimage[26..58].copy_from_slice(tee_quote_sha256);
    preimage[58..90].copy_from_slice(merkle_root);
    preimage
}

pub use paco_flight_recorder::{
    EPOCH_FRAME_COUNT as EPOCH_FRAMES, FLIGHT_RECORDER_MAX_BYTES as RECORDER_MAX_BYTES,
    MAX_PQC_EPOCHS, PQC_HEADROOM_BYTES, PQC_USED_BYTES, RAW_FRAME_CAPACITY, RAW_FRAME_REMAINDER,
    SEALED_EPOCH_BYTES as SEALED_EPOCH, SLH_DSA_SHA2_128F_SIG_BYTES as SLH_DSA_SIG_BYTES,
};

#[derive(Debug, PartialEq, Eq)]
pub enum LedgerError {
    InvalidEpochSize,
    DataMovementBreach { seq: u64 },
    RadioLockMissing { seq: u64 },
    PostQuantumVerifyFailed,
    FlightRecorderFull,
}

#[derive(Clone, Debug)]
pub struct SealedPqcEpoch {
    pub epoch_index: u64,
    pub merkle_root: [u8; 32],
    pub frames: Vec<[u8; FRAME_BYTES]>,
    pub slh_dsa_signature: [u8; SLH_DSA_SHA2_128F_SIG_BYTES],
    pub public_key: [u8; slh_dsa_sha2_128f::PK_LEN],
    pub tripwire_count: u32,
    pub hedged: bool,
}

struct DetRng;

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        0
    }
    fn next_u64(&mut self) -> u64 {
        0
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

pub fn hash_frame_leaf(raw_frame: &[u8; FRAME_BYTES]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(raw_frame);
    hasher.finalize().into()
}

pub fn compute_frame_binding(prefix97: &[u8], prev_digest: &[u8; 32]) -> [u8; 11] {
    assert!(prefix97.len() == 97);
    let mut hasher = Sha256::new();
    hasher.update(prefix97);
    hasher.update(prev_digest);
    let dig: [u8; 32] = hasher.finalize().into();
    let mut out = [0u8; 11];
    out.copy_from_slice(&dig[..11]);
    out
}

pub fn compute_epoch_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    assert!(leaves.len() == EPOCH_FRAME_COUNT);
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut hasher = Sha256::new();
            hasher.update([0x01]);
            hasher.update(pair[0]);
            hasher.update(pair[1]);
            next.push(hasher.finalize().into());
        }
        assert!(next.len() * 2 == level.len(), "epoch leaf count must be a power of two");
        level = next;
    }
    level[0]
}

pub fn epoch_preimage(epoch_index: u64, merkle_root: &[u8; 32]) -> [u8; 58] {
    let mut preimage = [0u8; 58];
    preimage[..18].copy_from_slice(EPOCH_DOMAIN);
    preimage[18..26].copy_from_slice(&epoch_index.to_le_bytes());
    preimage[26..58].copy_from_slice(merkle_root);
    preimage
}

/// Canonical surgical HITL epoch. Frame 894 is REVOKE + monotonic rewind.
/// Frames whose sequence is divisible by 79 take the guided-photonic bit.
/// Binding is SHA-256(bytes[0..97] || previous leaf) truncated to 11 bytes.
pub fn build_surgical_hitl_epoch() -> Vec<PacoFrame109> {
    let mut frames = Vec::with_capacity(EPOCH_FRAME_COUNT);
    let mut prev = [0u8; 32];
    for seq in 0..(EPOCH_FRAME_COUNT as u64) {
        let (state, peak_jerk, rewind) = if seq == 894 {
            (AuthorityState::Revoke, 214.8_f32, BIT_869_REWIND_MASK)
        } else {
            (AuthorityState::Proceed, 8.4_f32, 0u8)
        };
        let photonic = if seq % 79 == 0 { BIT_866_PHOTONIC_MASK } else { 0 };
        let mut frame = PacoFrame109 {
            domain: 0x01,
            seq,
            timestamp_ns: 1_796_500_000_000_000_000 + (seq * 1_000_000),
            centroid: [0.012, -0.004, 1.400],
            energy_joules: 0.000_005,
            coherence: 0.9998,
            peak_jerk,
            thermal_ppm: 120_000,
            data_movement: 0,
            interp_commit: [0xAB; 16],
            permit_commit: [0xCD; 16],
            frame_binding: [0u8; 11],
            status_control: (state as u8) | BIT_867_NO_RADIO_MASK | rewind | photonic,
        };
        let provisional = frame.encode();
        frame.frame_binding = compute_frame_binding(&provisional[..97], &prev);
        assert!(frame.evaluate_invariants(850_000, true));
        prev = hash_frame_leaf(&frame.encode());
        frames.push(frame);
    }
    frames
}

pub fn merkle_root_of_frames(frames: &[PacoFrame109]) -> Result<[u8; 32], LedgerError> {
    if frames.len() != EPOCH_FRAME_COUNT {
        return Err(LedgerError::InvalidEpochSize);
    }
    let mut leaves = [[0u8; 32]; EPOCH_FRAME_COUNT];
    for (i, frame) in frames.iter().enumerate() {
        leaves[i] = hash_frame_leaf(&frame.encode());
    }
    Ok(compute_epoch_merkle_root(&leaves))
}

/// Seal with deterministic SLH-DSA (hedged = false). One signature per epoch.
pub fn seal_epoch_fips205(
    epoch_index: u64,
    frames: &[PacoFrame109],
    sk_bytes: &[u8; slh_dsa_sha2_128f::SK_LEN],
    pk_bytes: &[u8; slh_dsa_sha2_128f::PK_LEN],
) -> Result<SealedPqcEpoch, LedgerError> {
    if frames.len() != EPOCH_FRAME_COUNT {
        return Err(LedgerError::InvalidEpochSize);
    }
    let mut raw_frames = Vec::with_capacity(EPOCH_FRAME_COUNT);
    let mut leaves = [[0u8; 32]; EPOCH_FRAME_COUNT];
    let mut tripwire_count = 0u32;

    for (i, frame) in frames.iter().enumerate() {
        if frame.data_movement != 0 || (frame.status_control & BIT_870_MOVEMENT_MASK) != 0 {
            return Err(LedgerError::DataMovementBreach { seq: frame.seq });
        }
        if (frame.status_control & BIT_867_NO_RADIO_MASK) == 0 {
            return Err(LedgerError::RadioLockMissing { seq: frame.seq });
        }
        if (frame.status_control & BIT_871_TRIPWIRE_MASK) != 0 {
            tripwire_count += 1;
        }
        let encoded = frame.encode();
        leaves[i] = hash_frame_leaf(&encoded);
        raw_frames.push(encoded);
    }

    let merkle_root = compute_epoch_merkle_root(&leaves);
    let preimage = epoch_preimage(epoch_index, &merkle_root);
    let sk = slh_dsa_sha2_128f::PrivateKey::try_from_bytes(sk_bytes)
        .map_err(|_| LedgerError::PostQuantumVerifyFailed)?;
    let mut rng = DetRng;
    let sig = sk
        .try_sign_with_rng(&mut rng, &preimage, b"", false)
        .map_err(|_| LedgerError::PostQuantumVerifyFailed)?;

    let _ = (FLIGHT_RECORDER_MAX_BYTES, MERKLE_ROOT_BYTES, SEALED_EPOCH_BYTES);
    Ok(SealedPqcEpoch {
        epoch_index,
        merkle_root,
        frames: raw_frames,
        slh_dsa_signature: sig,
        public_key: *pk_bytes,
        tripwire_count,
        hedged: false,
    })
}

pub fn verify_epoch_fips205(epoch: &SealedPqcEpoch) -> Result<(), LedgerError> {
    if epoch.frames.len() != EPOCH_FRAME_COUNT {
        return Err(LedgerError::InvalidEpochSize);
    }
    let mut leaves = [[0u8; 32]; EPOCH_FRAME_COUNT];
    for (i, raw) in epoch.frames.iter().enumerate() {
        if raw[61..65] != [0, 0, 0, 0] || (raw[108] & BIT_870_MOVEMENT_MASK) != 0 {
            return Err(LedgerError::DataMovementBreach { seq: i as u64 });
        }
        if (raw[108] & BIT_867_NO_RADIO_MASK) == 0 {
            return Err(LedgerError::RadioLockMissing { seq: i as u64 });
        }
        leaves[i] = hash_frame_leaf(raw);
    }
    if compute_epoch_merkle_root(&leaves) != epoch.merkle_root {
        return Err(LedgerError::PostQuantumVerifyFailed);
    }
    let preimage = epoch_preimage(epoch.epoch_index, &epoch.merkle_root);
    let pk = slh_dsa_sha2_128f::PublicKey::try_from_bytes(&epoch.public_key)
        .map_err(|_| LedgerError::PostQuantumVerifyFailed)?;
    if pk.verify(&preimage, &epoch.slh_dsa_signature, b"") {
        Ok(())
    } else {
        Err(LedgerError::PostQuantumVerifyFailed)
    }
}

pub fn hex_encode(bytes: &[u8]) -> alloc::string::String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex_109(s: &str) -> [u8; 109] {
        let b = s.as_bytes();
        assert_eq!(b.len(), 218);
        let mut out = [0u8; 109];
        for i in 0..109 {
            out[i] = (nibble(b[i * 2]) << 4) | nibble(b[i * 2 + 1]);
        }
        out
    }

    fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("hex"),
        }
    }

    #[test]
    fn surgical_epoch_matches_independent_merkle_root() {
        let frames = build_surgical_hitl_epoch();
        assert_eq!(frames.len(), 1024);
        let encoded0 = frames[0].encode();
        let encoded894 = frames[894].encode();
        assert_eq!(
            encoded0,
            unhex_109("0100000000000000000040fd523b73ee18fa7e6abc7493883ffca9f1d24d6270bf666666666666f63ff168e388b5f8d43ee5f27f3f66660641c0d4010000000000ababababababababababababababababcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdfe288799ac3af1095ba2940e")
        );
        assert_eq!(
            encoded894,
            unhex_109("017e03000000000000809b46883b73ee18fa7e6abc7493883ffca9f1d24d6270bf666666666666f63ff168e388b5f8d43ee5f27f3fcdcc5643c0d4010000000000ababababababababababababababababcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd96804b32b34590728ed63e2b")
        );
        assert_eq!(encoded894[108] & 0x03, 0x03);
        assert_eq!(encoded894[108] & BIT_871_TRIPWIRE_MASK, 0);
        assert_eq!(encoded894[108] & BIT_869_REWIND_MASK, BIT_869_REWIND_MASK);
        let root = merkle_root_of_frames(&frames).unwrap();
        assert_eq!(
            hex_encode(&root),
            "b48659d21d1427001895e08df65ac8d670d0ed89488da0febb08fa1c1b7543dd"
        );
        let mut trip = 0u32;
        let mut photonic = 0u32;
        for frame in &frames {
            if (frame.status_control & BIT_871_TRIPWIRE_MASK) != 0 {
                trip += 1;
            }
            if (frame.status_control & BIT_866_PHOTONIC_MASK) != 0 {
                photonic += 1;
            }
            assert_eq!(frame.data_movement, 0);
        }
        assert_eq!(trip, 0);
        assert_eq!(photonic, 13);
    }

    #[test]
    fn movement_breach_is_refused_before_a_signature() {
        let mut frames = build_surgical_hitl_epoch();
        frames[3].data_movement = 4;
        frames[3].status_control |= BIT_870_MOVEMENT_MASK;
        let sk = [0u8; slh_dsa_sha2_128f::SK_LEN];
        let pk = [0u8; slh_dsa_sha2_128f::PK_LEN];
        let err = seal_epoch_fips205(0, &frames, &sk, &pk).unwrap_err();
        assert_eq!(err, LedgerError::DataMovementBreach { seq: 3 });
    }

    #[test]
    fn attested_preimage_inserts_the_quote_between_the_little_endian_ends() {
        let root = [
            0xb4, 0x86, 0x59, 0xd2, 0x1d, 0x14, 0x27, 0x00, 0x18, 0x95, 0xe0, 0x8d, 0xf6, 0x5a,
            0xc8, 0xd6, 0x70, 0xd0, 0xed, 0x89, 0x48, 0x8d, 0xa0, 0xfe, 0xbb, 0x08, 0xfa, 0x1c,
            0x1b, 0x75, 0x43, 0xdd,
        ];
        let quote = [0x22u8; 32];
        let legacy = epoch_preimage(7, &root);
        let attested = attested_epoch_preimage(7, &quote, &root);
        assert_eq!(legacy.len(), 58);
        assert_eq!(attested.len(), 90);
        assert_eq!(&attested[..26], &legacy[..26]);
        assert_eq!(&attested[58..90], &legacy[26..58]);
        assert_eq!(&attested[26..58], &quote);
        assert_eq!(&legacy[18..26], &7u64.to_le_bytes());
        assert_ne!(&legacy[18..26], &7u64.to_be_bytes());
        let stored = 1024 * FRAME_BYTES + 32 + SLH_DSA_SHA2_128F_SIG_BYTES;
        assert_eq!(stored, 128_736);
    }
}
