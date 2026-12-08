//! Attested chapter message. This does not replace the 58-byte witness seal.
//!
//! The index is little-endian, matching `paco_pqc_ledger::epoch_preimage`.
//! A big-endian index would not verify against a v1.13.0 witness.

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::TeeError;

pub const LEGACY_PREIMAGE_BYTES: usize = 58;
pub const ATTESTED_PREIMAGE_BYTES: usize = 90;
pub const EPOCH_DOMAIN: &[u8; 18] = b"PACO-LS01-EPOCH-V4";

const _: () = {
    assert!(109 * 8 == 872);
    assert!(LEGACY_PREIMAGE_BYTES == 18 + 8 + 32);
    assert!(ATTESTED_PREIMAGE_BYTES == 18 + 8 + 32 + 32);
    assert!((1024 * 109) + 32 + 17_088 == 128_736);
    assert!(52_428_800 / 128_736 == 407);
    assert!(407 * 128_736 == 52_395_552);
    assert!(52_428_800 - 52_395_552 == 33_248);
    assert!(46_272 - (407 * 32) == 33_248);
};

/// What the adapter claims to have measured. This crate does not parse a
/// vendor quote. The 32-byte hash is copied into the attested message so an
/// auditor can hash the detached quote and compare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareQuote {
    pub puf_identity_sha256: [u8; 32],
    pub puf_is_hardware_measured: bool,
    pub tee_quote_sha256: [u8; 32],
    pub hardware_boot_epoch: u64,
}

pub trait QuoteSource {
    fn quote(&self) -> Result<HardwareQuote, TeeError>;
    fn read_ns(&self) -> Result<u64, TeeError>;
    fn radio_absent(&self) -> bool;
    /// True only after the adapter checked a bus lock. A witness returns false.
    fn bus_locked(&self) -> bool;
    fn note_rewind(&mut self) -> Result<u64, TeeError>;
}

pub struct AttestedMount<T: QuoteSource> {
    tee: T,
    quote: HardwareQuote,
    session_nonce: [u8; 32],
    last_ns: u64,
    rewinds: u64,
}

impl<T: QuoteSource> AttestedMount<T> {
    pub fn attach(tee: T) -> Result<Self, TeeError> {
        let quote = tee.quote()?;
        if !quote.puf_is_hardware_measured && !cfg!(feature = "software-witness") {
            return Err(TeeError::HardwarePufUnavailable);
        }
        if !tee.radio_absent() {
            return Err(TeeError::RadioHardwareDetected);
        }
        let initial_ns = tee.read_ns()?;
        let mut hasher = Sha256::new();
        hasher.update(b"PACO-SESSION-NONCE-V1");
        hasher.update(quote.puf_identity_sha256);
        hasher.update(quote.tee_quote_sha256);
        hasher.update(quote.hardware_boot_epoch.to_le_bytes());
        hasher.update(initial_ns.to_le_bytes());
        let session_nonce: [u8; 32] = hasher.finalize().into();
        Ok(Self {
            tee,
            quote,
            session_nonce,
            last_ns: initial_ns,
            rewinds: 0,
        })
    }

    pub fn quote(&self) -> &HardwareQuote {
        &self.quote
    }

    pub fn session_nonce(&self) -> &[u8; 32] {
        &self.session_nonce
    }

    /// 90 bytes: domain, little-endian index, quote hash, Merkle root.
    /// The stored chapter is still 128,736 bytes. This message is what a
    /// vault signs. It is not the 58-byte witness preimage.
    pub fn preimage(&self, epoch_index: u64, merkle_root: &[u8; 32]) -> [u8; ATTESTED_PREIMAGE_BYTES] {
        attested_epoch_preimage(epoch_index, &self.quote.tee_quote_sha256, merkle_root)
    }

    /// 11 bytes. Mixes the boot nonce. Does not change the 109-byte width.
    /// The canonical surgical epoch does not use this; its binding has no nonce.
    pub fn frame_binding(&self, prefix97: &[u8; 97], previous_leaf: &[u8; 32]) -> [u8; 11] {
        attested_frame_binding(prefix97, previous_leaf, &self.session_nonce)
    }

    pub fn step(&mut self) -> Result<u64, TeeError> {
        let now = self.tee.read_ns()?;
        if now <= self.last_ns {
            return Err(TeeError::ChronometricGlitchDetected);
        }
        if !self.tee.bus_locked() {
            return Err(TeeError::ZeroCopyViolation);
        }
        self.last_ns = now;
        Ok(now)
    }

    pub fn rewind(&mut self) -> Result<u64, TeeError> {
        let hw = self.tee.note_rewind()?;
        self.rewinds = self.rewinds.saturating_add(1);
        Ok(hw)
    }
}

impl<T: QuoteSource> Drop for AttestedMount<T> {
    fn drop(&mut self) {
        self.session_nonce.zeroize();
    }
}

pub fn legacy_epoch_preimage(epoch_index: u64, merkle_root: &[u8; 32]) -> [u8; LEGACY_PREIMAGE_BYTES] {
    let mut preimage = [0u8; LEGACY_PREIMAGE_BYTES];
    preimage[..18].copy_from_slice(EPOCH_DOMAIN);
    preimage[18..26].copy_from_slice(&epoch_index.to_le_bytes());
    preimage[26..58].copy_from_slice(merkle_root);
    preimage
}

pub fn attested_epoch_preimage(
    epoch_index: u64,
    tee_quote_sha256: &[u8; 32],
    merkle_root: &[u8; 32],
) -> [u8; ATTESTED_PREIMAGE_BYTES] {
    let mut preimage = [0u8; ATTESTED_PREIMAGE_BYTES];
    preimage[..18].copy_from_slice(EPOCH_DOMAIN);
    preimage[18..26].copy_from_slice(&epoch_index.to_le_bytes());
    preimage[26..58].copy_from_slice(tee_quote_sha256);
    preimage[58..90].copy_from_slice(merkle_root);
    preimage
}

pub fn legacy_frame_binding(prefix97: &[u8; 97], previous_leaf: &[u8; 32]) -> [u8; 11] {
    let mut hasher = Sha256::new();
    hasher.update(prefix97);
    hasher.update(previous_leaf);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut out = [0u8; 11];
    out.copy_from_slice(&digest[..11]);
    out
}

pub fn attested_frame_binding(
    prefix97: &[u8; 97],
    previous_leaf: &[u8; 32],
    session_nonce: &[u8; 32],
) -> [u8; 11] {
    let mut hasher = Sha256::new();
    hasher.update(prefix97);
    hasher.update(previous_leaf);
    hasher.update(session_nonce);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut out = [0u8; 11];
    out.copy_from_slice(&digest[..11]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Claim {
        measured: bool,
        radio_absent: bool,
        ns: u64,
        locked: bool,
        rewinds: u64,
        quote: [u8; 32],
    }

    impl QuoteSource for Claim {
        fn quote(&self) -> Result<HardwareQuote, TeeError> {
            Ok(HardwareQuote {
                puf_identity_sha256: [0x11; 32],
                puf_is_hardware_measured: self.measured,
                tee_quote_sha256: self.quote,
                hardware_boot_epoch: 42,
            })
        }
        fn read_ns(&self) -> Result<u64, TeeError> {
            Ok(self.ns)
        }
        fn radio_absent(&self) -> bool {
            self.radio_absent
        }
        fn bus_locked(&self) -> bool {
            self.locked
        }
        fn note_rewind(&mut self) -> Result<u64, TeeError> {
            self.rewinds = self.rewinds.saturating_add(1);
            Ok(self.rewinds)
        }
    }

    fn claimed() -> Claim {
        Claim {
            measured: true,
            radio_absent: true,
            ns: 1_000,
            locked: true,
            rewinds: 0,
            quote: [0x22; 32],
        }
    }

    #[test]
    fn unmeasured_quote_cannot_attach_unless_the_witness_feature_is_on() {
        let mut claim = claimed();
        claim.measured = false;
        let err = AttestedMount::attach(claim).err();
        if cfg!(feature = "software-witness") {
            assert!(err.is_none());
        } else {
            assert_eq!(err, Some(TeeError::HardwarePufUnavailable));
        }
    }

    #[test]
    fn radio_is_refused_before_a_nonce_exists() {
        let mut claim = claimed();
        claim.radio_absent = false;
        assert_eq!(
            AttestedMount::attach(claim).err(),
            Some(TeeError::RadioHardwareDetected)
        );
    }

    #[test]
    fn attested_message_inserts_the_quote_and_keeps_little_endian_ends() {
        let mount = AttestedMount::attach(claimed()).unwrap();
        let root = [
            0xb4, 0x86, 0x59, 0xd2, 0x1d, 0x14, 0x27, 0x00, 0x18, 0x95, 0xe0, 0x8d, 0xf6, 0x5a,
            0xc8, 0xd6, 0x70, 0xd0, 0xed, 0x89, 0x48, 0x8d, 0xa0, 0xfe, 0xbb, 0x08, 0xfa, 0x1c,
            0x1b, 0x75, 0x43, 0xdd,
        ];
        let legacy = legacy_epoch_preimage(7, &root);
        let attested = mount.preimage(7, &root);
        assert_eq!(legacy.len(), 58);
        assert_eq!(attested.len(), 90);
        assert_eq!(&attested[..26], &legacy[..26]);
        assert_eq!(&attested[58..90], &legacy[26..58]);
        assert_eq!(&attested[26..58], &[0x22; 32]);
        assert_eq!(&legacy[18..26], &7u64.to_le_bytes());
        assert_ne!(&legacy[18..26], &7u64.to_be_bytes());
        assert_eq!(&attested[..18], b"PACO-LS01-EPOCH-V4");
    }

    #[test]
    fn nonce_binding_stays_eleven_bytes_and_does_not_match_the_surgical_binding() {
        let mount = AttestedMount::attach(claimed()).unwrap();
        let prefix = [0xA5; 97];
        let prev = [0x5A; 32];
        let plain = legacy_frame_binding(&prefix, &prev);
        let bound = mount.frame_binding(&prefix, &prev);
        assert_eq!(plain.len(), 11);
        assert_eq!(bound.len(), 11);
        assert_ne!(plain, bound);
    }

    #[test]
    fn a_clock_that_does_not_advance_and_an_unlocked_bus_both_fail_closed() {
        let mount = AttestedMount::attach(claimed()).unwrap();
        let mut stalled = mount;
        assert_eq!(stalled.step(), Err(TeeError::ChronometricGlitchDetected));

        let mut claim = claimed();
        claim.locked = false;
        claim.ns = 5_000;
        let mut open = AttestedMount::attach(claim).unwrap();
        open.tee.ns = 6_000;
        assert_eq!(open.step(), Err(TeeError::ZeroCopyViolation));
    }
}
