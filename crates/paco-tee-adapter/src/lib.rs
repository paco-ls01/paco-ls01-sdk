//! Hardware-agnostic zero-copy capability adapter.
//!
//! A plant mounts PACO by implementing [`PacoTeeAdapter`] for its own TEE
//! and passing that value to [`IndustrialMount::attach`]. This crate does
//! not select seL4, Intel TDX, AMD SEV-SNP, or a software witness.
#![no_std]

use core::marker::PhantomData;
use paco_frame_109::{
    AuthorityState, PacoFrame109, BIT_867_NO_RADIO_MASK, BIT_869_REWIND_MASK, BIT_871_TRIPWIRE_MASK,
};

pub const PAGE_SIZE_BYTES: usize = 4096;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TeeSubstrate {
    SeL4RiscV,
    QemuRiscVWitness,
    IntelTdx,
    AmdSevSnp,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TeeError {
    UnalignedPageCapability,
    ZeroCopyViolation,
    RadioHardwareDetected,
    ChronometricGlitchDetected,
    ThermalTripwireTripped,
    AuthorityRevoked,
    /// Attested mount refused a quote that was not marked hardware-measured.
    HardwarePufUnavailable,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SubstrateAttestation {
    pub substrate: TeeSubstrate,
    /// True only when this process holds a kernel or CPU attestation that
    /// this adapter actually checked. A software stand-in must leave it false.
    pub hardware_root_enforced: bool,
    pub puf_identity_sha256: [u8; 32],
    pub radio_physically_absent: bool,
    pub monotonic_ns: u64,
    /// Stage 0/1 witness ids are not silicon SRAM PUF measurements.
    pub puf_is_hardware_measured: bool,
}

#[repr(C, align(4096))]
pub struct AlignedPage {
    pub bytes: [u8; PAGE_SIZE_BYTES],
}

#[derive(Copy, Clone, Debug)]
pub struct ReadOnlyPageCap<'a> {
    pub cap_id: u32,
    pub phys_addr: usize,
    pub len: usize,
    _lifetime: PhantomData<&'a [u8]>,
}

impl<'a> ReadOnlyPageCap<'a> {
    pub fn bind_zero_copy(cap_id: u32, page: &'a AlignedPage, active_len: usize) -> Result<Self, TeeError> {
        let addr = page as *const AlignedPage as usize;
        if addr % PAGE_SIZE_BYTES != 0 || active_len > PAGE_SIZE_BYTES {
            return Err(TeeError::UnalignedPageCapability);
        }
        Ok(Self {
            cap_id,
            phys_addr: addr,
            len: active_len,
            _lifetime: PhantomData,
        })
    }

    /// # Safety
    /// `phys_addr` must point at `len` readable bytes that remain valid for `'a`.
    #[inline(always)]
    pub unsafe fn as_read_only_slice(&self) -> &'a [u8] {
        core::slice::from_raw_parts(self.phys_addr as *const u8, self.len)
    }
}

pub trait PacoTeeAdapter {
    fn attest_substrate(&self) -> Result<SubstrateAttestation, TeeError>;

    /// # Safety
    /// The capability must have been bound to a live page for `'a`.
    unsafe fn map_read_only_capability<'a>(
        &self,
        cap: ReadOnlyPageCap<'a>,
    ) -> Result<&'a [u8], TeeError>;

    fn read_chronometric_ns(&self, last_ns: u64) -> Result<u64, TeeError>;

    fn commit_or_revoke_frame(
        &mut self,
        frame: &mut PacoFrame109,
        hitl_revoked: bool,
        thermal_limit_ppm: u32,
    ) -> Result<AuthorityState, TeeError> {
        let att = self.attest_substrate()?;
        if !att.radio_physically_absent {
            frame.status_control |= BIT_871_TRIPWIRE_MASK;
            frame.status_control =
                (frame.status_control & !0b11) | (AuthorityState::Revoke as u8);
            return Err(TeeError::RadioHardwareDetected);
        }
        if frame.data_movement != 0 {
            let _ = frame.evaluate_invariants(thermal_limit_ppm, true);
            return Err(TeeError::ZeroCopyViolation);
        }
        if hitl_revoked {
            frame.status_control = (frame.status_control & !0b11)
                | (AuthorityState::Revoke as u8)
                | BIT_867_NO_RADIO_MASK
                | BIT_869_REWIND_MASK;
            self.trigger_monotonic_rewind(frame.seq)?;
            return Err(TeeError::AuthorityRevoked);
        }
        if !frame.evaluate_invariants(thermal_limit_ppm, att.radio_physically_absent) {
            return Err(TeeError::ThermalTripwireTripped);
        }
        Ok(AuthorityState::from_status(frame.status_control))
    }

    fn trigger_monotonic_rewind(&mut self, seq: u64) -> Result<(), TeeError>;
}

#[cfg(feature = "sel4-riscv")]
pub struct SeL4RiscVAdapter {
    pub puf_root_sha256: [u8; 32],
    pub rewind_count: u64,
}

#[cfg(feature = "sel4-riscv")]
impl PacoTeeAdapter for SeL4RiscVAdapter {
    fn attest_substrate(&self) -> Result<SubstrateAttestation, TeeError> {
        Ok(SubstrateAttestation {
            substrate: TeeSubstrate::SeL4RiscV,
            // No seL4 capability is taken here. The flag stays false until a
            // kernel-backed map replaces the raw slice.
            hardware_root_enforced: false,
            puf_identity_sha256: self.puf_root_sha256,
            radio_physically_absent: true,
            monotonic_ns: self.read_chronometric_ns(0)?,
            // This adapter reads a cycle counter. It does not measure a PUF.
            puf_is_hardware_measured: false,
        })
    }

    unsafe fn map_read_only_capability<'a>(
        &self,
        cap: ReadOnlyPageCap<'a>,
    ) -> Result<&'a [u8], TeeError> {
        Ok(unsafe { cap.as_read_only_slice() })
    }

    fn read_chronometric_ns(&self, last_ns: u64) -> Result<u64, TeeError> {
        let cycles: u64;
        unsafe {
            core::arch::asm!("rdtime {}", out(reg) cycles);
        }
        let now_ns = cycles.saturating_mul(10);
        if now_ns < last_ns {
            return Err(TeeError::ChronometricGlitchDetected);
        }
        Ok(now_ns)
    }

    fn trigger_monotonic_rewind(&mut self, _seq: u64) -> Result<(), TeeError> {
        self.rewind_count = self.rewind_count.saturating_add(1);
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct PortableTeeWitnessAdapter {
    pub substrate: TeeSubstrate,
    pub witness_id_sha256: [u8; 32],
    pub clock_ns: u64,
    pub rewind_count: u64,
    pub radio_physically_absent: bool,
}

impl PacoTeeAdapter for PortableTeeWitnessAdapter {
    fn attest_substrate(&self) -> Result<SubstrateAttestation, TeeError> {
        Ok(SubstrateAttestation {
            substrate: self.substrate,
            hardware_root_enforced: false,
            puf_identity_sha256: self.witness_id_sha256,
            radio_physically_absent: self.radio_physically_absent,
            monotonic_ns: self.clock_ns,
            puf_is_hardware_measured: false,
        })
    }

    unsafe fn map_read_only_capability<'a>(
        &self,
        cap: ReadOnlyPageCap<'a>,
    ) -> Result<&'a [u8], TeeError> {
        Ok(unsafe { cap.as_read_only_slice() })
    }

    fn read_chronometric_ns(&self, last_ns: u64) -> Result<u64, TeeError> {
        if self.clock_ns < last_ns {
            return Err(TeeError::ChronometricGlitchDetected);
        }
        Ok(self.clock_ns)
    }

    fn trigger_monotonic_rewind(&mut self, _seq: u64) -> Result<(), TeeError> {
        self.rewind_count = self.rewind_count.saturating_add(1);
        Ok(())
    }
}

/// Thermal ceiling used when the host does not pass its own limit.
pub const DEFAULT_THERMAL_LIMIT_PPM: u32 = 850_000;

/// The object an existing control loop holds.
///
/// `A` is the plant TEE. PACO never constructs it.
pub struct IndustrialMount<A: PacoTeeAdapter> {
    adapter: A,
    thermal_limit_ppm: u32,
}

impl<A: PacoTeeAdapter> IndustrialMount<A> {
    pub const fn attach(adapter: A) -> Self {
        Self {
            adapter,
            thermal_limit_ppm: DEFAULT_THERMAL_LIMIT_PPM,
        }
    }

    pub const fn with_thermal_limit(mut self, ppm: u32) -> Self {
        self.thermal_limit_ppm = ppm;
        self
    }

    pub fn adapter(&self) -> &A {
        &self.adapter
    }

    pub fn adapter_mut(&mut self) -> &mut A {
        &mut self.adapter
    }

    /// Run one frame through the host TEE. A copy, a radio, or a human kill
    /// comes back as [`TeeError`] and is written into the frame bits.
    pub fn commit(
        &mut self,
        frame: &mut PacoFrame109,
        hitl_revoked: bool,
    ) -> Result<AuthorityState, TeeError> {
        self.adapter
            .commit_or_revoke_frame(frame, hitl_revoked, self.thermal_limit_ppm)
    }
}

mod attested;
pub use attested::{
    attested_epoch_preimage, attested_frame_binding, legacy_epoch_preimage, legacy_frame_binding,
    AttestedMount, HardwareQuote, QuoteSource, ATTESTED_PREIMAGE_BYTES, LEGACY_PREIMAGE_BYTES,
};

#[cfg(test)]
mod tests {
    use super::*;
    use paco_frame_109::{AuthorityState, BIT_867_NO_RADIO_MASK, BIT_869_REWIND_MASK};

    fn sample_frame() -> PacoFrame109 {
        PacoFrame109 {
            domain: 0x01,
            seq: 894,
            timestamp_ns: 50,
            centroid: [0.012, -0.004, 1.4],
            energy_joules: 0.000_005,
            coherence: 0.9998,
            peak_jerk: 8.4,
            thermal_ppm: 120_000,
            data_movement: 0,
            interp_commit: [0xAB; 16],
            permit_commit: [0xCD; 16],
            frame_binding: [0; 11],
            status_control: (AuthorityState::Proceed as u8) | BIT_867_NO_RADIO_MASK,
        }
    }

    fn adapter() -> PortableTeeWitnessAdapter {
        PortableTeeWitnessAdapter {
            substrate: TeeSubstrate::QemuRiscVWitness,
            witness_id_sha256: [0x11; 32],
            clock_ns: 1_000,
            rewind_count: 0,
            radio_physically_absent: true,
        }
    }

    #[test]
    fn zero_copy_page_is_readable_without_a_buffer_copy() {
        let mut page = AlignedPage { bytes: [0u8; PAGE_SIZE_BYTES] };
        page.bytes[0] = 0xA5;
        page.bytes[108] = 0x0A;
        let cap = ReadOnlyPageCap::bind_zero_copy(3, &page, 109).unwrap();
        assert!(ReadOnlyPageCap::bind_zero_copy(3, &page, 4097).is_err());
        let adapter = adapter();
        let view = unsafe { adapter.map_read_only_capability(cap).unwrap() };
        assert_eq!(view.len(), 109);
        assert_eq!(view[0], 0xA5);
        assert_eq!(view[108], 0x0A);
    }

    #[test]
    fn hitl_rewinds_and_movement_is_rejected() {
        let mut adapter = adapter();
        let mut frame = sample_frame();
        let err = adapter.commit_or_revoke_frame(&mut frame, true, 850_000).unwrap_err();
        assert_eq!(err, TeeError::AuthorityRevoked);
        assert_eq!(adapter.rewind_count, 1);
        assert_eq!(frame.status_control & 0b11, AuthorityState::Revoke as u8);
        assert_ne!(frame.status_control & BIT_869_REWIND_MASK, 0);
        assert_eq!(frame.status_control & BIT_871_TRIPWIRE_MASK, 0);

        let mut moved = sample_frame();
        moved.data_movement = 8;
        let err = adapter.commit_or_revoke_frame(&mut moved, false, 850_000).unwrap_err();
        assert_eq!(err, TeeError::ZeroCopyViolation);
        assert_ne!(moved.status_control & BIT_871_TRIPWIRE_MASK, 0);
    }

    #[test]
    fn radio_and_clock_faults_are_visible() {
        let mut adapter = adapter();
        adapter.radio_physically_absent = false;
        let mut frame = sample_frame();
        let err = adapter.commit_or_revoke_frame(&mut frame, false, 850_000).unwrap_err();
        assert_eq!(err, TeeError::RadioHardwareDetected);
        assert_eq!(adapter.read_chronometric_ns(2_000), Err(TeeError::ChronometricGlitchDetected));
    }

    /// A plant TEE that is not one of the named substrates.
    struct PlantTee {
        radio_absent: bool,
        rewinds: u64,
    }

    impl PacoTeeAdapter for PlantTee {
        fn attest_substrate(&self) -> Result<SubstrateAttestation, TeeError> {
            Ok(SubstrateAttestation {
                substrate: TeeSubstrate::QemuRiscVWitness,
                hardware_root_enforced: false,
                puf_identity_sha256: [0x42; 32],
                radio_physically_absent: self.radio_absent,
                monotonic_ns: 10,
                puf_is_hardware_measured: false,
            })
        }

        unsafe fn map_read_only_capability<'a>(
            &self,
            cap: ReadOnlyPageCap<'a>,
        ) -> Result<&'a [u8], TeeError> {
            Ok(unsafe { cap.as_read_only_slice() })
        }

        fn read_chronometric_ns(&self, last_ns: u64) -> Result<u64, TeeError> {
            if 10 < last_ns {
                return Err(TeeError::ChronometricGlitchDetected);
            }
            Ok(10)
        }

        fn trigger_monotonic_rewind(&mut self, _seq: u64) -> Result<(), TeeError> {
            self.rewinds = self.rewinds.saturating_add(1);
            Ok(())
        }
    }

    #[test]
    fn a_foreign_tee_mounts_without_paco_choosing_silicon() {
        let mut mounted = IndustrialMount::attach(PlantTee {
            radio_absent: true,
            rewinds: 0,
        });
        let mut frame = sample_frame();
        assert_eq!(
            mounted.commit(&mut frame, false).unwrap(),
            AuthorityState::Proceed
        );
        assert!(!mounted.adapter().attest_substrate().unwrap().hardware_root_enforced);

        let err = mounted.commit(&mut frame, true).unwrap_err();
        assert_eq!(err, TeeError::AuthorityRevoked);
        assert_eq!(mounted.adapter().rewinds, 1);
    }

    #[test]
    fn a_software_witness_does_not_claim_a_hardware_root() {
        let mut witness = adapter();
        witness.substrate = TeeSubstrate::SeL4RiscV;
        let att = witness.attest_substrate().unwrap();
        assert!(!att.hardware_root_enforced);
        assert!(!att.puf_is_hardware_measured);
        witness.substrate = TeeSubstrate::IntelTdx;
        assert!(!witness.attest_substrate().unwrap().hardware_root_enforced);
        witness.substrate = TeeSubstrate::AmdSevSnp;
        assert!(!witness.attest_substrate().unwrap().hardware_root_enforced);
    }
}
