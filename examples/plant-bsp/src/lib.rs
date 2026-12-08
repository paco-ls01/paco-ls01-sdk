//! Board support for a plant. The core crates stay free of register addresses.
//!
//! Nothing in this file is a boot image. `HostWitness` is what you run on a
//! laptop. `PlantBoard` is the live seam: you pass the functions that talk to
//! your chip. This crate does not set `hardware_root_enforced`.
#![no_std]

use paco_tee_adapter::{
    IndustrialMount, PacoTeeAdapter, ReadOnlyPageCap, SubstrateAttestation, TeeError, TeeSubstrate,
};

/// `microkit/paco.system` sizes `flight_recorder_ring` at `0x3200000`.
pub const MICROKIT_RING_BYTES: usize = 0x0320_0000;

const _: () = {
    assert!(paco_frame_109::FRAME_BYTES == 109);
    assert!(paco_frame_109::FRAME_BYTES * 8 == 872);
    assert!(MICROKIT_RING_BYTES == paco_flight_recorder::FLIGHT_RECORDER_MAX_BYTES);
    assert!(paco_flight_recorder::SEALED_EPOCH_BYTES == 128_736);
    assert!(paco_flight_recorder::MAX_PQC_EPOCHS == 407);
    assert!(paco_flight_recorder::PQC_USED_BYTES == 52_395_552);
    assert!(paco_flight_recorder::PQC_HEADROOM_BYTES == 33_248);
};

/// Laptop path. The hardware flags stay false. There is no PUF here.
#[derive(Clone, Debug)]
pub struct HostWitness {
    pub clock_ns: u64,
    pub rewinds: u64,
}

impl HostWitness {
    pub const fn new(clock_ns: u64) -> Self {
        Self { clock_ns, rewinds: 0 }
    }
}

impl PacoTeeAdapter for HostWitness {
    fn attest_substrate(&self) -> Result<SubstrateAttestation, TeeError> {
        Ok(SubstrateAttestation {
            substrate: TeeSubstrate::QemuRiscVWitness,
            hardware_root_enforced: false,
            puf_identity_sha256: [0u8; 32],
            radio_physically_absent: true,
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
        self.rewinds = self.rewinds.saturating_add(1);
        Ok(())
    }
}

/// Functions the plant supplies. Addresses stay in the plant's own code.
pub struct PlantHooks {
    pub attest: fn() -> Result<SubstrateAttestation, TeeError>,
    pub read_ns: fn(last_ns: u64) -> Result<u64, TeeError>,
    pub rewind: fn(seq: u64) -> Result<(), TeeError>,
}

pub struct PlantBoard {
    hooks: PlantHooks,
}

impl PlantBoard {
    pub const fn new(hooks: PlantHooks) -> Self {
        Self { hooks }
    }
}

impl PacoTeeAdapter for PlantBoard {
    fn attest_substrate(&self) -> Result<SubstrateAttestation, TeeError> {
        (self.hooks.attest)()
    }

    unsafe fn map_read_only_capability<'a>(
        &self,
        cap: ReadOnlyPageCap<'a>,
    ) -> Result<&'a [u8], TeeError> {
        Ok(unsafe { cap.as_read_only_slice() })
    }

    fn read_chronometric_ns(&self, last_ns: u64) -> Result<u64, TeeError> {
        (self.hooks.read_ns)(last_ns)
    }

    fn trigger_monotonic_rewind(&mut self, seq: u64) -> Result<(), TeeError> {
        (self.hooks.rewind)(seq)
    }
}

/// The object a control loop holds on the laptop path.
pub fn host_mount(clock_ns: u64) -> IndustrialMount<HostWitness> {
    IndustrialMount::attach(HostWitness::new(clock_ns))
}

#[cfg(test)]
mod tests {
    use super::*;
    use paco_frame_109::{AuthorityState, PacoFrame109, BIT_867_NO_RADIO_MASK};

    fn frame() -> PacoFrame109 {
        PacoFrame109 {
            domain: 0x01,
            seq: 1,
            timestamp_ns: 50,
            centroid: [0.0, 0.0, 0.0],
            energy_joules: 0.0,
            coherence: 1.0,
            peak_jerk: 1.0,
            thermal_ppm: 1,
            data_movement: 0,
            interp_commit: [0; 16],
            permit_commit: [0; 16],
            frame_binding: [0; 11],
            status_control: (AuthorityState::Proceed as u8) | BIT_867_NO_RADIO_MASK,
        }
    }

    #[test]
    fn host_witness_runs_and_does_not_claim_silicon() {
        let mut mount = host_mount(1_000);
        let att = mount.adapter().attest_substrate().unwrap();
        assert!(!att.hardware_root_enforced);
        assert!(!att.puf_is_hardware_measured);
        let mut sample = frame();
        assert_eq!(mount.commit(&mut sample, false).unwrap(), AuthorityState::Proceed);
        assert_eq!(sample.encode().len(), 109);
    }

    #[test]
    fn a_copied_byte_is_refused() {
        let mut mount = host_mount(1_000);
        let mut sample = frame();
        sample.data_movement = 1;
        assert_eq!(mount.commit(&mut sample, false), Err(TeeError::ZeroCopyViolation));
    }

    #[test]
    fn a_plant_claim_is_passed_through_and_not_checked_here() {
        fn attest() -> Result<SubstrateAttestation, TeeError> {
            Ok(SubstrateAttestation {
                substrate: TeeSubstrate::SeL4RiscV,
                hardware_root_enforced: true,
                puf_identity_sha256: [1u8; 32],
                radio_physically_absent: true,
                monotonic_ns: 9,
                puf_is_hardware_measured: true,
            })
        }
        fn read_ns(last: u64) -> Result<u64, TeeError> {
            if 9 < last {
                return Err(TeeError::ChronometricGlitchDetected);
            }
            Ok(9)
        }
        fn rewind(_: u64) -> Result<(), TeeError> {
            Ok(())
        }
        let board = PlantBoard::new(PlantHooks { attest, read_ns, rewind });
        let att = board.attest_substrate().unwrap();
        assert!(att.hardware_root_enforced);
        assert_eq!(att.substrate, TeeSubstrate::SeL4RiscV);
    }
}
