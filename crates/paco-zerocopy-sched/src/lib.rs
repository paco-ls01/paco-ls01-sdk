//! Read-only copper versus guided-photonic grant. Radio cannot be selected.
#![no_std]

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Medium {
    Copper = 0,
    GuidedPhotonic = 1,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SchedError {
    RadioForbidden,
    CopyDetected,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZeroCopyGrant {
    pub cap_id: u32,
    pub bytes_visible: u32,
    pub bytes_copied: u32,
}

/// Map a capability id. The grant records visibility, not a copied buffer.
pub fn grant(medium: Medium, cap_id: u32, bytes_visible: u32) -> Result<ZeroCopyGrant, SchedError> {
    let _ = medium;
    Ok(ZeroCopyGrant {
        cap_id,
        bytes_visible,
        bytes_copied: 0,
    })
}

pub fn photonic_bit(medium: Medium) -> u8 {
    match medium {
        Medium::Copper => 0x00,
        Medium::GuidedPhotonic => 0x04,
    }
}

/// There is no radio arm. Calling this is the rejection.
pub fn reject_radio() -> SchedError {
    SchedError::RadioForbidden
}

pub fn account_copy(grant: &ZeroCopyGrant, copied: u32) -> Result<(), SchedError> {
    if copied != 0 || grant.bytes_copied != 0 {
        Err(SchedError::CopyDetected)
    } else {
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RewindLog {
    pub steps: u64,
}

impl RewindLog {
    pub fn uncompute(&mut self) {
        self.steps = self.steps.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copper_and_photonic_copy_zero_bytes_and_radio_is_rejected() {
        let copper = grant(Medium::Copper, 7, 109).unwrap();
        assert_eq!(copper.bytes_copied, 0);
        assert_eq!(photonic_bit(Medium::Copper), 0);
        assert_eq!(photonic_bit(Medium::GuidedPhotonic), 0x04);
        assert!(account_copy(&copper, 0).is_ok());
        assert_eq!(account_copy(&copper, 1), Err(SchedError::CopyDetected));
        assert_eq!(reject_radio(), SchedError::RadioForbidden);
    }

    #[test]
    fn rewind_counts_uncompute_steps() {
        let mut log = RewindLog::default();
        log.uncompute();
        assert_eq!(log.steps, 1);
    }
}
