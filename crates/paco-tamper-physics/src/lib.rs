//! Tamper sensors with an explicit truth-mode tag.
//! Stage 0/1 photon entropy here is modelled. It is not a hardware PUF reading.
#![no_std]

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AcquisitionClass {
    Modelled,
    Simulated,
    HardwareMeasured,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ModelledPhotonEntropy {
    state: u64,
    pub class: AcquisitionClass,
}

impl ModelledPhotonEntropy {
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed | 1,
            class: AcquisitionClass::Modelled,
        }
    }

    /// xorshift64*. Deterministic, tagged `Modelled`, never a shot-noise claim.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Glitch;

/// Monotonic nanosecond check. A backwards step is a chronometric fault.
pub fn chronometric_step(prev_ns: u64, now_ns: u64) -> Result<u64, Glitch> {
    if now_ns < prev_ns {
        Err(Glitch)
    } else {
        Ok(now_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_is_deterministic_and_tagged_modelled() {
        let mut a = ModelledPhotonEntropy::new(0x5041434F);
        let mut b = ModelledPhotonEntropy::new(0x5041434F);
        assert_eq!(a.class, AcquisitionClass::Modelled);
        assert_ne!(a.class, AcquisitionClass::HardwareMeasured);
        let x = a.next_u64();
        assert_eq!(x, b.next_u64());
        assert_ne!(x, a.next_u64());
    }

    #[test]
    fn clock_must_not_step_backwards() {
        assert_eq!(chronometric_step(10, 10), Ok(10));
        assert_eq!(chronometric_step(10, 11), Ok(11));
        assert_eq!(chronometric_step(10, 9), Err(Glitch));
    }
}
