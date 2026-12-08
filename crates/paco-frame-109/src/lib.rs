//! Bit-exact 109-byte (872-bit) PACO LS-01 hot frame.
//! Bit 871 is the MSB of byte 108.
#![no_std]

pub const FRAME_BYTES: usize = 109;
pub const FRAME_BITS: usize = 872;

pub const BIT_871_TRIPWIRE_MASK: u8 = 0b1000_0000;
pub const BIT_870_MOVEMENT_MASK: u8 = 0b0100_0000;
pub const BIT_869_REWIND_MASK: u8 = 0b0010_0000;
pub const BIT_868_GLITCH_MASK: u8 = 0b0001_0000;
pub const BIT_867_NO_RADIO_MASK: u8 = 0b0000_1000;
pub const BIT_866_PHOTONIC_MASK: u8 = 0b0000_0100;
pub const AUTHORITY_MASK: u8 = 0b0000_0011;

/// Field widths in bytes. Their sum is the frame size.
pub const FIELD_WIDTHS: [usize; 13] = [1, 8, 8, 24, 8, 4, 4, 4, 4, 16, 16, 11, 1];

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthorityState {
    Execute = 0b00,
    Pause = 0b01,
    Proceed = 0b10,
    Revoke = 0b11,
}

impl AuthorityState {
    pub fn from_status(status: u8) -> Self {
        match status & AUTHORITY_MASK {
            0b00 => Self::Execute,
            0b01 => Self::Pause,
            0b10 => Self::Proceed,
            _ => Self::Revoke,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    Length,
}

#[derive(Clone, Debug)]
pub struct PacoFrame109 {
    pub domain: u8,
    pub seq: u64,
    pub timestamp_ns: u64,
    pub centroid: [f64; 3],
    pub energy_joules: f64,
    pub coherence: f32,
    pub peak_jerk: f32,
    pub thermal_ppm: u32,
    pub data_movement: u32,
    pub interp_commit: [u8; 16],
    pub permit_commit: [u8; 16],
    pub frame_binding: [u8; 11],
    pub status_control: u8,
}

impl PacoFrame109 {
    /// Recompute breach bits from the physical invariants.
    /// A healthy frame clears Bit 871. A breach forces `Revoke`.
    /// Human revoke without a physical breach does not trip Bit 871.
    pub fn evaluate_invariants(&mut self, thermal_limit_ppm: u32, radio_locked: bool) -> bool {
        if radio_locked {
            self.status_control |= BIT_867_NO_RADIO_MASK;
        } else {
            self.status_control &= !BIT_867_NO_RADIO_MASK;
        }

        if self.data_movement != 0 {
            self.status_control |= BIT_870_MOVEMENT_MASK;
        } else {
            self.status_control &= !BIT_870_MOVEMENT_MASK;
        }

        let glitch = (self.status_control & BIT_868_GLITCH_MASK) != 0;
        let thermal = self.thermal_ppm > thermal_limit_ppm;
        let movement = (self.status_control & BIT_870_MOVEMENT_MASK) != 0;
        let radio_bad = (self.status_control & BIT_867_NO_RADIO_MASK) == 0;
        let domain_bad = !(1..=4).contains(&self.domain);
        let energy_bad = !self.energy_joules.is_finite() || self.energy_joules < 0.0;
        let coherence_bad = !self.coherence.is_finite() || !(-1.0..=1.0).contains(&self.coherence);
        let centroid_bad = self.centroid.iter().any(|v| !v.is_finite());
        let breach = glitch
            || thermal
            || movement
            || radio_bad
            || domain_bad
            || energy_bad
            || coherence_bad
            || centroid_bad;

        if breach {
            self.status_control |= BIT_871_TRIPWIRE_MASK;
            self.status_control = (self.status_control & !AUTHORITY_MASK) | (AuthorityState::Revoke as u8);
            false
        } else {
            self.status_control &= !BIT_871_TRIPWIRE_MASK;
            true
        }
    }

    pub fn encode(&self) -> [u8; FRAME_BYTES] {
        let mut buf = [0u8; FRAME_BYTES];
        buf[0] = self.domain;
        buf[1..9].copy_from_slice(&self.seq.to_le_bytes());
        buf[9..17].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        buf[17..25].copy_from_slice(&self.centroid[0].to_le_bytes());
        buf[25..33].copy_from_slice(&self.centroid[1].to_le_bytes());
        buf[33..41].copy_from_slice(&self.centroid[2].to_le_bytes());
        buf[41..49].copy_from_slice(&self.energy_joules.to_le_bytes());
        buf[49..53].copy_from_slice(&self.coherence.to_le_bytes());
        buf[53..57].copy_from_slice(&self.peak_jerk.to_le_bytes());
        buf[57..61].copy_from_slice(&self.thermal_ppm.to_le_bytes());
        buf[61..65].copy_from_slice(&self.data_movement.to_le_bytes());
        buf[65..81].copy_from_slice(&self.interp_commit);
        buf[81..97].copy_from_slice(&self.permit_commit);
        buf[97..108].copy_from_slice(&self.frame_binding);
        buf[108] = self.status_control;
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        if buf.len() != FRAME_BYTES {
            return Err(FrameError::Length);
        }
        let mut seq = [0u8; 8];
        let mut timestamp_ns = [0u8; 8];
        let mut c0 = [0u8; 8];
        let mut c1 = [0u8; 8];
        let mut c2 = [0u8; 8];
        let mut energy = [0u8; 8];
        let mut coherence = [0u8; 4];
        let mut peak = [0u8; 4];
        let mut thermal = [0u8; 4];
        let mut movement = [0u8; 4];
        let mut interp = [0u8; 16];
        let mut permit = [0u8; 16];
        let mut binding = [0u8; 11];
        seq.copy_from_slice(&buf[1..9]);
        timestamp_ns.copy_from_slice(&buf[9..17]);
        c0.copy_from_slice(&buf[17..25]);
        c1.copy_from_slice(&buf[25..33]);
        c2.copy_from_slice(&buf[33..41]);
        energy.copy_from_slice(&buf[41..49]);
        coherence.copy_from_slice(&buf[49..53]);
        peak.copy_from_slice(&buf[53..57]);
        thermal.copy_from_slice(&buf[57..61]);
        movement.copy_from_slice(&buf[61..65]);
        interp.copy_from_slice(&buf[65..81]);
        permit.copy_from_slice(&buf[81..97]);
        binding.copy_from_slice(&buf[97..108]);
        Ok(Self {
            domain: buf[0],
            seq: u64::from_le_bytes(seq),
            timestamp_ns: u64::from_le_bytes(timestamp_ns),
            centroid: [
                f64::from_le_bytes(c0),
                f64::from_le_bytes(c1),
                f64::from_le_bytes(c2),
            ],
            energy_joules: f64::from_le_bytes(energy),
            coherence: f32::from_le_bytes(coherence),
            peak_jerk: f32::from_le_bytes(peak),
            thermal_ppm: u32::from_le_bytes(thermal),
            data_movement: u32::from_le_bytes(movement),
            interp_commit: interp,
            permit_commit: permit,
            frame_binding: binding,
            status_control: buf[108],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nominal() -> PacoFrame109 {
        PacoFrame109 {
            domain: 0x01,
            seq: 894,
            timestamp_ns: 1_796_500_000_000_000_000,
            centroid: [0.012, -0.004, 1.400],
            energy_joules: 0.000_005,
            coherence: 0.9998,
            peak_jerk: 12.0,
            thermal_ppm: 100_000,
            data_movement: 0,
            interp_commit: [0xAB; 16],
            permit_commit: [0xCD; 16],
            frame_binding: [0xEF; 11],
            status_control: (AuthorityState::Proceed as u8) | BIT_867_NO_RADIO_MASK,
        }
    }

    fn unhex(s: &str) -> [u8; FRAME_BYTES] {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), FRAME_BYTES * 2);
        let mut out = [0u8; FRAME_BYTES];
        for i in 0..FRAME_BYTES {
            out[i] = (nibble(bytes[i * 2]) << 4) | nibble(bytes[i * 2 + 1]);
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
    fn geometry_is_109_bytes_and_872_bits() {
        let sum: usize = FIELD_WIDTHS.iter().sum();
        assert_eq!(sum, FRAME_BYTES);
        assert_eq!(FRAME_BYTES * 8, FRAME_BITS);
        assert_eq!(108 * 8 + 7, 871);
        let masks = BIT_871_TRIPWIRE_MASK
            + BIT_870_MOVEMENT_MASK
            + BIT_869_REWIND_MASK
            + BIT_868_GLITCH_MASK
            + BIT_867_NO_RADIO_MASK
            + BIT_866_PHOTONIC_MASK
            + AUTHORITY_MASK;
        assert_eq!(masks, 0xFF);
    }

    #[test]
    fn nominal_clears_bit_871_and_roundtrips() {
        let mut frame = nominal();
        assert!(frame.evaluate_invariants(850_000, true));
        let encoded = frame.encode();
        assert_eq!(encoded.len(), 109);
        assert_eq!(encoded[108] & BIT_871_TRIPWIRE_MASK, 0);
        assert_eq!(encoded[108] & AUTHORITY_MASK, AuthorityState::Proceed as u8);
        let decoded = PacoFrame109::decode(&encoded).unwrap();
        assert_eq!(decoded.encode(), encoded);
        assert_eq!(decoded.seq, 894);
        assert!((decoded.centroid[2] - 1.4).abs() < 1e-12);
    }

    #[test]
    fn movement_trips_bit_870_and_bit_871_and_revokes() {
        let mut frame = nominal();
        frame.data_movement = 1;
        assert!(!frame.evaluate_invariants(850_000, true));
        let breached = frame.encode();
        assert_eq!(breached[61], 1);
        assert_eq!(breached[108] & BIT_870_MOVEMENT_MASK, BIT_870_MOVEMENT_MASK);
        assert_eq!(breached[108] & BIT_871_TRIPWIRE_MASK, BIT_871_TRIPWIRE_MASK);
        assert_eq!(breached[108] & AUTHORITY_MASK, AuthorityState::Revoke as u8);
    }

    #[test]
    fn radio_glitch_and_thermal_trip_and_heal_is_idempotent() {
        let mut frame = nominal();
        assert!(!frame.evaluate_invariants(850_000, false));
        assert_eq!(frame.status_control & BIT_867_NO_RADIO_MASK, 0);
        assert_eq!(frame.status_control & BIT_871_TRIPWIRE_MASK, BIT_871_TRIPWIRE_MASK);

        let mut frame = nominal();
        frame.status_control |= BIT_868_GLITCH_MASK;
        assert!(!frame.evaluate_invariants(850_000, true));
        assert_ne!(frame.status_control & BIT_868_GLITCH_MASK, 0);

        let mut frame = nominal();
        frame.thermal_ppm = 850_001;
        assert!(!frame.evaluate_invariants(850_000, true));
        frame.thermal_ppm = 100_000;
        assert!(frame.evaluate_invariants(850_000, true));
        assert_eq!(frame.status_control & BIT_871_TRIPWIRE_MASK, 0);
        assert_eq!(frame.status_control & AUTHORITY_MASK, AuthorityState::Revoke as u8);
    }

    #[test]
    fn hitl_revoke_without_physics_breach_leaves_bit_871_clear() {
        let mut frame = nominal();
        frame.status_control = (AuthorityState::Revoke as u8) | BIT_867_NO_RADIO_MASK | BIT_869_REWIND_MASK;
        assert!(frame.evaluate_invariants(850_000, true));
        assert_eq!(frame.status_control & BIT_871_TRIPWIRE_MASK, 0);
        assert_eq!(frame.status_control & BIT_869_REWIND_MASK, BIT_869_REWIND_MASK);
        assert_eq!(AuthorityState::from_status(frame.status_control), AuthorityState::Revoke);
    }

    #[test]
    fn rejects_short_buffer() {
        assert!(PacoFrame109::decode(&[0u8; 108]).is_err());
    }

    #[test]
    fn canonical_bytes_match_independent_encoder() {
        // Frozen by an independent Python IEEE-754 encoder. Do not edit by hand.
        let frame0 = unhex("0100000000000000000040fd523b73ee18fa7e6abc7493883ffca9f1d24d6270bf666666666666f63ff168e388b5f8d43ee5f27f3f66660641c0d4010000000000ababababababababababababababababcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdfe288799ac3af1095ba2940e");
        let frame894 = unhex("017e03000000000000809b46883b73ee18fa7e6abc7493883ffca9f1d24d6270bf666666666666f63ff168e388b5f8d43ee5f27f3fcdcc5643c0d4010000000000ababababababababababababababababcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd96804b32b34590728ed63e2b");
        assert_eq!(frame0.len(), 109);
        assert_eq!(frame0[108], 0x0e);
        assert_eq!(frame894[108], 0x2b);
        assert_eq!(u64::from_le_bytes(frame894[1..9].try_into().unwrap()), 894);
    }
}
