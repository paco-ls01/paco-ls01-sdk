//! Three boards, one rule, no change to the frame.
//!
//! A single physics trip can be outvoted. A human stop cannot.
//! This is a pure function over three status bytes. It is not a photonic
//! voter, and it does not move a byte inside the 109-byte frame.
#![no_std]

use paco_frame_109::{
    AuthorityState, AUTHORITY_MASK, BIT_869_REWIND_MASK, BIT_871_TRIPWIRE_MASK, FIELD_WIDTHS,
    FRAME_BYTES,
};
use paco_nexus::external_anchor;
use sha2::{Digest, Sha256};

pub const PREIMAGE_BYTES: usize = 58;
pub const ATTESTED_PREIMAGE_BYTES: usize = 90;
pub const SLH_DSA_SIG_BYTES: usize = 17_088;
pub const CHAPTER_SEAL_BYTES: usize = PREIMAGE_BYTES + SLH_DSA_SIG_BYTES;
pub const ATTESTED_SEAL_BYTES: usize = ATTESTED_PREIMAGE_BYTES + SLH_DSA_SIG_BYTES;
pub const THREE_SEAL_COPIES: usize = 3 * CHAPTER_SEAL_BYTES;
pub const FOUR_SEAL_COPIES: usize = 4 * CHAPTER_SEAL_BYTES;
pub const QUORUM_AGGREGATE_BYTES: usize = 64;
pub const QUORUM_INTENT_BYTES: usize = 32;
pub const QUORUM_CLEARTEXT_BYTES: usize = QUORUM_AGGREGATE_BYTES + QUORUM_INTENT_BYTES;

const _: () = {
    assert!(FRAME_BYTES == 109);
    assert!(FIELD_WIDTHS[0] + FIELD_WIDTHS[1] + FIELD_WIDTHS[2] + FIELD_WIDTHS[3]
        + FIELD_WIDTHS[4] + FIELD_WIDTHS[5] + FIELD_WIDTHS[6] + FIELD_WIDTHS[7]
        + FIELD_WIDTHS[8] + FIELD_WIDTHS[9] + FIELD_WIDTHS[10]
        == 97);
    assert!(FIELD_WIDTHS[11] == 11);
    assert!(FIELD_WIDTHS[12] == 1);
    // 64 + 32 is 96, which is less than 97, and still unusable: those 97
    // bytes are already the frame prefix.
    assert!(QUORUM_CLEARTEXT_BYTES == 96);
    assert!(QUORUM_CLEARTEXT_BYTES < 97);
    assert!(CHAPTER_SEAL_BYTES == 17_146);
    assert!(ATTESTED_SEAL_BYTES == 17_178);
    assert!(THREE_SEAL_COPIES == 51_438);
    assert!(FOUR_SEAL_COPIES == 68_584);
    assert!(tolerated_faults(4) == 1);
    assert!(tolerated_faults(3) == 0);
    assert!(tolerated_faults(1) == 0);
    assert!(crash_faults(3) == 1);
    assert!(crash_faults(2) == 0);
    assert!(crash_faults(1) == 0);
    assert!(3 < 3 * 1 + 1);
    assert!(4 == 3 * 1 + 1);
};

/// Largest `f` such that `n >= 3f + 1`. This is a bound, not a protocol.
pub const fn tolerated_faults(n: usize) -> usize {
    n.saturating_sub(1) / 3
}

/// Largest number of silent or tripped boards a majority can cover.
/// This is not the Byzantine bound.
pub const fn crash_faults(n: usize) -> usize {
    n.saturating_sub(1) / 2
}

/// Who must agree before an act. Neither value is stored in the frame.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ControlMode {
    /// A healthy 2-of-3 may proceed with no person on that act.
    Autonomous = 0,
    /// The machine waits in pause until a person arms the act.
    Human = 1,
}

/// A physical stop for one chapter. There is no release.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChapterStop {
    latched: bool,
}

impl ChapterStop {
    pub const fn open() -> Self {
        Self { latched: false }
    }

    pub fn press(&mut self) {
        self.latched = true;
    }

    pub const fn latched(self) -> bool {
        self.latched
    }
}

/// Three seats. A seat that is marked out stays out for the chapter.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ChapterBoards {
    out: [bool; 3],
}

impl ChapterBoards {
    pub const fn seated() -> Self {
        Self { out: [false; 3] }
    }

    pub fn evict(&mut self, index: usize) {
        if index < 3 {
            self.out[index] = true;
        }
    }

    /// A tripwire marks that seat out. A later proceed on the same seat does not undo it.
    pub fn note_tripwires(&mut self, status: [u8; 3]) {
        let mut index = 0;
        while index < 3 {
            if status[index] & BIT_871_TRIPWIRE_MASK != 0 {
                self.out[index] = true;
            }
            index += 1;
        }
    }

    pub const fn alive(self) -> usize {
        let mut count = 0;
        let mut index = 0;
        while index < 3 {
            if !self.out[index] {
                count += 1;
            }
            index += 1;
        }
        count
    }
}

/// Two of three may proceed. One human stop revokes the vote.
/// The returned byte carries only authority, bit 869, and bit 871.
pub fn vote_2_of_3(status: [u8; 3]) -> u8 {
    let human = status.iter().any(|s| s & BIT_869_REWIND_MASK != 0);
    let physics = status.iter().any(|s| s & BIT_871_TRIPWIRE_MASK != 0);
    if human {
        let mut out = (AuthorityState::Revoke as u8) | BIT_869_REWIND_MASK;
        if physics {
            out |= BIT_871_TRIPWIRE_MASK;
        }
        return out;
    }
    let permits = status
        .iter()
        .filter(|s| {
            (*s & AUTHORITY_MASK) == AuthorityState::Proceed as u8 && (*s & BIT_871_TRIPWIRE_MASK) == 0
        })
        .count();
    if permits >= 2 {
        AuthorityState::Proceed as u8
    } else {
        (AuthorityState::Revoke as u8) | BIT_871_TRIPWIRE_MASK
    }
}

/// Autonomous or armed-human. A latched physical stop wins in both modes.
/// The returned byte is a command. It is not written back into a frame.
pub fn govern(mode: ControlMode, stop_latched: bool, armed: bool, status: [u8; 3]) -> u8 {
    if stop_latched {
        let mut out = (AuthorityState::Revoke as u8) | BIT_869_REWIND_MASK;
        if status.iter().any(|s| s & BIT_871_TRIPWIRE_MASK != 0) {
            out |= BIT_871_TRIPWIRE_MASK;
        }
        return out;
    }
    let voted = vote_2_of_3(status);
    let proceeding = (voted & AUTHORITY_MASK) == (AuthorityState::Proceed as u8);
    if mode == ControlMode::Human && proceeding && !armed {
        AuthorityState::Pause as u8
    } else {
        voted
    }
}

/// Three seated boards use [`govern`]. Two left hold. One left fails closed.
/// A human stop on any seat, including an evicted one, still halts.
pub fn recover(
    mode: ControlMode,
    stop_latched: bool,
    armed: bool,
    boards: ChapterBoards,
    status: [u8; 3],
) -> u8 {
    let human = stop_latched || status.iter().any(|byte| byte & BIT_869_REWIND_MASK != 0);
    if human {
        let mut out = (AuthorityState::Revoke as u8) | BIT_869_REWIND_MASK;
        if status.iter().any(|byte| byte & BIT_871_TRIPWIRE_MASK != 0) {
            out |= BIT_871_TRIPWIRE_MASK;
        }
        return out;
    }
    if boards.alive() == 3 {
        return govern(mode, false, armed, status);
    }
    if boards.alive() == 2 {
        let mut agreed = 0;
        let mut index = 0;
        while index < 3 {
            if !boards.out[index] {
                let byte = status[index];
                let healthy = (byte & AUTHORITY_MASK) == (AuthorityState::Proceed as u8)
                    && (byte & BIT_871_TRIPWIRE_MASK) == 0;
                if healthy {
                    agreed += 1;
                }
            }
            index += 1;
        }
        if agreed == 2 {
            return AuthorityState::Pause as u8;
        }
        return (AuthorityState::Revoke as u8) | BIT_871_TRIPWIRE_MASK;
    }
    (AuthorityState::Revoke as u8) | BIT_871_TRIPWIRE_MASK
}

/// Hash a 64-byte aggregate and a 32-byte intent, then anchor that digest
/// outside the frame. This does not check a threshold signature.
pub fn anchor_external_quorum(aggregate: &[u8; 64], intent: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"PACO-LATTICE-QUORUM-V1");
    hasher.update(aggregate);
    hasher.update(intent);
    let blob: [u8; 32] = hasher.finalize().into();
    external_anchor(&blob, QUORUM_CLEARTEXT_BYTES as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use paco_frame_109::PacoFrame109;

    const PROCEED: u8 = (AuthorityState::Proceed as u8) | 0x08;
    const TRIP: u8 = (AuthorityState::Revoke as u8) | 0x80;
    const STOP: u8 = (AuthorityState::Revoke as u8) | 0x20 | 0x08;

    #[test]
    fn one_physics_fault_is_outvoted_and_one_human_stop_is_not() {
        assert_eq!(vote_2_of_3([PROCEED, PROCEED, PROCEED]) & 0x03, 0x02);
        assert_eq!(vote_2_of_3([PROCEED, PROCEED, PROCEED]) & 0x80, 0);
        assert_eq!(vote_2_of_3([PROCEED, PROCEED, TRIP]) & 0x03, 0x02);
        assert_eq!(vote_2_of_3([PROCEED, TRIP, TRIP]) & 0xa0, 0x80);
        assert_eq!(vote_2_of_3([STOP, PROCEED, PROCEED]) & 0xa3, 0x23);
        assert_eq!(vote_2_of_3([STOP | 0x80, PROCEED, PROCEED]) & 0xa3, 0xa3);
        assert_eq!(vote_2_of_3([0, 1, PROCEED]) & 0xa3, 0x83);
    }

    #[test]
    fn autonomous_may_act_and_a_person_may_take_the_same_machine() {
        let three = [PROCEED, PROCEED, PROCEED];
        assert_eq!(govern(ControlMode::Autonomous, false, false, three) & 0x03, 0x02);
        assert_eq!(govern(ControlMode::Human, false, false, three), 0x01);
        assert_eq!(govern(ControlMode::Human, false, true, three) & 0x03, 0x02);
    }

    #[test]
    fn a_physical_stop_latches_for_the_chapter_in_either_mode() {
        let mut stop = ChapterStop::open();
        let three = [PROCEED, PROCEED, PROCEED];
        stop.press();
        assert!(stop.latched());
        assert_eq!(govern(ControlMode::Autonomous, stop.latched(), false, three), 0x23);
        assert_eq!(govern(ControlMode::Human, stop.latched(), true, three), 0x23);
        assert_eq!(govern(ControlMode::Autonomous, true, false, [PROCEED, PROCEED, TRIP]), 0xa3);
        assert_eq!(govern(ControlMode::Human, false, false, [TRIP, TRIP, PROCEED]) & 0x83, 0x83);
    }

    #[test]
    fn three_boards_cover_one_crash_and_no_liar() {
        assert_eq!(crash_faults(3), 1);
        assert_eq!(tolerated_faults(3), 0);
        assert_eq!(crash_faults(2), 0);
        assert!(3 < 3 * 1 + 1);
    }

    #[test]
    fn one_board_out_holds_and_does_not_come_back() {
        let proceed = [PROCEED, PROCEED, PROCEED];
        let tripped = [PROCEED, PROCEED, TRIP];
        assert_eq!(
            recover(ControlMode::Autonomous, false, false, ChapterBoards::seated(), tripped) & 0x03,
            0x02
        );
        let mut boards = ChapterBoards::seated();
        boards.note_tripwires(tripped);
        assert_eq!(boards.alive(), 2);
        assert_eq!(recover(ControlMode::Autonomous, false, false, boards, tripped), 0x01);
        assert_eq!(recover(ControlMode::Human, false, true, boards, proceed), 0x01);
        let mut later = tripped;
        later[2] = PROCEED;
        assert_eq!(boards.alive(), 2);
        assert_eq!(recover(ControlMode::Autonomous, false, false, boards, later), 0x01);
    }

    #[test]
    fn two_boards_out_fail_closed_and_an_evicted_stop_still_halts() {
        let mut boards = ChapterBoards::seated();
        boards.note_tripwires([TRIP, TRIP, PROCEED]);
        assert_eq!(boards.alive(), 1);
        assert_eq!(
            recover(ControlMode::Autonomous, false, false, boards, [TRIP, TRIP, PROCEED]),
            0x83
        );
        boards.evict(2);
        assert_eq!(recover(ControlMode::Autonomous, false, true, boards, [PROCEED, PROCEED, 0x23]), 0x23);
    }

    #[test]
    fn the_vote_does_not_rewrite_a_frame() {
        let frame = PacoFrame109 {
            domain: 1,
            seq: 7,
            timestamp_ns: 9,
            centroid: [0.0, 0.0, 1.0],
            energy_joules: 0.0,
            coherence: 1.0,
            peak_jerk: 1.0,
            thermal_ppm: 1,
            data_movement: 0,
            interp_commit: [0x11; 16],
            permit_commit: [0x22; 16],
            frame_binding: [0x33; 11],
            status_control: PROCEED,
        };
        let before = frame.encode();
        let _ = vote_2_of_3([before[108], before[108], TRIP]);
        let _ = anchor_external_quorum(&[0xAB; 64], &[0xCD; 32]);
        assert_eq!(frame.encode(), before);
        assert_eq!(before.len(), 109);
    }

    #[test]
    fn four_plants_tolerate_one_fault_and_three_do_not() {
        assert_eq!(tolerated_faults(4), 1);
        assert_eq!(tolerated_faults(3), 0);
        assert_eq!(3 * 1 + 1, 4);
    }

    #[test]
    fn a_quorum_anchor_matches_an_independent_digest_and_stays_outside_the_frame() {
        let digest = anchor_external_quorum(&[0xAB; 64], &[0xCD; 32]);
        assert_eq!(
            digest,
            [
                0xae, 0xf3, 0x8d, 0x3d, 0x4c, 0x84, 0x73, 0xde, 0xf1, 0x9f, 0x2f, 0x52, 0x29, 0x9f,
                0x3e, 0xe9, 0x49, 0xdb, 0x15, 0x6a, 0xac, 0x61, 0xe7, 0xa8, 0xf7, 0x0f, 0x8b, 0xf6,
                0x14, 0x60, 0x21, 0xda,
            ]
        );
    }
}
