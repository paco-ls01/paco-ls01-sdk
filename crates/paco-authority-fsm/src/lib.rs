//! Decoupled authority gate. Compute never holds the actuator transition.
#![no_std]

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AuthorityState {
    Execute = 0b00,
    Pause = 0b01,
    Proceed = 0b10,
    Revoke = 0b11,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Interpretability gate holds the staged intent.
    GateHold,
    /// Peak jerk crossed the tissue / crane envelope.
    JerkSpike,
    /// Vault verified the permit. Still not a compute-domain key.
    Permit,
    /// Human-in-the-loop kill switch.
    HitlRevoke,
    /// Bit 871 physical tripwire.
    Tripwire,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsmError {
    /// Revoke is terminal for this epoch. A new epoch is required.
    TerminalRevoke,
}

pub fn apply(state: AuthorityState, event: Event) -> Result<AuthorityState, FsmError> {
    if state == AuthorityState::Revoke {
        return Err(FsmError::TerminalRevoke);
    }
    Ok(match event {
        Event::HitlRevoke | Event::Tripwire => AuthorityState::Revoke,
        Event::GateHold | Event::JerkSpike => AuthorityState::Pause,
        Event::Permit => AuthorityState::Proceed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surgical_path_execute_pause_revoke_is_terminal() {
        let s = apply(AuthorityState::Execute, Event::JerkSpike).unwrap();
        assert_eq!(s, AuthorityState::Pause);
        let s = apply(s, Event::HitlRevoke).unwrap();
        assert_eq!(s, AuthorityState::Revoke);
        assert_eq!(apply(s, Event::Permit), Err(FsmError::TerminalRevoke));
    }

    #[test]
    fn permit_can_proceed_and_tripwire_overrides() {
        let s = apply(AuthorityState::Execute, Event::Permit).unwrap();
        assert_eq!(s, AuthorityState::Proceed);
        let s = apply(s, Event::Tripwire).unwrap();
        assert_eq!(s, AuthorityState::Revoke);
    }

    #[test]
    fn status_bits_match_the_frame_codec() {
        assert_eq!(AuthorityState::Execute as u8, 0b00);
        assert_eq!(AuthorityState::Pause as u8, 0b01);
        assert_eq!(AuthorityState::Proceed as u8, 0b10);
        assert_eq!(AuthorityState::Revoke as u8, 0b11);
    }
}
