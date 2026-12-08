# Three boards, same frame

The 109-byte frame is the atom. Tiling it does not resize it. Neither operating mode is a bit in that frame.

## Who may act

`ControlMode::Autonomous` lets a healthy 2-of-3 proceed with no person on that act.

`ControlMode::Human` does not proceed until a person arms the act. Until then the command is pause. Pause is not a tripwire.

`ChapterStop` is the physical control. `press` latches it for the chapter. There is no release. A latched stop returns revoke and bit 869 in both modes, including when all three boards say proceed and a person has armed the act. A board cannot clear it by writing a new status byte. If a board also has bit 871, that bit stays set.

A new chapter is a new `ChapterStop::open()`. The old latch does not travel inside the frame.

## After a board is out

Three seated boards can cover one crash. `crash_faults(3) = (3 - 1) / 2 = 1`. They cannot cover a liar. `tolerated_faults(3) = (3 - 1) / 3 = 0`, and `3 < 3×1 + 1`. Four is the smallest set that meets `n ≥ 3f + 1` for one Byzantine fault. This tree seats three. It does not run a consensus protocol.

While all three seats are still in the vote, one tripwire is outvoted and the command may proceed. `note_tripwires` then marks that seat out for the chapter. There is no function that lets it back in.

| Seats still in | Crash faults covered | Byzantine faults covered | If the rest are healthy |
| --- | --- | --- | --- |
| 3 | 1 | 0 | The ordinary vote |
| 2 | 0 | 0 | Pause. A hold, not a route home |
| 1 or 0 | 0 | 0 | Revoke, bit 871 |

An arm does not turn a 2-seat hold into proceed. A human stop on any seat, including one already marked out, still halts. Nothing here writes a degraded-mode flag into byte 108. Those eight bits are already assigned. Nothing here cuts a power rail, checks a PUF, draws entropy, or signs an eviction.

## The count

`vote_2_of_3` reads three status bytes and returns one byte. Two boards on proceed, with bit 871 clear, outvote one physics trip. One human stop, bit 869, revokes the vote even if the other two say proceed. If that stop is also a physics trip, bit 871 stays set. Anything else fails closed: revoke and bit 871.

The function does not write the frame. It is not a photonic gate, and it does not keep a machine running. A plant may wire the same rule to an actuator. This tree does not.

## What does not fit in the prefix

Bytes 0 through 96 are already the domain, the sequence, the clock, the centroid, the energy, the coherence, the jerk, the thermal word, the movement word, and the two commitments. A 64-byte aggregate plus a 32-byte intent is 96 bytes. 96 is less than 97, and that inequality does not make room. Those bytes are taken. `anchor_external_quorum` hashes the 96 bytes and anchors the digest outside the frame. It does not check a threshold signature.

## What a seal weighs

| Object | Bytes |
|---|---:|
| Witness preimage | 58 |
| Attested preimage | 90 |
| SLH-DSA-SHA2-128f signature | 17,088 |
| One witness seal on the wire | 17,146 |
| One attested seal on the wire | 17,178 |
| Three witness seals | 51,438 |
| Four witness seals | 68,584 |

51,438 is 50.23 KiB, not 51.5 KiB. Four plants meet `n >= 3f + 1` for `f = 1`. Three plants tolerate zero. The bound is an integer. It is not a network, a fiber, or a consensus protocol.

The witness budget stays 407 chapters and 33,248 bytes. The wrapped budget stays 403 and 98,444, and it is still not applied.
