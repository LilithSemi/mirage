//! The registers a launch names on a River guest: the ones the RISC-V boot handoff wants written
//! before the first instruction, and the three that say why a guest stopped.
//!
//! The handoff gives the hart id in `a0` and the device tree address in `a1`, so they are named
//! here to be set rather than assumed. The three machine trap registers are read rather than
//! written: a guest that traps into its own handler and spins never leaves, so they are the only
//! account of what it was doing.

pub const Register = enum {
    pc,
    a0,
    a1,
    /// `mcause`, why the last machine trap was taken.
    mcause,
    /// `mtval`, the address or the instruction word that went with it.
    mtval,
    /// `mepc`, where the guest was when it took the trap.
    mepc,
};
