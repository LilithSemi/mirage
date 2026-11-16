//! The parts of RISC-V a River guest needs before it can run.
//!
//! Nothing here runs on the host. This architecture is one Mirage emulates rather than one it
//! runs on, so this module holds what a guest has and never what the hardware under it has.

pub const registers = @import("mirage-riscv64/registers.zig");
pub const Register = registers.Register;

test {
    _ = registers;
    _ = Register;
}
