//! The parts of RISC-V a River guest needs before it can run.
//!
//! Nothing here runs on the host. This architecture is one Mirage emulates rather than one it
//! runs on, so this module holds what a guest has and never what the hardware under it has.

pub const registers = @import("mirage-riscv64/registers.zig");
pub const Register = registers.Register;

/// Where a board of this architecture puts its devices. The same job
/// `lib/mirage-arm64/platform.zig` does for the architecture Mirage runs on.
pub const platform = @import("mirage-riscv64/platform.zig");

pub const Board = @import("mirage-riscv64/Board.zig");

pub const csr = @import("mirage-riscv64/csr.zig");

test {
    _ = registers;
    _ = Register;
    _ = platform;
    _ = Board;
    _ = csr;
}
