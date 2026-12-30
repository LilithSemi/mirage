//! The parts of RISC-V a River guest needs before it can run.
//!
//! Nothing here runs on the host. This architecture is one Mirage emulates rather than one it
//! runs on, so this module holds what a guest has and never what the hardware under it has.

pub const registers = @import("mirage-riscv64/registers.zig");
pub const Register = registers.Register;

/// A board as its device tree describes it.
pub const Board = @import("mirage-riscv64/Board.zig");
/// A machine whose harts are on a card, as its device tree describes it.
pub const Tile = @import("mirage-riscv64/Tile.zig");

pub const csr = @import("mirage-riscv64/csr.zig");

test {
    _ = registers;
    _ = Register;
    _ = Board;
    _ = Tile;
    _ = csr;
}
