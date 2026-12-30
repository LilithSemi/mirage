//! Whole machines that a program can boot a guest on. It needs an operating system, because a
//! River machine compiles the guest's code.

pub const river = @import("mirage-machine/River.zig");
pub const tt_bh_x280 = @import("mirage-machine/TtBhX280.zig");

test {
    _ = river;
    _ = tt_bh_x280;
}
