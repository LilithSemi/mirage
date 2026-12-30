//! Whole machines that a program can boot a guest on. It needs an operating system, because a
//! River machine compiles the guest's code.

pub const river = @import("mirage-machine/River.zig");

test {
    _ = river;
}
