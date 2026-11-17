//! The emulated cpu of a River machine.
//!
//! This is the part of a River core a guest can see. It holds no code that runs a guest on the
//! host and it holds no decoder of its own.

pub const Hart = @import("mirage-river/Hart.zig");
pub const execute = @import("mirage-river/execute.zig");
pub const Clock = @import("mirage-river/Clock.zig");
pub const float = @import("mirage-river/float.zig");
pub const River = @import("mirage-river/River.zig");

test {
    _ = Hart;
    _ = execute;
    _ = Clock;
    _ = float;
    _ = River;
}
