//! Guests whose CPU is on a Tenstorrent card, with their devices on this machine.

pub const Backend = @import("mirage-tt/Backend.zig");

test {
    _ = Backend;
}
