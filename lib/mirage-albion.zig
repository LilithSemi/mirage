//! The Albion security processor: a small enclave beside the harts of a host machine.

pub const Boot = @import("mirage-albion/Boot.zig");
pub const Core = @import("mirage-albion/Core.zig");
pub const Enclave = @import("mirage-albion/Enclave.zig");
pub const Mailbox = @import("mirage-albion/Mailbox.zig");
pub const Pmp = @import("mirage-albion/Pmp.zig");

test {
    _ = Boot;
    _ = Core;
    _ = Enclave;
    _ = Mailbox;
    _ = Pmp;
}
