//! Put a guest at its entry point the way the arm64 Linux boot protocol asks.
//!
//! The protocol wants the device tree address in `x0` and the other three argument
//! registers zeroed. The hypervisor and the layout are passed in rather than imported,
//! so this stays below the backend that names this architecture. Only the layout's entry
//! and device tree addresses are read.

const boot = @import("boot.zig");
const registers = @import("registers.zig");
const testing = @import("mirage-testing");

pub fn enter(hv: anytype, vcpu: anytype, layout: anytype) !void {
    const Shim = struct {
        hv: @TypeOf(hv),
        vcpu: @TypeOf(vcpu),

        /// The register type the hypervisor underneath names. Taking it from there rather than
        /// leaving it open is what makes the registers `boot.enter` writes get checked here. A
        /// shim that took any register at all would pass an architecture's name through to a
        /// hypervisor that does not run it.
        pub const Register = @TypeOf(hv).Register;

        pub fn setRegister(self: @This(), reg: Register, val: u64) !void {
            try self.hv.setRegister(self.vcpu, reg, val);
        }
    };
    try boot.enter(Shim{ .hv = hv, .vcpu = vcpu }, layout);
}

test "enter instantiates through the boot path" {
    // The shim's setRegister must be reachable from boot.enter, which lives in another file. A
    // non-pub method compiles until something instantiates enter, so this test is what keeps the
    // generic entry path (core.Launch.enter -> arch.enter) building for an arm64 guest.
    //
    // The recorder names a register type, the way a hypervisor does. A recorder that took any
    // register would let a register of the wrong shape through, and the fault would then wait
    // until a program linked this path.
    const Recorder = struct {
        count: *usize,

        pub const Register = union(enum) { arm64: registers.Register };

        pub fn setRegister(self: @This(), vcpu: u32, reg: Register, val: u64) !void {
            _ = vcpu;
            _ = reg;
            _ = val;
            self.count.* += 1;
        }
    };
    var count: usize = 0;
    try enter(Recorder{ .count = &count }, @as(u32, 0), boot.Layout{ .entry = 0x1000, .device_tree = 0x2000 });
    // boot.enter writes pc, x0, x1, x2, x3.
    try testing.expectEqual(@as(usize, 5), count);
}
