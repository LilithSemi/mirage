//! Harbor's reset controller. A software reset is only noted here, and whoever runs the machine
//! restarts it.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const ResetController = @This();

pub const len = 0x1000;

pub const reg = struct {
    pub const ctrl = 0x00;
    pub const status = 0x08;
    pub const hold_time = 0x10;
    pub const domain_reset = 0x18;
    pub const watchdog_enable = 0x28;
    pub const reset_key = 0x30;
};

pub const reset_key = 0xdead;

pub const Cause = enum(u3) { power_on, external, watchdog, debug, software };

const min_hold = 16;

cause: Cause = .power_on,
/// The guest asked for a reset that nothing has done yet.
asked: bool = false,
hold_time: u16 = 256,
domain_reset: u4 = 0,
/// Set when the SoC wires a watchdog to the controller.
watchdog_enable: bool = true,

/// Give the reset the guest asked for.
pub fn take(self: *ResetController) void {
    self.* = .{ .cause = .software };
}

pub fn device(self: *ResetController, base: u64) Bus.Device {
    return .{
        .base = base,
        .len = len,
        .ctx = self,
        .vtable = &.{ .read = read, .write = write },
    };
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *ResetController = @ptrCast(@alignCast(ctx));
    _ = size;
    return switch (offset) {
        reg.status => @backingInt(self.cause),
        reg.hold_time => self.hold_time,
        reg.domain_reset => self.domain_reset,
        reg.watchdog_enable => @intFromBool(self.watchdog_enable),
        else => 0,
    };
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *ResetController = @ptrCast(@alignCast(ctx));
    switch (offset) {
        reg.ctrl => {
            if (value & 1 != 0) self.asked = true;
            if (value & 0x10 != 0) self.cause = .power_on;
        },
        reg.hold_time => self.hold_time = @max(@as(u16, @truncate(value)), min_hold),
        reg.domain_reset => self.domain_reset = @truncate(value),
        reg.watchdog_enable => self.watchdog_enable = value & 1 != 0,
        reg.reset_key => if (size != .byte and value & 0xffff == reset_key) {
            self.asked = true;
        },
        else => {},
    }
}

test "the key asks for a reset and the cause says so afterwards" {
    var reset: ResetController = .{};
    var devices = [_]Bus.Device{reset.device(0)};
    var bus: Bus = .{ .devices = &devices };

    bus.write(reg.reset_key, .word, 0xbeef);
    try std.testing.expect(!reset.asked);
    bus.write(reg.reset_key, .word, reset_key);
    try std.testing.expect(reset.asked);

    reset.take();
    try std.testing.expect(!reset.asked);
    try testing.expectEqual(@as(u64, 4), bus.read(reg.status, .word));

    bus.write(reg.hold_time, .word, 1);
    try testing.expectEqual(@as(u64, min_hold), bus.read(reg.hold_time, .word));
}
