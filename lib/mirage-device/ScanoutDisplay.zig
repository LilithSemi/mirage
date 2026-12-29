//! The registers of Harbor's scanout display. It keeps the framebuffer address a guest gives and
//! shows nothing yet.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const ScanoutDisplay = @This();

pub const len = 0x1000;

pub const reg = struct {
    pub const ctrl = 0x00;
    pub const status = 0x08;
    pub const fb_base = 0x10;
    pub const fb_stride = 0x18;
    pub const h_active = 0x20;
    pub const h_timing = 0x28;
    pub const v_active = 0x30;
    pub const v_timing = 0x38;
    pub const int_status = 0x40;
    pub const int_enable = 0x48;
    pub const pixel_clock = 0x50;
    pub const format = 0x58;
    pub const formats = 0x60;
};

const status_running = 1 << 0;
const status_memory_ready = 1 << 3;

/// One direction of the video mode.
pub const Axis = struct {
    active: u32 = 0,
    front_porch: u32 = 0,
    sync: u32 = 0,
    back_porch: u32 = 0,
    positive: bool = false,

    fn timing(self: Axis) u32 {
        return (self.front_porch & 0x3ff) | (self.sync & 0x3ff) << 10 |
            (self.back_porch & 0x3ff) << 20 | @as(u32, @intFromBool(self.positive)) << 30;
    }
};

/// The mode of the build. Format code zero is r5g6b5, the only one here.
pub const Mode = struct {
    horizontal: Axis = .{},
    vertical: Axis = .{},
    stride: u32 = 0,
    pixel_clock: u32 = 0,
};

mode: Mode,
enabled: bool = false,
fb_base: u32 = 0,
int_enable: u32 = 0,

pub fn device(self: *ScanoutDisplay, base: u64) Bus.Device {
    return .{
        .base = base,
        .len = len,
        .ctx = self,
        .vtable = &.{ .read = read, .write = write },
    };
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *ScanoutDisplay = @ptrCast(@alignCast(ctx));
    _ = size;
    return switch (offset) {
        reg.ctrl => @intFromBool(self.enabled),
        reg.status => status_memory_ready | @as(u64, if (self.enabled) status_running else 0),
        reg.fb_base => self.fb_base,
        reg.fb_stride => self.mode.stride,
        reg.h_active => self.mode.horizontal.active,
        reg.h_timing => self.mode.horizontal.timing(),
        reg.v_active => self.mode.vertical.active,
        reg.v_timing => self.mode.vertical.timing(),
        reg.int_enable => self.int_enable,
        reg.pixel_clock => self.mode.pixel_clock,
        reg.formats => 1,
        else => 0,
    };
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *ScanoutDisplay = @ptrCast(@alignCast(ctx));
    _ = size;
    switch (offset) {
        reg.ctrl => self.enabled = value & 1 != 0,
        reg.fb_base => self.fb_base = @as(u32, @truncate(value)) & ~@as(u32, 3),
        reg.int_enable => self.int_enable = @truncate(value & 7),
        else => {},
    }
}

test "the registers give the mode and keep the framebuffer a guest sets" {
    var display: ScanoutDisplay = .{ .mode = .{
        .horizontal = .{ .active = 1024, .front_porch = 24, .sync = 136, .back_porch = 160 },
        .vertical = .{ .active = 768, .positive = true },
        .stride = 2048,
    } };
    var devices = [_]Bus.Device{display.device(0)};
    var bus: Bus = .{ .devices = &devices };

    try testing.expectEqual(@as(u64, 1024), bus.read(reg.h_active, .word));
    try testing.expectEqual(@as(u64, 24 | 136 << 10 | 160 << 20), bus.read(reg.h_timing, .word));
    try testing.expectEqual(@as(u64, 1 << 30), bus.read(reg.v_timing, .word));
    try testing.expectEqual(@as(u64, status_memory_ready), bus.read(reg.status, .word));

    bus.write(reg.fb_base, .word, 0x81e0_0003);
    bus.write(reg.ctrl, .word, 1);
    try testing.expectEqual(@as(u64, 0x81e0_0000), bus.read(reg.fb_base, .word));
    try testing.expectEqual(@as(u64, status_memory_ready | status_running), bus.read(reg.status, .word));
}
