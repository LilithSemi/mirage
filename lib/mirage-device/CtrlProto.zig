//! River's control protocol device, with no host on its JTAG chain. The FIFOs stay in reset until
//! a host clocks the chain, so there is nothing to read and no room to write.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const CtrlProto = @This();

pub const len = 0x1000;

const magic = 0x3150_4352;
const version = 1;

pub const reg = struct {
    pub const magic_id = 0x000;
    pub const version_id = 0x004;
    pub const rx_data = 0x010;
    pub const tx_data = 0x014;
    pub const levels = 0x018;
    pub const irq_en = 0x01c;
    pub const irq_st = 0x020;
    pub const stage = 0x100;
    pub const mem_size_lo = 0x104;
    pub const mem_size_hi = 0x108;
    pub const mode = 0x10c;
    pub const soc_name = 0x200;
    pub const core = 0x220;
    pub const transports = 0x224;
};

/// The name of the SoC, padded with zeros.
soc_name: [32]u8 = @splat(0),
/// The core type in bits 7 to 0 and the hart count in bits 15 to 8.
core: u32 = 0x101,
irq_en: u32 = 0,
stage: u32 = 0,
mem_size_lo: u32 = 0,
mem_size_hi: u32 = 0,
mode: u32 = 0,

pub fn device(self: *CtrlProto, base: u64) Bus.Device {
    return .{
        .base = base,
        .len = len,
        .ctx = self,
        .vtable = &.{ .read = read, .write = write },
    };
}

fn word(self: *const CtrlProto, offset: u64) u32 {
    return switch (offset) {
        reg.magic_id => magic,
        reg.version_id => version,
        reg.irq_en => self.irq_en,
        reg.stage => self.stage,
        reg.mem_size_lo => self.mem_size_lo,
        reg.mem_size_hi => self.mem_size_hi,
        reg.mode => self.mode,
        reg.soc_name...reg.soc_name + 28 => std.mem.readInt(u32, self.soc_name[offset - reg.soc_name ..][0..4], .little),
        reg.core => self.core,
        reg.transports => 1,
        else => 0,
    };
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *CtrlProto = @ptrCast(@alignCast(ctx));
    const at = offset & ~@as(u64, 3);
    if (size == .double) return self.word(at) | @as(u64, self.word(at + 4)) << 32;
    const value = self.word(at) >> @intCast((offset & 3) * 8);
    return switch (size) {
        .byte => value & 0xff,
        .half => value & 0xffff,
        else => value,
    };
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *CtrlProto = @ptrCast(@alignCast(ctx));
    // The firmware writes these as whole words.
    if (offset % 4 != 0 or (size != .word and size != .double)) return;
    const put: u32 = @truncate(value);
    switch (offset) {
        reg.irq_en => self.irq_en = put & 3,
        reg.stage => self.stage = put,
        reg.mem_size_lo => self.mem_size_lo = put,
        reg.mem_size_hi => self.mem_size_hi = put,
        reg.mode => self.mode = put & 1,
        else => {},
    }
    if (size == .double) write(ctx, offset + 4, .word, value >> 32);
}

test "a board with no host on its chain says what it is and takes no bytes" {
    var rcp: CtrlProto = .{};
    @memcpy(rcp.soc_name[0..10], "Estuary V1");
    var devices = [_]Bus.Device{rcp.device(0)};
    var bus: Bus = .{ .devices = &devices };

    try testing.expectEqual(@as(u64, magic), bus.read(reg.magic_id, .word));
    bus.write(reg.tx_data, .word, 'a');
    try testing.expectEqual(@as(u64, 0), bus.read(reg.levels, .word));
    try testing.expectEqual(@as(u64, 0), bus.read(reg.rx_data, .word));
    try testing.expectEqual(@as(u64, 'E'), bus.read(reg.soc_name, .byte));

    bus.write(reg.stage, .word, 2);
    bus.write(reg.mem_size_lo, .double, 0x1_4000_0000);
    try testing.expectEqual(@as(u64, 2), bus.read(reg.stage, .word));
    try testing.expectEqual(@as(u64, 0x1_4000_0000), bus.read(reg.mem_size_lo, .double));
}
