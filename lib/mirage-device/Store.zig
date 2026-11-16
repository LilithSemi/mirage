//! A flat run of bytes on the bus: the mask rom a board starts from, and the small static memory
//! beside it. Both are bytes at an address, so one device serves them and a flag says whether the
//! guest may write.
//!
//! A write to a store that takes none is dropped and counted. The guest picks what it writes to,
//! so a write to a rom is the guest being wrong and never this device being wrong.

const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const Store = @This();

bytes: []u8,
/// Whether the guest may write. A rom says no and a static memory says yes.
writable: bool,
/// Writes this store dropped.
refused: u64 = 0,

pub fn device(self: *Store, base: u64) Bus.Device {
    return .{
        .base = base,
        .len = self.bytes.len,
        .ctx = self,
        .vtable = &.{ .read = Store.read, .write = Store.write },
    };
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *Store = @ptrCast(@alignCast(ctx));
    const width: u64 = @backingInt(size);

    // The bus tested the access against the length this device gave it, so the run below stays
    // inside the bytes.
    var value: u64 = 0;
    for (0..width) |taken| {
        value |= @as(u64, self.bytes[offset + taken]) << @intCast(taken * 8);
    }
    return value;
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *Store = @ptrCast(@alignCast(ctx));
    if (!self.writable) {
        self.refused += 1;
        return;
    }

    const width: u64 = @backingInt(size);
    for (0..width) |taken| {
        self.bytes[offset + taken] = @truncate(value >> @intCast(taken * 8));
    }
}

test "a store gives back the bytes it holds, at every width" {
    var bytes = [_]u8{ 0x37, 0x02, 0x00, 0x20, 0x13, 0x00, 0x00, 0x00 };
    var rom: Store = .{ .bytes = &bytes, .writable = false };
    var devices = [_]Bus.Device{rom.device(0x1_0000)};
    var bus: Bus = .{ .devices = &devices };

    try testing.expectEqual(@as(u64, 0x37), bus.read(0x1_0000, .byte));
    try testing.expectEqual(@as(u64, 0x0237), bus.read(0x1_0000, .half));
    try testing.expectEqual(@as(u64, 0x2000_0237), bus.read(0x1_0000, .word));
    try testing.expectEqual(@as(u64, 0x0000_0013_2000_0237), bus.read(0x1_0000, .double));
}

test "a store that takes no writes drops them and counts them" {
    var bytes: [8]u8 = @splat(0xff);
    var rom: Store = .{ .bytes = &bytes, .writable = false };
    var devices = [_]Bus.Device{rom.device(0x1_0000)};
    var bus: Bus = .{ .devices = &devices };

    bus.write(0x1_0000, .word, 0);

    // The firmware writing to its own rom means the firmware thinks it is in memory, which is
    // worth knowing and is not worth stopping the guest for.
    try testing.expectEqual(@as(u64, 0xff), bus.read(0x1_0000, .byte));
    // All four bytes the write would have reached, so a refusal that dropped only some of them
    // fails here.
    try testing.expectEqual(@as(u64, 0xffff_ffff), bus.read(0x1_0000, .word));
    try testing.expectEqual(@as(u64, 1), rom.refused);
}

test "a store that takes writes keeps them, at every width" {
    var bytes: [16]u8 = @splat(0);
    var sram: Store = .{ .bytes = &bytes, .writable = true };
    var devices = [_]Bus.Device{sram.device(0x800_0000)};
    var bus: Bus = .{ .devices = &devices };

    bus.write(0x800_0000, .byte, 0xa1);
    bus.write(0x800_0002, .half, 0xb2b3);
    bus.write(0x800_0004, .word, 0xc4c5c6c7);
    bus.write(0x800_0008, .double, 0xd8d9_dadb_dcdd_dedf);

    try testing.expectEqual(@as(u64, 0xa1), bus.read(0x800_0000, .byte));
    try testing.expectEqual(@as(u64, 0xb2b3), bus.read(0x800_0002, .half));
    try testing.expectEqual(@as(u64, 0xc4c5c6c7), bus.read(0x800_0004, .word));
    try testing.expectEqual(@as(u64, 0xd8d9_dadb_dcdd_dedf), bus.read(0x800_0008, .double));
    // Byte one was never written and the four writes above must have left it alone, so this
    // catches a write that reached wider than its own size.
    try testing.expectEqual(@as(u64, 0xc4c5_c6c7_b2b3_00a1), bus.read(0x800_0000, .double));
    try testing.expectEqual(@as(u64, 0), sram.refused);
}
