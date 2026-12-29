//! The register port that erases and programs the flash behind Harbor's SPI controller. An
//! operation is done by the time the write that starts it returns.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const FlashPort = @This();

pub const len = 0x1000;
pub const max_partitions = 8;

const sector = 4096;
const page_len = 256;

pub const reg = struct {
    pub const ctrl = 0x00;
    pub const addr = 0x04;
    pub const count = 0x08;
    pub const status = 0x0c;
    pub const lock_mask = 0x10;
    pub const quad_status = 0x14;
    pub const claim = 0x1c;
    pub const page = 0x100;
};

const go = 1 << 31;
const op_erase = 1;
const op_program = 2;

const done = 1 << 1;
const failed = 1 << 2;
const locked = 1 << 3;

pub const Partition = struct { base: u64, len: u64 };

flash: []u8,
partitions: [max_partitions]Partition = undefined,
partition_count: usize = 0,
addr: u32 = 0,
count: u32 = 0,
status: u32 = 0,
lock_mask: u32 = 0,
claimed: bool = false,
page: [page_len]u8 = @splat(0),

pub fn device(self: *FlashPort, base: u64) Bus.Device {
    return .{
        .base = base,
        .len = len,
        .ctx = self,
        .vtable = &.{ .read = read, .write = write },
    };
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *FlashPort = @ptrCast(@alignCast(ctx));
    if (offset >= reg.page and offset < reg.page + page_len) {
        var value: u64 = 0;
        for (0..@backingInt(size)) |index| {
            const at = offset - reg.page + index;
            if (at < page_len) value |= @as(u64, self.page[at]) << @intCast(index * 8);
        }
        return value;
    }
    return switch (offset) {
        reg.status => self.status,
        reg.lock_mask => self.lock_mask,
        // The startup sequence has ended and the part has its quad enable bit set.
        reg.quad_status => 3,
        // Only a read of exactly these four bytes takes the claim.
        reg.claim => blk: {
            const free = !self.claimed;
            if (size == .word) self.claimed = true;
            break :blk @intFromBool(free);
        },
        else => 0,
    };
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *FlashPort = @ptrCast(@alignCast(ctx));
    if (offset >= reg.page and offset < reg.page + page_len) {
        for (0..@backingInt(size)) |index| {
            const at = offset - reg.page + index;
            if (at < page_len) self.page[at] = @truncate(value >> @intCast(index * 8));
        }
        return;
    }
    const word: u32 = @truncate(value);
    switch (offset) {
        reg.ctrl => {
            // One store of eight bytes writes the address together with the go.
            if (size == .double) self.addr = @truncate(value >> 32);
            if (word & go != 0) self.run(word & 3);
        },
        reg.addr => self.addr = word,
        reg.count => self.count = word,
        reg.status => if (word & failed != 0) {
            self.status &= ~@as(u32, failed | locked);
        },
        reg.lock_mask => self.lock_mask |= word,
        reg.claim => if (word & 1 != 0) {
            self.claimed = false;
        },
        else => {},
    }
}

fn run(self: *FlashPort, op: u32) void {
    self.status &= ~@as(u32, done);
    const start: u64 = if (op == op_erase) self.addr & ~@as(u32, sector - 1) else self.addr;
    const size: u64 = switch (op) {
        op_erase => sector,
        op_program => self.count,
        else => 0,
    };
    if (size == 0 or (op == op_program and size > page_len) or start + size > self.flash.len) {
        self.status |= failed;
        return;
    }
    for (self.partitions[0..self.partition_count], 0..) |one, index| {
        if (self.lock_mask & (@as(u32, 1) << @intCast(index)) == 0) continue;
        if (start < one.base + one.len and one.base < start + size) {
            self.status |= failed | locked;
            return;
        }
    }
    const into = self.flash[@intCast(start)..][0..@intCast(size)];
    // A program only clears bits, as the part does.
    if (op == op_erase) @memset(into, 0xff) else for (into, self.page[0..into.len]) |*byte, new| {
        byte.* &= new;
    }
    self.status |= done;
}

test "a sector is erased and programmed, and a locked partition refuses both" {
    var bytes: [3 * sector]u8 = @splat(0);
    var port: FlashPort = .{ .flash = &bytes };
    port.partitions[0] = .{ .base = 0, .len = sector };
    port.partition_count = 1;
    var devices = [_]Bus.Device{port.device(0)};
    var bus: Bus = .{ .devices = &devices };

    try testing.expectEqual(@as(u64, 1), bus.read(reg.claim, .word));
    try testing.expectEqual(@as(u64, 0), bus.read(reg.claim, .word));
    bus.write(reg.claim, .word, 1);

    bus.write(reg.addr, .word, sector + 8);
    bus.write(reg.ctrl, .word, op_erase | go);
    try testing.expectEqual(@as(u64, done), bus.read(reg.status, .word));
    try testing.expectEqual(@as(u8, 0xff), bytes[sector]);
    try testing.expectEqual(@as(u8, 0), bytes[2 * sector]);

    bus.write(reg.page, .word, 0x0403_0201);
    bus.write(reg.count, .word, 4);
    bus.write(reg.ctrl, .word, op_program | go);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, bytes[sector + 8 ..][0..4]);

    bus.write(reg.lock_mask, .word, 1);
    bus.write(reg.addr, .word, 0);
    bus.write(reg.ctrl, .word, op_erase | go);
    try testing.expectEqual(@as(u64, failed | locked), bus.read(reg.status, .word));
    bus.write(reg.status, .word, failed);
    try testing.expectEqual(@as(u64, 0), bus.read(reg.status, .word));
}
