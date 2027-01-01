//! Physical memory protection, as `pmp_unit.dart` and `csr_file.dart` of Albion have it.

const std = @import("std");
const testing = @import("mirage-testing");

const Pmp = @This();

pub const max_entries = 16;

const read_bit = 1 << 0;
const write_bit = 1 << 1;
const execute_bit = 1 << 2;
const lock_bit = 1 << 7;

const Mode = enum(u2) { off, tor, na4, napot };

pub const Access = enum { read, write, execute };

configs: [max_entries]u8 = @splat(0),
addresses: [max_entries]u32 = @splat(0),
count: u5 = 0,

fn mode(config: u8) Mode {
    return @fromBackingInt(@as(u2, @truncate(config >> 3)));
}

/// The first entry that has the address decides. With no entry only machine mode can access.
pub fn allows(self: *const Pmp, address: u32, access: Access, machine: bool) bool {
    const word = address >> 2;
    const need: u8 = switch (access) {
        .read => read_bit,
        .write => write_bit,
        .execute => execute_bit,
    };
    var bottom: u32 = 0;
    for (self.configs[0..self.count], self.addresses[0..self.count]) |config, top| {
        defer bottom = top;
        const match = switch (mode(config)) {
            .off => false,
            .tor => word >= bottom and word < top,
            .na4 => word == top,
            // The low ones of the address and the zero above them are the size.
            .napot => (word ^ top) & ~(top ^ (top +% 1)) == 0,
        };
        if (match) return config & need != 0 or (machine and config & lock_bit == 0);
    }
    return machine;
}

/// One of the `pmpcfg` registers, each with four entries.
pub fn configRegister(self: *const Pmp, register: u4) u32 {
    var value: u32 = 0;
    for (0..4) |i| {
        const entry = @as(usize, register) * 4 + i;
        if (entry < self.count) value |= @as(u32, self.configs[entry]) << @intCast(8 * i);
    }
    return value;
}

pub fn setConfig(self: *Pmp, register: u4, value: u32) void {
    for (0..4) |i| {
        const entry = @as(usize, register) * 4 + i;
        if (entry >= self.count or self.configs[entry] & lock_bit != 0) continue;
        var byte: u8 = @truncate(value >> @intCast(8 * i));
        byte &= ~@as(u8, 0x60);
        // Write with no read is reserved, so it becomes no access.
        if (byte & read_bit == 0) byte &= ~@as(u8, write_bit);
        self.configs[entry] = byte;
    }
}

pub fn addressRegister(self: *const Pmp, entry: u6) u32 {
    return if (entry < self.count) self.addresses[entry] else 0;
}

pub fn setAddress(self: *Pmp, entry: u6, value: u32) void {
    if (entry >= self.count or self.configs[entry] & lock_bit != 0) return;
    if (entry + 1 < self.count) {
        const next = self.configs[entry + 1];
        if (next & lock_bit != 0 and mode(next) == .tor) return;
    }
    self.addresses[entry] = value;
}

test "the first entry that matches decides" {
    var pmp: Pmp = .{ .count = 8 };
    // Entry 0: a 4 KiB region at 0x1000 that can be read. Entry 1: all memory with all rights.
    pmp.setAddress(0, (0x1000 >> 2) | 0x1ff);
    pmp.setAddress(1, 0xffff_ffff);
    pmp.setConfig(0, 0x1f << 8 | 0x19);
    try std.testing.expect(pmp.allows(0x1ffc, .read, false));
    try std.testing.expect(!pmp.allows(0x1ffc, .write, false));
    try std.testing.expect(pmp.allows(0x2000, .write, false));
    try std.testing.expect(pmp.allows(0x1000, .write, true));
}

test "a locked entry binds machine mode, and locks the base of its range" {
    var pmp: Pmp = .{ .count = 8 };
    pmp.setAddress(0, 0x100);
    pmp.setAddress(1, 0x200);
    pmp.setConfig(0, 0x89 << 8);
    try std.testing.expect(!pmp.allows(0x400, .write, true));
    try std.testing.expect(pmp.allows(0x400, .read, true));
    pmp.setAddress(0, 0);
    pmp.setAddress(1, 0);
    pmp.setConfig(0, 0);
    try testing.expectEqual(@as(u32, 0x100), pmp.addressRegister(0));
    try testing.expectEqual(@as(u32, 0x200), pmp.addressRegister(1));
    try testing.expectEqual(@as(u32, 0x8900), pmp.configRegister(0));
}

test "no entry leaves user mode with no access, and a write alone is no access" {
    var pmp: Pmp = .{ .count = 8 };
    try std.testing.expect(!pmp.allows(0, .read, false));
    try std.testing.expect(pmp.allows(0, .read, true));
    pmp.setConfig(0, 0x1a);
    try testing.expectEqual(@as(u32, 0x18), pmp.configRegister(0));
}
