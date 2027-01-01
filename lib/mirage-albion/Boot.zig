//! The boot control of the enclave over the host, as `boot_control.dart` of Albion has it.

const std = @import("std");
const testing = @import("mirage-testing");

const Boot = @This();

const on_code = 0xA;
const release_code = 0x5;
const error_code = 0xA;
const good_code = 0x5;
const page: u32 = 0xfff;

pub const Result = enum(u8) {
    none = 0,
    verified = 0x3A,
    not_verified = 0x5C,
    failed = 0x69,
    _,
};

pub const Region = struct { base: u32 = 0, last: u32 = 0, masters: u32 = 0, valid: bool = false };

/// A strict build never starts firmware that is not verified.
strict: bool = false,
masters: u4 = 5,
dram_on: bool = false,
guard_open: bool = true,
hold: bool = false,
/// The harts left their reset during a hold.
lost: bool = false,
held: bool = false,
result: Result = .none,
entry: u32 = 0,
early_end: bool = false,
integrity: u32 = error_code,
written: u16 = 0,
early: [16]u32 = @splat(0),
regions: [4]Region = @splat(.{}),

pub fn init(strict: bool, masters: u4) Boot {
    return .{ .strict = strict, .masters = masters, .guard_open = !strict };
}

/// Takes the signal of the host that all harts are in reset.
pub fn harts(self: *Boot, in_reset: bool) void {
    if (!self.hold) {
        self.held = false;
        self.lost = false;
        return;
    }
    if (self.held and !in_reset) self.lost = true;
    self.held = in_reset and !self.lost;
}

fn flag(value: bool, at: u5) u32 {
    return @as(u32, @intFromBool(value)) << at;
}

/// The registers of the processor of the enclave.
pub fn read(self: *const Boot, offset: u32) u32 {
    const word = offset >> 2 & 0x3f;
    return switch (word) {
        0 => flag(self.dram_on, 0) | flag(self.held, 1) | 1 << 2 | flag(self.guard_open, 3) | flag(self.strict, 4),
        4 => @backingInt(self.result),
        5 => self.entry,
        6 => if (self.early_end) on_code else 0,
        7 => self.integrity,
        8 => self.written,
        16...31 => blk: {
            const region = self.regions[(word - 16) / 4];
            break :blk switch (word % 4) {
                0 => region.base,
                1 => region.last | page,
                2 => region.masters,
                else => @intFromBool(region.valid),
            };
        },
        32...47 => self.early[word - 32],
        else => 0,
    };
}

pub fn write(self: *Boot, offset: u32, value: u32, full: bool) void {
    if (!full) return;
    const word = offset >> 2 & 0x3f;
    switch (word) {
        1 => if (value == on_code) {
            self.dram_on = true;
        },
        2 => if (value == on_code) {
            self.hold = true;
        } else if (value == release_code) {
            self.hold = false;
        },
        3 => if (value == on_code) {
            self.guard_open = true;
        },
        4 => {
            const result: Result = switch (value) {
                0, 0x3A, 0x69 => @fromBackingInt(@as(u8, @intCast(value))),
                0x5C => if (self.strict) return else .not_verified,
                else => return,
            };
            self.result = result;
        },
        5 => self.entry = value,
        6 => if (value == on_code) {
            self.early_end = true;
        },
        7 => if (value == error_code or (value == good_code and self.early_end)) {
            self.integrity = value;
        },
        16...31 => {
            const region = &self.regions[(word - 16) / 4];
            switch (word % 4) {
                0 => region.base = value & ~page,
                1 => region.last = value & ~page,
                2 => region.masters = value & ((@as(u32, 1) << self.masters) - 1),
                else => region.valid = value & 1 != 0,
            }
        },
        else => {},
    }
}

fn allWritten(self: *const Boot, hash: u4) bool {
    const mask = @as(u16, 0xff) << (8 * hash);
    return self.written & mask == mask;
}

/// The registers that the host reads.
pub fn hostRead(self: *const Boot, offset: u32) u32 {
    const word = offset >> 2 & 0x1f;
    return switch (word) {
        0 => @backingInt(self.result),
        1 => self.entry,
        2 => flag(self.dram_on, 0) | flag(self.held, 1) | 1 << 2 |
            flag(self.allWritten(0), 3) | flag(self.allWritten(1), 4),
        3 => flag(self.integrity != good_code, 24),
        8...23 => self.early[word - 8],
        else => 0,
    };
}

/// The early hashes are all that the host can write, each word one time.
pub fn hostWrite(self: *Boot, offset: u32, value: u32, full: bool) void {
    const word = offset >> 2 & 0x1f;
    if (!full or self.early_end or word < 8 or word > 23) return;
    const index: u4 = @intCast(word - 8);
    if (self.written & @as(u16, 1) << index != 0) return;
    self.written |= @as(u16, 1) << index;
    self.early[index] = value;
}

test "an early hash takes one write, and good integrity needs the end" {
    var boot: Boot = .init(false, 5);
    boot.hostWrite(0x20, 1, true);
    boot.hostWrite(0x20, 2, true);
    try testing.expectEqual(@as(u32, 1), boot.hostRead(0x20));
    boot.write(0x1c, good_code, true);
    try testing.expectEqual(@as(u32, 1 << 24), boot.hostRead(0xc));
    boot.write(0x18, on_code, true);
    boot.write(0x1c, good_code, true);
    try testing.expectEqual(@as(u32, 0), boot.hostRead(0xc));
}

test "a hart that leaves its reset during a hold is not held again" {
    var boot: Boot = .init(false, 5);
    boot.write(0x08, on_code, true);
    boot.harts(true);
    try std.testing.expect(boot.read(0) & 2 != 0);
    boot.harts(false);
    boot.harts(true);
    try std.testing.expect(boot.read(0) & 2 == 0);
    boot.write(0x08, release_code, true);
    boot.harts(false);
    boot.write(0x08, on_code, true);
    boot.harts(true);
    try std.testing.expect(boot.read(0) & 2 != 0);
}

test "a strict build takes no unverified result" {
    var boot: Boot = .init(true, 5);
    boot.write(0x10, 0x5C, true);
    try testing.expectEqual(Result.none, boot.result);
    try std.testing.expect(boot.read(0) & 1 << 3 == 0);
}
