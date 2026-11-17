//! The core local interruptor: the software interrupt a hart sends itself and the timer every
//! hart compares against.
//!
//! The time a guest reads does not come from the host's clock. A guest that read host time would
//! see a machine as fast as the host, and a firmware timeout that only appears on a slow core
//! would never appear. So whoever runs the cpu counts what it ran and answers `Ticks`.
//!
//! The firmware reads a sixty four bit register with two thirty two bit loads where it suits it,
//! so every register here takes an access of any width at any offset inside itself. Each access
//! reaches its own part and leaves the rest alone, which is all the device does: a deadline is in
//! the past between the two halves of a write, here and on the real one, and firmware masks the
//! timer across the pair.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const Clint = @This();

/// Where the time the guest reads comes from. Whoever runs the cpu holds the count and answers
/// here, so the guest's sense of time follows what it ran and not how fast the host is.
pub const Ticks = struct {
    ctx: *anyopaque,
    now: *const fn (ctx: *anyopaque) u64,
};

/// What this hart has waiting. Both are a level: the guest clears a timer by moving the deadline
/// and clears the software interrupt by writing zero.
pub const Pending = struct {
    software: bool,
    timer: bool,
};

/// Harts this device answers for. More than River builds, because the register map has room and a
/// limit written here would be a limit this device invented.
pub const max_harts = 8;

/// The window the device tree gives it.
pub const len = 0x1_0000;

pub const reg = struct {
    pub const msip = 0x0000;
    pub const mtimecmp = 0x4000;
    pub const mtime = 0xbff8;
};

ticks: Ticks,
harts: u32,
/// A deadline nobody set is never due, which is what the maximum means here.
mtimecmp: [max_harts]u64 = @splat(std.math.maxInt(u64)),
software: [max_harts]bool = @splat(false),

pub fn device(self: *Clint, base: u64) Bus.Device {
    // A board asking for more harts than the arrays hold is the board being wrong, and it is
    // caught here rather than indexed past once a guest runs.
    std.debug.assert(self.harts <= max_harts);
    return .{
        .base = base,
        .len = len,
        .ctx = self,
        .vtable = &.{ .read = Clint.read, .write = Clint.write },
    };
}

/// When this hart's timer is next due, if it is still ahead. A hart that is waiting for nothing
/// else can be carried straight to this, which is the difference between a guest reaching a
/// ninety second timeout in a moment and never reaching it at all.
pub fn deadline(self: *Clint, hart: u32) ?u64 {
    if (hart >= self.harts) return null;
    const when = self.mtimecmp[hart];
    // A deadline nobody set is never due, so it is not something to wait for either.
    if (when == std.math.maxInt(u64)) return null;
    if (when <= self.ticks.now(self.ticks.ctx)) return null;
    return when;
}

pub fn pending(self: *Clint, hart: u32) Pending {
    if (hart >= self.harts) return .{ .software = false, .timer = false };
    return .{
        .software = self.software[hart],
        .timer = self.ticks.now(self.ticks.ctx) >= self.mtimecmp[hart],
    };
}

/// The part of a sixty four bit register an access of this width at this offset asks for.
fn part(value: u64, byte: u64, size: Bus.Size) u64 {
    const width: u64 = @backingInt(size);
    if (byte >= 8) return 0;

    const shifted = value >> @intCast(byte * 8);
    if (byte + width >= 8) return shifted;
    return shifted & ((@as(u64, 1) << @intCast(width * 8)) - 1);
}

/// Put an access of this width at this offset into a sixty four bit register, leaving the rest of
/// it alone. A deadline written in two halves has to keep the half that is already there.
fn put(into: *u64, byte: u64, size: Bus.Size, value: u64) void {
    const width: u64 = @backingInt(size);
    if (byte >= 8) return;
    if (byte == 0 and width >= 8) {
        into.* = value;
        return;
    }

    // The early return above takes every access that covers the whole register, so this shift is
    // at most fifty six.
    const bits: u64 = @min(width, 8 - byte) * 8;
    const mask = ((@as(u64, 1) << @intCast(bits)) - 1) << @intCast(byte * 8);
    into.* = (into.* & ~mask) | ((value << @intCast(byte * 8)) & mask);
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *Clint = @ptrCast(@alignCast(ctx));

    if (offset >= reg.mtime) {
        return part(self.ticks.now(self.ticks.ctx), offset - reg.mtime, size);
    }
    if (offset >= reg.mtimecmp) {
        const which = (offset - reg.mtimecmp) / 8;
        if (which >= self.harts) return 0;
        return part(self.mtimecmp[which], (offset - reg.mtimecmp) % 8, size);
    }

    const which = offset / 4;
    if (which >= self.harts) return 0;
    // The interrupt is one bit of the register's first byte. The bytes above it read as zero, the
    // way the reserved bytes of the hardware's register do.
    if (offset % 4 != 0) return 0;
    return @intFromBool(self.software[which]);
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *Clint = @ptrCast(@alignCast(ctx));

    // The time is counted by whoever runs the cpu, so a guest cannot set it.
    if (offset >= reg.mtime) return;

    if (offset >= reg.mtimecmp) {
        const which = (offset - reg.mtimecmp) / 8;
        if (which >= self.harts) return;
        put(&self.mtimecmp[which], (offset - reg.mtimecmp) % 8, size, value);
        return;
    }

    const which = offset / 4;
    if (which >= self.harts) return;
    // Only the first byte of the register carries the bit, so a write above it changes nothing.
    if (offset % 4 != 0) return;
    self.software[which] = (value & 1) != 0;
}

const Fixed = struct {
    at: u64 = 0,

    fn ticks(self: *Fixed) Clint.Ticks {
        return .{ .ctx = self, .now = Fixed.now };
    }

    fn now(ctx: *anyopaque) u64 {
        const self: *Fixed = @ptrCast(@alignCast(ctx));
        return self.at;
    }
};

test "the time a guest reads is the time it is given" {
    var clock: Fixed = .{ .at = 0x1234_5678_9abc };
    var clint: Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    var devices = [_]Bus.Device{clint.device(0x200_0000)};
    var bus: Bus = .{ .devices = &devices };

    try testing.expectEqual(@as(u64, 0x1234_5678_9abc), bus.read(0x200_0000 + reg.mtime, .double));
    // The low word and the high word, the way firmware with no sixty four bit load reads it.
    try testing.expectEqual(@as(u64, 0x5678_9abc), bus.read(0x200_0000 + reg.mtime, .word));
    try testing.expectEqual(@as(u64, 0x1234), bus.read(0x200_0000 + reg.mtime + 4, .word));
}

test "the timer is due once the time passes what the guest asked for" {
    var clock: Fixed = .{ .at = 100 };
    var clint: Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    var devices = [_]Bus.Device{clint.device(0x200_0000)};
    var bus: Bus = .{ .devices = &devices };

    // Nothing is due before the guest asks for anything. A timer that fires at reset would
    // interrupt a firmware that has not written its handler yet.
    try std.testing.expect(!clint.pending(0).timer);

    bus.write(0x200_0000 + reg.mtimecmp, .double, 200);
    try std.testing.expect(!clint.pending(0).timer);

    clock.at = 200;
    try std.testing.expect(clint.pending(0).timer);
}

test "a deadline written in two halves composes into the whole" {
    var clock: Fixed = .{ .at = 0x1_0000 };
    var clint: Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    var devices = [_]Bus.Device{clint.device(0x200_0000)};
    var bus: Bus = .{ .devices = &devices };

    bus.write(0x200_0000 + reg.mtimecmp, .double, 0x2_0000);
    try std.testing.expect(!clint.pending(0).timer);

    // The low half, then the high half, which is how firmware with no sixty four bit store moves
    // a deadline. Each access reaches its own half and leaves the other one alone.
    bus.write(0x200_0000 + reg.mtimecmp, .word, 0x5000);
    bus.write(0x200_0000 + reg.mtimecmp + 4, .word, 0x1);
    try testing.expectEqual(@as(u64, 0x1_0000_5000), bus.read(0x200_0000 + reg.mtimecmp, .double));
    try testing.expectEqual(@as(u64, 0x1), bus.read(0x200_0000 + reg.mtimecmp + 4, .word));
    try std.testing.expect(!clint.pending(0).timer);
}

test "a hart sends itself a software interrupt and takes it back" {
    var clock: Fixed = .{};
    var clint: Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    var devices = [_]Bus.Device{clint.device(0x200_0000)};
    var bus: Bus = .{ .devices = &devices };

    try std.testing.expect(!clint.pending(0).software);
    bus.write(0x200_0000 + reg.msip, .word, 1);
    try std.testing.expect(clint.pending(0).software);
    try testing.expectEqual(@as(u64, 1), bus.read(0x200_0000 + reg.msip, .word));

    bus.write(0x200_0000 + reg.msip, .word, 0);
    try std.testing.expect(!clint.pending(0).software);
}

test "a guest cannot set the machine's time" {
    var clock: Fixed = .{ .at = 500 };
    var clint: Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    var devices = [_]Bus.Device{clint.device(0x200_0000)};
    var bus: Bus = .{ .devices = &devices };

    // Whoever runs the cpu counts the time, so a write here changes nothing and the guest keeps
    // the sense of time its own work earned.
    bus.write(0x200_0000 + reg.mtime, .double, 9_000_000);

    try testing.expectEqual(@as(u64, 500), bus.read(0x200_0000 + reg.mtime, .double));
}

test "only the first byte of the software interrupt register carries the bit" {
    var clock: Fixed = .{};
    var clint: Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    var devices = [_]Bus.Device{clint.device(0x200_0000)};
    var bus: Bus = .{ .devices = &devices };

    bus.write(0x200_0000 + reg.msip + 1, .byte, 1);
    try std.testing.expect(!clint.pending(0).software);
    try testing.expectEqual(@as(u64, 0), bus.read(0x200_0000 + reg.msip + 1, .byte));

    bus.write(0x200_0000 + reg.msip, .byte, 1);
    try std.testing.expect(clint.pending(0).software);
    try testing.expectEqual(@as(u64, 0), bus.read(0x200_0000 + reg.msip + 2, .byte));
}
