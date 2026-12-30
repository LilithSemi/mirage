//! The incoming MSI controller of the RISC-V AIA for one hart, with a machine and a supervisor
//! interrupt file and no guest files. It follows Harbor's `HarborImsic`.
//!
//! A device sends an interrupt as a write to the page of a file. The hart reaches the file's
//! registers through its `*iselect`, `*ireg` and `*topei` CSRs.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const Imsic = @This();

/// Identities 1 to this one exist in each file.
pub const max_id = 63;

/// The window of one file.
pub const len = 0x1000;

pub const select = struct {
    pub const eidelivery = 0x70;
    pub const eithreshold = 0x72;
    pub const eip = 0x80;
    pub const eie = 0xc0;
};

pub const Level = enum { supervisor, machine };

pub const File = struct {
    delivery: bool = false,
    threshold: u6 = 0,
    pending: u64 = 0,
    enabled: u64 = 0,

    pub fn receive(self: *File, id: u64) void {
        if (id == 0 or id > max_id) return;
        self.pending |= @as(u64, 1) << @intCast(id);
    }

    /// The lowest pending and enabled identity that passes the threshold, or zero.
    pub fn top(self: *const File) u6 {
        const ready = self.pending & self.enabled;
        if (ready == 0) return 0;
        const id: u6 = @intCast(@ctz(ready));
        return if (self.threshold == 0 or id < self.threshold) id else 0;
    }

    /// The external interrupt line into the hart.
    pub fn line(self: *const File) bool {
        return self.delivery and self.top() != 0;
    }

    /// The value of `*topei`: the identity, and the same number as its priority.
    pub fn topei(self: *const File) u64 {
        const id: u64 = self.top();
        return id << 16 | id;
    }

    /// A write of `*topei` takes the identity that a read of it gives.
    pub fn claim(self: *File) void {
        const id = self.top();
        if (id != 0) self.pending &= ~(@as(u64, 1) << id);
    }

    /// The register `isel` names, or null when the access is an illegal instruction.
    pub fn read(self: *const File, isel: u8) ?u64 {
        if (isel < select.eidelivery) return null;
        if (isel == select.eidelivery) return @intFromBool(self.delivery);
        if (isel == select.eithreshold) return self.threshold;
        if (isel < select.eip) return 0;
        // With 64 bit registers the odd ones do not exist.
        if (isel & 1 != 0) return null;
        return switch (isel) {
            select.eip => self.pending,
            select.eie => self.enabled,
            else => 0,
        };
    }

    /// False when the access is an illegal instruction.
    pub fn write(self: *File, isel: u8, value: u64) bool {
        if (self.read(isel) == null) return false;
        // Identity zero does not exist.
        const ids = value & ~@as(u64, 1);
        switch (isel) {
            select.eidelivery => self.delivery = value & 1 != 0,
            select.eithreshold => self.threshold = @truncate(value),
            select.eip => self.pending = ids,
            select.eie => self.enabled = ids,
            else => {},
        }
        return true;
    }
};

supervisor: File = .{},
machine: File = .{},

pub fn file(self: *Imsic, level: Level) *File {
    return switch (level) {
        .supervisor => &self.supervisor,
        .machine => &self.machine,
    };
}

/// The page a device writes to send an identity to the file at `level`.
pub fn device(self: *Imsic, level: Level, base: u64) Bus.Device {
    return .{
        .base = base,
        .len = len,
        .ctx = self.file(level),
        .vtable = &.{ .read = Imsic.read, .write = Imsic.write },
    };
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    _ = .{ ctx, offset, size };
    return 0;
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    _ = size;
    const self: *File = @ptrCast(@alignCast(ctx));
    const word: u32 = @truncate(value);
    // `seteipnum_le` and `seteipnum_be`.
    switch (offset) {
        0 => self.receive(word),
        4 => self.receive(@byteSwap(word)),
        else => {},
    }
}

test "a write to the page of a file makes the identity pending there alone" {
    var imsic: Imsic = .{};
    var devices = [_]Bus.Device{ imsic.device(.machine, 0x2400_0000), imsic.device(.supervisor, 0x2800_0000) };
    var bus: Bus = .{ .devices = &devices };

    bus.write(0x2800_0000, .word, 5);
    bus.write(0x2800_0004, .word, 0x0700_0000);
    try testing.expectEqual(@as(u64, 1 << 5 | 1 << 7), imsic.supervisor.pending);
    try testing.expectEqual(@as(u64, 0), imsic.machine.pending);

    bus.write(0x2400_0000, .word, 0);
    bus.write(0x2400_0000, .word, max_id + 1);
    try testing.expectEqual(@as(u64, 0), imsic.machine.pending);
}

test "the lowest enabled identity wins and the line needs delivery" {
    var one: File = .{};
    one.receive(9);
    one.receive(5);
    try testing.expectEqual(@as(u64, 0), one.topei());

    try std.testing.expect(one.write(select.eie, 1 << 5 | 1 << 9));
    try testing.expectEqual(@as(u64, 0x5_0005), one.topei());
    try std.testing.expect(!one.line());
    try std.testing.expect(one.write(select.eidelivery, 1));
    try std.testing.expect(one.line());

    one.claim();
    try testing.expectEqual(@as(u64, 0x9_0009), one.topei());
    // A threshold lets through the identities below it.
    try std.testing.expect(one.write(select.eithreshold, 9));
    try std.testing.expect(!one.line());
    try std.testing.expect(one.write(select.eithreshold, 10));
    try std.testing.expect(one.line());
}

test "the registers that do not exist are illegal or read zero" {
    var one: File = .{};
    try testing.expectEqual(@as(?u64, null), one.read(0x6f));
    try testing.expectEqual(@as(?u64, null), one.read(select.eip + 1));
    try testing.expectEqual(@as(?u64, null), one.read(select.eie + 1));
    try testing.expectEqual(@as(?u64, 0), one.read(0x71));
    try testing.expectEqual(@as(?u64, 0), one.read(0x7f));

    try std.testing.expect(one.write(select.eip + 2, std.math.maxInt(u64)));
    try testing.expectEqual(@as(?u64, 0), one.read(select.eip + 2));
    try std.testing.expect(one.write(select.eip, std.math.maxInt(u64)));
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64) - 1), one.read(select.eip));
    try std.testing.expect(!one.write(0x30, 1));
}
