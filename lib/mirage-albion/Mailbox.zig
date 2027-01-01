//! The mailbox between the host and the enclave, as `mailbox_channel.dart` of Albion has it.

const std = @import("std");
const testing = @import("mirage-testing");

const Mailbox = @This();

pub const max_channels = 4;
pub const channel_size = 0x2000;
const words = 1024;
const id = 0x314D_4241;

pub const Side = enum { host, core };

pub const Channel = struct {
    buffer: [words]u32 = @splat(0),
    owned_by_core: bool = false,
    reply_waits: bool = false,
    restarted: bool = true,
    bad_length: bool = false,
    bad_write: bool = false,
    closed: bool = false,
    length: u13 = 0,
    enable: bool = false,

    fn status(self: *const Channel) u32 {
        var value: u32 = 0;
        const flags = [_]bool{ self.owned_by_core, self.reply_waits, self.restarted, self.bad_length, self.bad_write };
        for (flags, 0..) |flag, i| value |= @as(u32, @intFromBool(flag)) << @intCast(i);
        return value | @as(u32, @intFromBool(self.closed)) << 6;
    }

    fn fits(self: *const Channel) bool {
        return self.length >= 8 and self.length <= 4 * words;
    }

    fn read(self: *const Channel, side: Side, offset: u32) u32 {
        const has = self.owned_by_core == (side == .core);
        const word = offset >> 2 & (words - 1);
        if (offset & 0x1000 != 0) return if (has) self.buffer[word] else 0;
        return switch (word) {
            0 => id,
            1 => self.status(),
            2 => if (has) self.length else 0,
            4 => if (side == .host) @intFromBool(self.enable) else 0,
            else => 0,
        };
    }

    fn write(self: *Channel, side: Side, offset: u32, value: u32, full: bool) void {
        const has = self.owned_by_core == (side == .core);
        const word = offset >> 2 & (words - 1);
        if (offset & 0x1000 != 0) {
            if (!has) return;
            if (full) self.buffer[word] = value else self.bad_write = true;
            return;
        }
        if (!full) return;
        switch (word) {
            1 => if (side == .host) {
                if (value & 1 << 1 != 0) self.reply_waits = false;
                if (value & 1 << 2 != 0) self.restarted = false;
                if (value & 1 << 3 != 0) self.bad_length = false;
                if (value & 1 << 4 != 0) self.bad_write = false;
            },
            2 => if (has) {
                self.length = std.math.cast(u13, value) orelse std.math.maxInt(u13);
            },
            3 => self.control(side, value),
            4 => if (side == .host) {
                self.enable = value & 1 != 0;
            },
            else => {},
        }
    }

    fn control(self: *Channel, side: Side, value: u32) void {
        const has = self.owned_by_core == (side == .core);
        if (value & 1 != 0 and has and (side == .core or !self.closed)) {
            if (!self.fits()) {
                self.bad_length = true;
            } else if (side == .host) {
                self.owned_by_core = true;
                self.reply_waits = false;
                self.bad_length = false;
                self.bad_write = false;
            } else {
                self.owned_by_core = false;
                self.reply_waits = true;
            }
        }
        if (side == .core and value & 2 != 0) {
            self.owned_by_core = false;
            self.reply_waits = false;
            self.closed = true;
            self.length = 0;
            @memset(&self.buffer, 0);
        }
    }
};

channels: [max_channels]Channel = @splat(.{}),
count: u3,

/// A channel that does not exist reads as 0.
pub fn read(self: *const Mailbox, side: Side, offset: u32) u32 {
    const channel = offset / channel_size;
    if (channel >= self.count) return 0;
    return self.channels[channel].read(side, offset % channel_size);
}

pub fn write(self: *Mailbox, side: Side, offset: u32, value: u32, full: bool) void {
    const channel = offset / channel_size;
    if (channel >= self.count) return;
    self.channels[channel].write(side, offset % channel_size, value, full);
}

pub fn coreInterrupt(self: *const Mailbox) bool {
    for (self.channels[0..self.count]) |*channel| {
        if (channel.owned_by_core) return true;
    }
    return false;
}

pub fn hostInterrupt(self: *const Mailbox, channel: u3) bool {
    const it = &self.channels[channel];
    return it.enable and (it.reply_waits or it.restarted or it.closed);
}

test "one side owns the buffer at a time" {
    var mailbox: Mailbox = .{ .count = 2 };
    mailbox.write(.host, 0x1000, 0x1234, true);
    mailbox.write(.host, 0x8, 8, true);
    mailbox.write(.host, 0xc, 1, true);
    try std.testing.expect(mailbox.coreInterrupt());
    try testing.expectEqual(@as(u32, 0), mailbox.read(.host, 0x1000));
    mailbox.write(.host, 0x1000, 0x5678, true);
    try testing.expectEqual(@as(u32, 0x1234), mailbox.read(.core, 0x1000));

    mailbox.write(.core, 0xc, 1, true);
    try testing.expectEqual(@as(u32, 0b110), mailbox.read(.host, 0x4));
    try testing.expectEqual(@as(u32, 0x1234), mailbox.read(.host, 0x1000));
}

test "a bad length does not send, and a closed channel takes no send" {
    var mailbox: Mailbox = .{ .count = 1 };
    mailbox.write(.host, 0x8, 4, true);
    mailbox.write(.host, 0xc, 1, true);
    try std.testing.expect(!mailbox.coreInterrupt());
    try std.testing.expect(mailbox.read(.host, 0x4) & 1 << 3 != 0);

    mailbox.write(.core, 0xc, 2, true);
    mailbox.write(.host, 0x8, 8, true);
    mailbox.write(.host, 0xc, 1, true);
    try std.testing.expect(!mailbox.coreInterrupt());
    try testing.expectEqual(@as(u32, 0), mailbox.read(.host, channel_size + 4));
}
