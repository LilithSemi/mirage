//! The state a virtio device shares with its driver.
//!
//! A register file says where each part of this sits. There is one for memory mapped devices and
//! one for PCI functions, and both reach the same state.
//!
//! Every value written here comes from the guest. A queue size larger than the device supports or a
//! doorbell for a queue that does not exist is recoverable, and none of them assert.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("../Bus.zig");
const Queue = @import("Queue.zig");

const Transport = @This();

/// The largest ring a device will accept. A driver asks for no more than this.
pub const queue_size_max = 256;

/// Why the interrupt was raised. A driver reads this to know whether to look at a queue or at the
/// configuration space.
const interrupt_used_buffer = 1;
const interrupt_config_changed = 2;

/// What a device has to tell the driver about.
pub const Cause = union(enum) { queue: u16, config };

/// For a register file that sends a message for each cause rather than holding a line.
pub const Signal = struct {
    ctx: *anyopaque,
    raised: *const fn (ctx: *anyopaque, cause: Cause) void,
};

device_id: u32,
device_features: u64,
config: []u8,
/// Where in the configuration space the guest may start writing. A device whose configuration is all
/// its own leaves this null. The balloon does not: the guest reports there how many pages it really
/// gave back, and that field is its to write.
config_writable_from: ?usize = null,

/// The queues this device has. A device with one is given a slice of one, and the selector the
/// driver writes chooses among them.
queues: []Queue,
/// Which queue the queue registers name. The driver chooses it, so every use of it is bounds
/// checked rather than trusted.
queue_sel: u32 = 0,
status: u32 = 0,
interrupt_status: u32 = 0,
device_features_sel: u32 = 0,
driver_features_sel: u32 = 0,
driver_features: u64 = 0,
/// Which queues the driver rang, one bit each, because it can ring more than one before the device
/// looks. The device above clears a bit when it serves that queue.
notified: u32 = 0,
signal: ?Signal = null,
/// Set by a reset, for a device that holds more than its queues. The device clears it.
reset: bool = false,

/// The queue the selector names, or nothing when the driver named one that does not exist. A driver
/// is allowed to be wrong, so this is never an assertion.
pub fn selected(self: *Transport) ?*Queue {
    if (self.queue_sel >= self.queues.len) return null;
    return &self.queues[self.queue_sel];
}

/// Take a doorbell. A number this device has no queue for is ignored.
pub fn ring(self: *Transport, index: u64) void {
    if (index >= self.queues.len or index >= 32) return;
    self.notified |= @as(u32, 1) << @intCast(index);
}

/// Whether the driver rang this queue since the device last served it.
pub fn rang(self: *const Transport, index: usize) bool {
    if (index >= 32) return false;
    return self.notified & (@as(u32, 1) << @intCast(index)) != 0;
}

/// Say this queue has been served. What the driver rings next is a new doorbell.
pub fn served(self: *Transport, index: usize) void {
    if (index >= 32) return;
    self.notified &= ~(@as(u32, 1) << @intCast(index));
}

/// Say a queue was used. A register file with a line leaves the caller to move it.
pub fn raise(self: *Transport, queue: u16) void {
    self.interrupt_status |= interrupt_used_buffer;
    if (self.signal) |to| to.raised(to.ctx, .{ .queue = queue });
}

/// Say the configuration space changed. A guest that is never told this never looks, so a device
/// whose configuration the VMM moves has to say so.
pub fn raiseConfig(self: *Transport) void {
    self.interrupt_status |= interrupt_config_changed;
    if (self.signal) |to| to.raised(to.ctx, .config);
}

/// Store the status the driver wrote. Zero is a reset.
pub fn setStatus(self: *Transport, value: u32) void {
    self.status = value;
    if (value != 0) return;

    for (self.queues) |*queue| queue.* = .{ .size = 0, .descriptor = 0, .available = 0, .used = 0 };
    self.queue_sel = 0;
    self.device_features_sel = 0;
    self.driver_features_sel = 0;
    self.driver_features = 0;
    self.notified = 0;
    self.interrupt_status = 0;
    self.reset = true;
}

/// The configuration space holds fields of several widths, so how wide the access is matters. A
/// driver reading a 64 bit field in one go must not get only half of it.
pub fn readConfig(self: *const Transport, at: u64, size: Bus.Size) u64 {
    const width: u64 = @backingInt(size);
    if (at >= self.config.len or width > self.config.len - at) return 0;

    var value: u64 = 0;
    for (0..width) |index| {
        value |= @as(u64, self.config[@intCast(at + index)]) << @intCast(index * 8);
    }
    return value;
}

/// The guest may write the part of the configuration space the device says is its own, and nothing
/// else. A device whose whole configuration is writable lets a guest tell it things it decided
/// itself.
pub fn writeConfig(self: *Transport, at: u64, size: Bus.Size, value: u64) void {
    const from = self.config_writable_from orelse return;
    const width: u64 = @backingInt(size);
    if (at < from or at >= self.config.len or width > self.config.len - at) return;

    for (0..width) |index| {
        self.config[@intCast(at + index)] = @truncate(value >> @intCast(index * 8));
    }
}

test "a reset forgets the queues and the doorbells" {
    var queues: [1]Queue = @splat(.{ .size = 8, .descriptor = 1, .available = 2, .used = 3 });
    var transport: Transport = .{ .device_id = 2, .device_features = 0, .config = &.{}, .queues = &queues };
    queues[0].ready = true;
    queues[0].last_available = 5;
    transport.ring(0);
    transport.raise(0);

    transport.setStatus(0);

    try std.testing.expect(!queues[0].ready);
    try testing.expectEqual(@as(u16, 0), queues[0].last_available);
    try std.testing.expect(!transport.rang(0));
    try testing.expectEqual(@as(u32, 0), transport.interrupt_status);
}
