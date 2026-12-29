//! A virtio device as a PCI function, the modern layout with message signalled interrupts.
//!
//! One region holds every register block, and vendor capabilities in config space say where each
//! one sits. There is no interrupt line: a cause becomes one message, or a pending bit while the
//! guest holds that vector masked.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("../Bus.zig");
const PciHost = @import("../PciHost.zig");
const Queue = @import("Queue.zig");
const Transport = @import("Transport.zig");

const Pci = @This();

/// Where a message goes. The requester id is the bus, device and function of the sender.
pub const Msi = struct {
    ctx: *anyopaque,
    send: *const fn (ctx: *anyopaque, requester: u16, address: u64, data: u32) void,
};

/// One vector for the configuration and one for each queue.
pub const max_vectors = 9;

/// What a vector register holds when the driver uses none.
const no_vector: u16 = 0xffff;

pub const bar_size = 0x8000;

const block = struct {
    const common = 0x0000;
    const isr = 0x1000;
    const device = 0x2000;
    const notify = 0x3000;
    const table = 0x4000;
    const pending = 0x5000;
    const len = 0x1000;
};

const notify_multiplier = 4;
const bus_master: u16 = 1 << 2;

const Entry = struct {
    address: u64 = 0,
    data: u32 = 0,
    control: u32 = 1,
};

transport: *Transport,
host: *const PciHost,
slot: usize,
at: PciHost.Address,
msi: Msi,
vectors: u16,
table: [max_vectors]Entry = @splat(.{}),
pending: u16 = 0,
config_vector: u16 = no_vector,
queue_vectors: [max_vectors - 1]u16 = @splat(no_vector),
capabilities: [4][18]u8 = undefined,
bodies: [4][]const u8 = undefined,

/// Offer the device on the bus. Returns false where the bridge has no room for it. `self` must not
/// move after this, because the bridge and the transport point into it.
pub fn attach(self: *Pci, transport: *Transport, host: *PciHost, at: PciHost.Address, msi: Msi) bool {
    std.debug.assert(transport.queues.len < max_vectors);
    self.* = .{
        .transport = transport,
        .host = host,
        .slot = 0,
        .at = at,
        .msi = msi,
        .vectors = @intCast(transport.queues.len + 1),
    };
    self.describe();

    const id: u16 = @intCast(transport.device_id);
    const added = host.add(.{
        .at = at,
        .vendor = 0x1af4,
        .device = 0x1040 + id,
        .class = switch (id) {
            1 => 0x02,
            2 => 0x01,
            16 => 0x03,
            else => 0xff,
        },
        .subclass = if (id == 16) 0x80 else 0,
        .revision = 1,
        .subsystem_vendor = 0x1af4,
        .subsystem_device = 0x40 + id,
        .regions = .{ .{ .size = bar_size, .wide = true }, .{}, .{}, .{}, .{}, .{} },
        .handler = .{ .ctx = self, .vtable = &.{ .read = read, .write = write, .configured = configured } },
        .capabilities = .{
            .msix = .{
                .vectors = @intCast(self.vectors),
                .bar = 0,
                .table = block.table,
                .pending = block.pending,
            },
            .vendor = &self.bodies,
        },
    });
    if (!added) return false;

    self.slot = host.slotAt(at).?;
    transport.signal = .{ .ctx = self, .raised = raised };
    return true;
}

/// The capabilities that say where each register block is. Each is its length, its type, the region,
/// three bytes nothing uses, the offset and the size. The notify one adds its multiplier.
fn describe(self: *Pci) void {
    const layout = [4]struct { kind: u8, offset: u32 }{
        .{ .kind = 1, .offset = block.common },
        .{ .kind = 2, .offset = block.notify },
        .{ .kind = 3, .offset = block.isr },
        .{ .kind = 4, .offset = block.device },
    };
    for (layout, &self.capabilities, &self.bodies) |each, *body, *slice| {
        const extra: usize = if (each.kind == 2) 4 else 0;
        @memset(body, 0);
        body[0] = @intCast(16 + extra);
        body[1] = each.kind;
        std.mem.writeInt(u32, body[6..10], each.offset, .little);
        std.mem.writeInt(u32, body[10..14], block.len, .little);
        if (extra != 0) std.mem.writeInt(u32, body[14..18], notify_multiplier, .little);
        slice.* = body[0 .. 14 + extra];
    }
}

fn raised(ctx: *anyopaque, cause: Transport.Cause) void {
    const self: *Pci = @ptrCast(@alignCast(ctx));
    switch (cause) {
        .config => self.deliver(self.config_vector),
        .queue => |index| if (index < self.queue_vectors.len) self.deliver(self.queue_vectors[index]),
    }
}

fn deliver(self: *Pci, vector: u16) void {
    if (vector >= self.vectors) return;
    const held = self.host.state[self.slot];
    if (held.msix_control & PciHost.msix_enable == 0) return;

    const bit = @as(u16, 1) << @intCast(vector);
    const entry = self.table[vector];
    // A message is a memory write, so it also waits for bus mastering.
    if (held.msix_control & PciHost.msix_function_mask != 0 or entry.control & 1 != 0 or
        held.command & bus_master == 0)
    {
        self.pending |= bit;
        return;
    }
    self.pending &= ~bit;
    const requester = @as(u16, self.at.device) << 3 | self.at.function;
    self.msi.send(self.msi.ctx, requester, entry.address, entry.data);
}

fn configured(ctx: *anyopaque) void {
    const self: *Pci = @ptrCast(@alignCast(ctx));
    for (0..self.vectors) |vector| {
        if (self.pending & (@as(u16, 1) << @intCast(vector)) != 0) self.deliver(@intCast(vector));
    }
}

fn read(ctx: *anyopaque, region: usize, offset: u64, size: Bus.Size) u64 {
    const self: *Pci = @ptrCast(@alignCast(ctx));
    if (region != 0) return 0;

    const at = offset % block.len;
    return switch (offset - at) {
        block.common => self.readCommon(at),
        block.isr => blk: {
            defer self.transport.interrupt_status = 0;
            break :blk self.transport.interrupt_status;
        },
        block.device => self.transport.readConfig(at, size),
        block.table => self.readTable(at, size),
        block.pending => if (at == 0) self.pending else 0,
        else => 0,
    };
}

fn write(ctx: *anyopaque, region: usize, offset: u64, size: Bus.Size, value: u64) void {
    const self: *Pci = @ptrCast(@alignCast(ctx));
    if (region != 0) return;

    const at = offset % block.len;
    switch (offset - at) {
        block.common => self.writeCommon(at, value),
        block.device => self.transport.writeConfig(at, size, value),
        block.notify => self.transport.ring(at / notify_multiplier),
        block.table => self.writeTable(at, size, value),
        else => {},
    }
}

fn readTable(self: *const Pci, at: u64, size: Bus.Size) u64 {
    const index = at / 16;
    if (index >= self.vectors) return 0;
    const entry = self.table[@intCast(index)];
    return switch (at % 16) {
        0 => if (size == .double) entry.address else @as(u32, @truncate(entry.address)),
        4 => entry.address >> 32,
        8 => if (size == .double) @as(u64, entry.control) << 32 | entry.data else entry.data,
        12 => entry.control,
        else => 0,
    };
}

fn writeTable(self: *Pci, at: u64, size: Bus.Size, value: u64) void {
    const index = at / 16;
    if (index >= self.vectors) return;
    const entry = &self.table[@intCast(index)];
    const low: u32 = @truncate(value);
    const high: u32 = @truncate(value >> 32);
    switch (at % 16) {
        0 => entry.address = if (size == .double) value else setLow(entry.address, low),
        4 => entry.address = setHigh(entry.address, low),
        8 => {
            entry.data = low;
            if (size == .double) entry.control = high;
        },
        12 => entry.control = low,
        else => {},
    }
    configured(self);
}

fn setLow(value: u64, low: u32) u64 {
    return (value & 0xffff_ffff_0000_0000) | low;
}

fn setHigh(value: u64, high: u32) u64 {
    return (value & 0x0000_0000_ffff_ffff) | (@as(u64, high) << 32);
}

fn half(value: u64, selector: u32) u32 {
    return switch (selector) {
        0 => @truncate(value),
        1 => @truncate(value >> 32),
        else => 0,
    };
}

/// The registers of the common configuration, at the offsets the virtio specification gives.
const common = struct {
    const device_feature_select = 0x00;
    const device_feature = 0x04;
    const driver_feature_select = 0x08;
    const driver_feature = 0x0c;
    const config_msix_vector = 0x10;
    const num_queues = 0x12;
    const device_status = 0x14;
    const queue_select = 0x16;
    const queue_size = 0x18;
    const queue_msix_vector = 0x1a;
    const queue_enable = 0x1c;
    const queue_notify_off = 0x1e;
    const queue_desc = 0x20;
    const queue_driver = 0x28;
    const queue_device = 0x30;
};

fn readCommon(self: *Pci, at: u64) u64 {
    const transport = self.transport;
    const queue = transport.selected();
    return switch (at) {
        common.device_feature_select => transport.device_features_sel,
        common.device_feature => half(transport.device_features, transport.device_features_sel),
        common.driver_feature_select => transport.driver_features_sel,
        common.driver_feature => half(transport.driver_features, transport.driver_features_sel),
        common.config_msix_vector => self.config_vector,
        common.num_queues => transport.queues.len,
        common.device_status => transport.status,
        common.queue_select => transport.queue_sel,
        // Zero says there is no such queue. A queue the driver has not sized offers the most.
        common.queue_size => if (queue) |each|
            (if (each.size == 0) Transport.queue_size_max else each.size)
        else
            0,
        common.queue_msix_vector => if (queue != null) self.queue_vectors[transport.queue_sel] else no_vector,
        common.queue_enable => @intFromBool(if (queue) |each| each.ready else false),
        common.queue_notify_off => transport.queue_sel,
        common.queue_desc => if (queue) |each| each.descriptor else 0,
        common.queue_desc + 4 => if (queue) |each| each.descriptor >> 32 else 0,
        common.queue_driver => if (queue) |each| each.available else 0,
        common.queue_driver + 4 => if (queue) |each| each.available >> 32 else 0,
        common.queue_device => if (queue) |each| each.used else 0,
        common.queue_device + 4 => if (queue) |each| each.used >> 32 else 0,
        else => 0,
    };
}

fn writeCommon(self: *Pci, at: u64, value: u64) void {
    const transport = self.transport;
    const word: u32 = @truncate(value);
    switch (at) {
        common.device_feature_select => transport.device_features_sel = word,
        common.driver_feature_select => transport.driver_features_sel = word,
        common.driver_feature => switch (transport.driver_features_sel) {
            0 => transport.driver_features = setLow(transport.driver_features, word),
            1 => transport.driver_features = setHigh(transport.driver_features, word),
            else => {},
        },
        common.config_msix_vector => self.config_vector = self.vectorOrNone(word),
        common.device_status => {
            transport.setStatus(word & 0xff);
            if (word & 0xff == 0) self.reset();
        },
        common.queue_select => transport.queue_sel = word & 0xffff,
        common.queue_msix_vector => if (transport.selected() != null) {
            self.queue_vectors[transport.queue_sel] = self.vectorOrNone(word);
        },
        else => if (transport.selected()) |queue| writeQueue(queue, at, word),
    }
}

fn writeQueue(queue: *Queue, at: u64, word: u32) void {
    switch (at) {
        common.queue_size => if (word != 0 and word <= Transport.queue_size_max) {
            queue.size = @intCast(word);
        },
        common.queue_enable => queue.ready = word != 0,
        common.queue_desc => queue.descriptor = setLow(queue.descriptor, word),
        common.queue_desc + 4 => queue.descriptor = setHigh(queue.descriptor, word),
        common.queue_driver => queue.available = setLow(queue.available, word),
        common.queue_driver + 4 => queue.available = setHigh(queue.available, word),
        common.queue_device => queue.used = setLow(queue.used, word),
        common.queue_device + 4 => queue.used = setHigh(queue.used, word),
        else => {},
    }
}

/// A vector the function does not have reads back as none, which tells the driver it was refused.
fn vectorOrNone(self: *const Pci, value: u32) u16 {
    const vector: u16 = @truncate(value);
    return if (vector < self.vectors) vector else no_vector;
}

fn reset(self: *Pci) void {
    self.config_vector = no_vector;
    self.queue_vectors = @splat(no_vector);
    self.pending = 0;
}

const window_at = 0x1000_0000;

/// A bridge, one function, and a driver's view of them.
const Fixture = struct {
    queues: [2]Queue = @splat(.{ .size = 0, .descriptor = 0, .available = 0, .used = 0 }),
    config: [8]u8 = .{ 7, 0, 0, 0, 0, 0, 0, 0 },
    transport: Transport = undefined,
    host: PciHost = .{},
    window: PciHost.Window = undefined,
    function: Pci = undefined,
    devices: [2]Bus.Device = undefined,
    bus: Bus = undefined,
    sent: usize = 0,
    requester: u16 = 0,
    address: u64 = 0,
    data: u32 = 0,
    msix_at: u64 = 0,

    fn init(self: *Fixture) !void {
        self.transport = .{ .device_id = 2, .device_features = 1 << 32, .config = &self.config, .queues = &self.queues };
        try std.testing.expect(self.function.attach(&self.transport, &self.host, .{ .device = 2 }, .{
            .ctx = self,
            .send = record,
        }));
        self.window = .{ .host = &self.host, .at = window_at };
        self.devices = .{ self.host.device(0), self.window.device(bar_size) };
        self.bus = .{ .devices = &self.devices };

        self.bus.write(self.ecam(0x10), .word, window_at);
        self.bus.write(self.ecam(0x14), .word, 0);
        self.bus.write(self.ecam(0x04), .half, 0x6);
        self.msix_at = self.bus.read(self.ecam(0x34), .byte);
    }

    fn record(ctx: *anyopaque, requester: u16, address: u64, data: u32) void {
        const self: *Fixture = @ptrCast(@alignCast(ctx));
        self.sent += 1;
        self.requester = requester;
        self.address = address;
        self.data = data;
    }

    fn ecam(_: *const Fixture, reg: u64) u64 {
        return (2 << 15) | reg;
    }

    fn put(self: *Fixture, offset: u64, size: Bus.Size, value: u64) void {
        self.bus.write(window_at + offset, size, value);
    }

    fn get(self: *Fixture, offset: u64, size: Bus.Size) u64 {
        return self.bus.read(window_at + offset, size);
    }

    /// Turn messages on and give queue zero vector one.
    fn enable(self: *Fixture) void {
        self.bus.write(self.ecam(self.msix_at + 2), .half, PciHost.msix_enable);
        self.put(block.table + 16, .word, 0x0808_0040);
        self.put(block.table + 20, .word, 0);
        self.put(block.table + 24, .word, 7);
        self.put(block.table + 28, .word, 0);
        self.put(common.queue_select, .half, 0);
        self.put(common.queue_msix_vector, .half, 1);
    }
};

test "a used queue sends the message the driver set for it" {
    var f: Fixture = .{};
    try f.init();
    f.enable();

    f.transport.raise(0);

    try testing.expectEqual(@as(usize, 1), f.sent);
    try testing.expectEqual(@as(u16, 2 << 3), f.requester);
    try testing.expectEqual(@as(u64, 0x0808_0040), f.address);
    try testing.expectEqual(@as(u32, 7), f.data);
}

test "a masked vector waits until the guest unmasks it" {
    var f: Fixture = .{};
    try f.init();
    f.enable();
    f.put(block.table + 28, .word, 1);

    f.transport.raise(0);
    try testing.expectEqual(@as(usize, 0), f.sent);
    try testing.expectEqual(@as(u64, 0b10), f.get(block.pending, .word));

    f.put(block.table + 28, .word, 0);
    try testing.expectEqual(@as(usize, 1), f.sent);
    try testing.expectEqual(@as(u64, 0), f.get(block.pending, .word));
}

test "a masked function holds every message" {
    var f: Fixture = .{};
    try f.init();
    f.enable();
    f.bus.write(f.ecam(f.msix_at + 2), .half, PciHost.msix_enable | PciHost.msix_function_mask);

    f.transport.raise(0);
    try testing.expectEqual(@as(usize, 0), f.sent);

    f.bus.write(f.ecam(f.msix_at + 2), .half, PciHost.msix_enable);
    try testing.expectEqual(@as(usize, 1), f.sent);
}

test "a queue with no vector and a vector out of range send nothing" {
    var f: Fixture = .{};
    try f.init();
    f.enable();

    f.put(common.queue_msix_vector, .half, 40);
    try testing.expectEqual(@as(u64, no_vector), f.get(common.queue_msix_vector, .half));
    f.transport.raise(0);
    f.transport.raise(1);

    try testing.expectEqual(@as(usize, 0), f.sent);
}

test "a driver sets up a queue and rings it" {
    var f: Fixture = .{};
    try f.init();

    try testing.expectEqual(@as(u64, 2), f.get(common.num_queues, .half));
    f.put(common.device_feature_select, .word, 1);
    try testing.expectEqual(@as(u64, 1), f.get(common.device_feature, .word));
    try testing.expectEqual(@as(u64, 7), f.get(block.device, .word));

    f.put(common.queue_select, .half, 1);
    f.put(common.queue_size, .half, 8);
    f.put(common.queue_desc, .word, 0x1000);
    f.put(common.queue_desc + 4, .word, 1);
    f.put(common.queue_driver, .word, 0x2000);
    f.put(common.queue_device, .word, 0x3000);
    f.put(common.queue_enable, .half, 1);
    const off = f.get(common.queue_notify_off, .half);
    f.put(block.notify + off * notify_multiplier, .half, 1);

    try testing.expectEqual(@as(u16, 8), f.queues[1].size);
    try testing.expectEqual(@as(u64, 0x1_0000_1000), f.queues[1].descriptor);
    try testing.expectEqual(@as(u64, 0x2000), f.queues[1].available);
    try testing.expectEqual(@as(u64, 0x3000), f.queues[1].used);
    try std.testing.expect(f.queues[1].ready);
    try std.testing.expect(f.transport.rang(1));
}

test "a reset takes the vectors away" {
    var f: Fixture = .{};
    try f.init();
    f.enable();

    f.put(common.device_status, .byte, 0);

    try testing.expectEqual(@as(u64, no_vector), f.get(common.queue_msix_vector, .half));
}
