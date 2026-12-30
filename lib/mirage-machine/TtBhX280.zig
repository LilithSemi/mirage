//! A guest on the four X280 harts of a Blackhole L2CPU tile. Its devices are here, and firmware on
//! the harts passes each access to them through the mailbox of the tile.
//!
//! Who owns the card gives the mailbox and the guest memory, and starts the firmware. `Runner` does
//! that for a real one.

const std = @import("std");
const core = @import("mirage-core");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const Backend = @import("mirage-tt").Backend;
const mailbox = @import("tenstorrent-mailbox");
const GuestMemory = @import("mirage-memory").GuestMemory;

const Tile = riscv64.Tile;
const Box = mailbox.Mailbox;

const Machine = @This();

pub const Card = Backend.Card;
/// The machine on a real card.
pub const Runner = @import("TtBhX280/Runner.zig");

/// The devices of the guest. Each takes the next virtio window of the tree, in this order.
pub const Devices = struct {
    block: ?*device.virtio.Block = null,
    net: ?*device.virtio.Net = null,
    fs: ?*device.virtio.Fs = null,
};

pub const Outcome = union(enum) {
    shutdown,
    reboot,
    /// The host asked for the end.
    stopped,
    /// The firmware of a hart gave up.
    failed: struct { hart: u32, fault: Backend.Fault },
    /// The card stopped answering, or the mailbox holds what no firmware writes.
    lost,
};

pub const Error = Tile.Error || error{TooFewWindows} || Backend.Card.Error;

/// What a tile can be used for by a guest that is about to start.
pub const State = enum {
    /// Out of reset with the loader waiting, so it takes a program.
    idle,
    in_reset,
    busy,
};

/// The tile to use. Tiles 2 and 3 share their memory, so one in reset cannot start while the other
/// is out of reset.
pub fn choose(states: [4]State) ?u2 {
    for (states, 0..) |state, index| {
        if (state == .idle) return @intCast(index);
    }
    for (states, 0..) |state, index| {
        if (state != .in_reset) continue;
        if (index >= 2 and states[index ^ 1] != .in_reset) continue;
        return @intCast(index);
    }
    return null;
}

io: std.Io,
tree: Tile,
tile: Backend,
memory: *GuestMemory,
plic: device.Plic,
devices: [1 + 3]device.Bus.Device,
bus: device.Bus,
services: [3]device.Service,
service_count: usize,
mutex: std.Io.Mutex = .init,
ending: std.atomic.Value(bool) = .init(false),
outcome: Outcome = .stopped,

/// Built in place, because the bus and the services hold addresses into it.
pub fn init(self: *Machine, io: std.Io, card: Card, memory: *GuestMemory, blob: []const u8, devices: Devices) Error!void {
    const tree = try Tile.parse(blob);
    self.* = .{
        .io = io,
        .tree = tree,
        .tile = .{ .card = card },
        .memory = memory,
        .plic = .{ .sources = tree.sources, .contexts = tree.contexts },
        .devices = undefined,
        .bus = undefined,
        .services = undefined,
        .service_count = 0,
    };
    self.devices[0] = self.plic.device(tree.plic.base);
    var count: usize = 1;
    inline for (.{ devices.block, devices.net, devices.fs }) |given| {
        if (given) |one| {
            if (self.service_count == tree.virtio_count) return error.TooFewWindows;
            const window = tree.virtio[self.service_count];
            self.devices[count] = one.device(window.window.base);
            self.services[self.service_count] = one.service(window.irq);
            self.service_count += 1;
            count += 1;
        }
    }
    self.bus = .{ .devices = self.devices[0..count] };
    const hv = self.tile.backend();
    // The tree has no more harts than the tile.
    for (0..tree.harts) |_| _ = hv.addVcpu() catch unreachable;
}

/// Clear the mailbox. Do this before the firmware starts.
pub fn prepare(self: *Machine) Card.Error!void {
    const zero: [512]u8 = @splat(0);
    var at: u64 = 0;
    while (at < @sizeOf(Box)) : (at += zero.len) try self.put(at, zero[0..@intCast(@min(zero.len, @sizeOf(Box) - at))]);
    try self.put32(@offsetOf(Box, "version"), mailbox.version);
    try self.put32(@offsetOf(Box, "magic"), mailbox.magic);
}

/// Run every hart until the guest ends or `host` says to. Only the thread that calls this calls
/// `host`, with the devices held, so it can move their data.
pub fn run(self: *Machine, host: core.Launch.Host) !Outcome {
    self.ending.store(false, .release);
    self.outcome = .stopped;
    var threads: [mailbox.harts]std.Thread = undefined;
    var started: usize = 0;
    defer for (threads[0..started]) |thread| thread.join();
    errdefer self.ending.store(true, .release);
    for (1..self.tree.harts) |hart| {
        threads[started] = try std.Thread.spawn(.{}, drive, .{ self, @as(u32, @intCast(hart)), null });
        started += 1;
    }
    self.drive(0, host);
    return self.outcome;
}

const Watch = struct {
    machine: *Machine,
    host: ?core.Launch.Host,

    fn step(ctx: *anyopaque) bool {
        const self: *Watch = @ptrCast(@alignCast(ctx));
        if (self.machine.ending.load(.acquire)) return false;
        // The run loop holds the guard across this call.
        const host = self.host orelse return true;
        return host.step(host.ctx);
    }
};

fn drive(self: *Machine, hart: u32, host: ?core.Launch.Host) void {
    var watch: Watch = .{ .machine = self, .host = host };
    const reason = core.Launch.run(self.tile.backend(), hart, .{
        .bus = &self.bus,
        .memory = self.memory,
        .controller = self.controller(),
        .services = self.services[0..self.service_count],
        .exits = std.math.maxInt(u64),
        .host = .{ .ctx = &watch, .step = Watch.step },
        .guard = .{ .ctx = self, .lock = lock, .unlock = unlock },
    }) catch {
        self.end(self.why(hart));
        return;
    };
    self.end(switch (reason) {
        .shutdown => .shutdown,
        .reset => .reboot,
        .stopped => .stopped,
    });
}

fn why(self: *Machine, hart: u32) Outcome {
    var state: [4]u8 = undefined;
    const at = @offsetOf(Box, "requests") + @as(u64, hart) * @sizeOf(mailbox.Request) + @offsetOf(mailbox.Request, "state");
    self.tile.card.read(self.tile.card.ctx, at, &state) catch return .lost;
    if (std.mem.readInt(u32, &state, .little) != @backingInt(mailbox.State.failed)) return .lost;
    const fault = self.tile.fault(hart) catch return .lost;
    return .{ .failed = .{ .hart = hart, .fault = fault } };
}

/// The first hart to end says how. The others see the flag and stop.
fn end(self: *Machine, outcome: Outcome) void {
    lock(self);
    defer unlock(self);
    if (self.ending.load(.acquire)) return;
    self.outcome = outcome;
    self.ending.store(true, .release);
}

/// Ask the firmware on every hart to go back to the loader.
pub fn stop(self: *Machine) Card.Error!void {
    try self.put32(@offsetOf(Box, "stop"), 1);
    for (0..mailbox.harts) |hart| try self.tile.card.interrupt(self.tile.card.ctx, @intCast(hart));
}

/// Take what the guest has written to its console. Gives the part of `into` that was filled.
pub fn drain(self: *Machine, into: []u8) Card.Error![]u8 {
    const ring = @offsetOf(Box, "output");
    const Output = @FieldType(Box, "output");
    const data_len = @typeInfo(@FieldType(Output, "data")).array.len;
    const head = try self.get32(ring + @offsetOf(Output, "head"));
    var tail = try self.get32(ring + @offsetOf(Output, "tail"));
    // A head that ran past the ring is the firmware being wrong, and the oldest bytes are gone.
    if (head -% tail > data_len) tail = head -% data_len;
    var count: usize = 0;
    while (count < into.len and tail != head) {
        const from = tail % data_len;
        const run_len = @min(into.len - count, @min(head -% tail, data_len - from));
        try self.tile.card.read(self.tile.card.ctx, ring + @offsetOf(Output, "data") + from, into[count..][0..run_len]);
        count += run_len;
        tail +%= @intCast(run_len);
    }
    if (count > 0) try self.put32(ring + @offsetOf(Output, "tail"), tail);
    return into[0..count];
}

/// Give the guest console input. Gives how many bytes the ring took.
pub fn feed(self: *Machine, bytes: []const u8) Card.Error!usize {
    const ring = @offsetOf(Box, "input");
    const Input = @FieldType(Box, "input");
    const data_len = @typeInfo(@FieldType(Input, "data")).array.len;
    var head = try self.get32(ring + @offsetOf(Input, "head"));
    const tail = try self.get32(ring + @offsetOf(Input, "tail"));
    var count: usize = 0;
    while (count < bytes.len and head -% tail < data_len) : (count += 1) {
        try self.put(ring + @offsetOf(Input, "data") + head % data_len, bytes[count..][0..1]);
        head +%= 1;
    }
    if (count == 0) return 0;
    try self.put32(ring + @offsetOf(Input, "head"), head);
    try self.tile.card.interrupt(self.tile.card.ctx, 0);
    return count;
}

fn put(self: *Machine, offset: u64, bytes: []const u8) Card.Error!void {
    return self.tile.card.write(self.tile.card.ctx, offset, bytes);
}

fn put32(self: *Machine, offset: u64, value: u32) Card.Error!void {
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, value, .little);
    return self.put(offset, &bytes);
}

fn get32(self: *Machine, offset: u64) Card.Error!u32 {
    var bytes: [4]u8 = undefined;
    try self.tile.card.read(self.tile.card.ctx, offset, &bytes);
    return std.mem.readInt(u32, &bytes, .little);
}

fn lock(ctx: *anyopaque) void {
    const self: *Machine = @ptrCast(@alignCast(ctx));
    self.mutex.lockUncancelable(self.io);
}

fn unlock(ctx: *anyopaque) void {
    const self: *Machine = @ptrCast(@alignCast(ctx));
    self.mutex.unlock(self.io);
}

fn controller(self: *Machine) device.Controller {
    return .{
        .ctx = self,
        .signalled = signalled,
        .raise = raise,
        .raiseOn = raiseOn,
        .lower = lower,
        .acting = acting,
    };
}

fn plicOf(ctx: *anyopaque) *device.Plic {
    const self: *Machine = @ptrCast(@alignCast(ctx));
    return &self.plic;
}

fn signalled(ctx: *anyopaque, cpu: u32) bool {
    const self: *Machine = @ptrCast(@alignCast(ctx));
    return self.plic.signalled(self.tree.supervisor[cpu]);
}

fn raise(ctx: *anyopaque, intid: u32) void {
    plicOf(ctx).raise(intid);
}

fn raiseOn(ctx: *anyopaque, cpu: u32, intid: u32) void {
    _ = cpu;
    plicOf(ctx).raise(intid);
}

fn lower(ctx: *anyopaque, intid: u32) void {
    plicOf(ctx).lower(intid);
}

fn acting(ctx: *anyopaque, cpu: u32) void {
    _ = .{ ctx, cpu };
}

const testing = std.testing;
const virtio_at = 0x1000_1000;

/// A card with its mailbox in plain memory. The test plays the firmware, from another thread.
const Fake = struct {
    bytes: [@sizeOf(Box)]u8 align(8) = @splat(0),
    mutex: std.Io.Mutex = .init,

    fn card(self: *Fake) Card {
        return .{ .ctx = self, .read = read, .write = write, .interrupt = interrupt, .flush = flush, .pause = pause };
    }

    fn of(ctx: *anyopaque) *Fake {
        return @ptrCast(@alignCast(ctx));
    }

    fn read(ctx: *anyopaque, offset: u64, into: []u8) Card.Error!void {
        const self = of(ctx);
        self.mutex.lockUncancelable(testing.io);
        defer self.mutex.unlock(testing.io);
        @memcpy(into, self.bytes[@intCast(offset)..][0..into.len]);
    }

    fn write(ctx: *anyopaque, offset: u64, bytes: []const u8) Card.Error!void {
        const self = of(ctx);
        self.mutex.lockUncancelable(testing.io);
        defer self.mutex.unlock(testing.io);
        @memcpy(self.bytes[@intCast(offset)..][0..bytes.len], bytes);
    }

    fn interrupt(ctx: *anyopaque, hart: u2) Card.Error!void {
        _ = .{ ctx, hart };
    }

    fn flush(ctx: *anyopaque) Card.Error!void {
        _ = ctx;
    }

    fn pause(ctx: *anyopaque) void {
        _ = ctx;
        std.Thread.yield() catch {};
    }

    fn box(self: *Fake) *volatile Box {
        return @ptrCast(&self.bytes);
    }
};

const Firmware = struct {
    fake: *Fake,
    magic: u64 = 0,

    /// Read the first register of the first virtio window, then power off.
    fn run(self: *Firmware) void {
        const request = &self.fake.box().requests[1];
        {
            self.fake.mutex.lockUncancelable(testing.io);
            defer self.fake.mutex.unlock(testing.io);
            request.state = .running;
            request.bytes = 4;
            request.address = virtio_at;
            request.sequence = 1;
        }
        while (true) {
            self.fake.mutex.lockUncancelable(testing.io);
            defer self.fake.mutex.unlock(testing.io);
            const reply = &self.fake.box().replies[1];
            if (reply.sequence != 1) continue;
            self.magic = reply.data;
            request.state = .shutdown;
            return;
        }
    }
};

fn sampleTree() ![]u8 {
    const dtree = @import("dtree");
    var tree = dtree.Builder.init(testing.allocator);
    defer tree.deinit();
    try tree.beginNode("");
    try tree.propU32("#address-cells", 2);
    try tree.propU32("#size-cells", 2);
    try tree.beginNode("memory@400030000000");
    try tree.propString("device_type", "memory");
    try tree.propCells("reg", &.{ 0x4000, 0x3000_0000, 0, 0xd000_0000 });
    try tree.endNode();
    try tree.beginNode("plic@c000000");
    try tree.propString("compatible", "sifive,plic-1.0.0");
    try tree.propCells("reg", &.{ 0, 0x0c00_0000, 0, 0x400_0000 });
    try tree.propU32("riscv,ndev", 8);
    try tree.propCells("interrupts-extended", &.{ 1, 9, 2, 9 });
    try tree.endNode();
    try tree.beginNode("virtio@10001000");
    try tree.propString("compatible", "virtio,mmio");
    try tree.propCells("reg", &.{ 0, virtio_at, 0, 0x1000 });
    try tree.propU32("interrupts", 1);
    try tree.endNode();
    try tree.endNode();
    return tree.finish();
}

fn never(ctx: *anyopaque) bool {
    _ = ctx;
    return true;
}

test "a hart reads a virtio register through the mailbox and powers the machine off" {
    var fake: Fake = .{};
    var memory: GuestMemory = .{ .regions = &.{} };
    const blob = try sampleTree();
    defer testing.allocator.free(blob);
    var storage: [512]u8 = @splat(0);
    var block: device.virtio.Block = undefined;
    block.init(&storage);
    var machine: Machine = undefined;
    try machine.init(testing.io, fake.card(), &memory, blob, .{ .block = &block });
    try machine.prepare();
    try testing.expectEqual(mailbox.magic, fake.box().magic);

    var firmware: Firmware = .{ .fake = &fake };
    const thread = try std.Thread.spawn(.{}, Firmware.run, .{&firmware});
    defer thread.join();
    var nothing: u8 = 0;
    try testing.expectEqual(Outcome.shutdown, try machine.run(.{ .ctx = &nothing, .step = never }));
    try testing.expectEqual(@as(u64, 0x7472_6976), firmware.magic);
}

test "the console goes through the two rings" {
    var fake: Fake = .{};
    var memory: GuestMemory = .{ .regions = &.{} };
    const blob = try sampleTree();
    defer testing.allocator.free(blob);
    var machine: Machine = undefined;
    try machine.init(testing.io, fake.card(), &memory, blob, .{});
    try machine.prepare();

    @memcpy(fake.bytes[@offsetOf(Box, "output") + 128 ..][0..3], "hey");
    fake.box().output.head = 3;
    var into: [16]u8 = undefined;
    try testing.expectEqualStrings("hey", try machine.drain(&into));
    try testing.expectEqual(@as(u32, 3), fake.box().output.tail);
    try testing.expectEqual(@as(usize, 2), try machine.feed("ls"));
    try testing.expectEqual(@as(u32, 2), fake.box().input.head);
    try testing.expectEqual(@as(u8, 's'), fake.box().input.data[1]);
}

test "an idle tile is used first, and a tile that shares memory does not start beside the other" {
    try testing.expectEqual(@as(?u2, 1), choose(.{ .in_reset, .idle, .in_reset, .in_reset }));
    try testing.expectEqual(@as(?u2, 0), choose(.{ .in_reset, .busy, .in_reset, .in_reset }));
    try testing.expectEqual(@as(?u2, null), choose(.{ .busy, .busy, .in_reset, .busy }));
}
