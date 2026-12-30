//! The four harts of an L2CPU tile behind the backend interface. M mode firmware on each hart puts
//! an access of the guest to a device in the mailbox and waits for the answer.
//!
//! Each vcpu belongs to one thread. The card is shared, so its functions must take that.

const std = @import("std");
const testing = @import("mirage-testing");
const Backend = @import("mirage-backend").Backend;
const mailbox = @import("tenstorrent-mailbox");

const Tile = @This();

const Box = mailbox.Mailbox;

/// The mailbox of a tile. Offsets are from its start.
pub const Card = struct {
    ctx: *anyopaque,
    read: *const fn (ctx: *anyopaque, offset: u64, into: []u8) Error!void,
    write: *const fn (ctx: *anyopaque, offset: u64, bytes: []const u8) Error!void,
    /// Raise the software interrupt of one hart.
    interrupt: *const fn (ctx: *anyopaque, hart: u2) Error!void,
    /// Return after what was written to guest memory is there.
    flush: *const fn (ctx: *anyopaque) Error!void,
    /// Wait a short time between two looks for a request.
    pause: *const fn (ctx: *anyopaque) void,

    pub const Error = error{CardLost};
};

/// Why the firmware of a hart gave up.
pub const Fault = struct { cause: u64, pc: u64, value: u64 };

const Hart = struct {
    seen: u32 = 0,
    waiting: enum { nothing, read, write } = .nothing,
    level: bool = false,
};

card: Card,
harts: [mailbox.harts]Hart = @splat(.{}),
added: u32 = 0,
/// Looks for a request before `run` comes back, so the caller can serve its devices.
looks: u32 = 16,

pub fn backend(self: *Tile) Backend {
    return .{ .ctx = self, .vtable = &vtable };
}

const vtable: Backend.VTable = .{
    .setInterrupt = setInterrupt,
    .addVcpu = addVcpu,
    .run = run,
    .completeMmioRead = completeMmioRead,
    .setRegister = setRegister,
    .getRegister = getRegister,
};

fn cast(ctx: *anyopaque) *Tile {
    return @ptrCast(@alignCast(ctx));
}

fn hartOf(self: *Tile, vcpu: Backend.VcpuId) Backend.Error!*Hart {
    if (vcpu >= self.added) return error.NoSuchVcpu;
    return &self.harts[vcpu];
}

fn requestAt(vcpu: Backend.VcpuId) u64 {
    return @offsetOf(Box, "requests") + @as(u64, vcpu) * @sizeOf(mailbox.Request);
}

fn replyAt(vcpu: Backend.VcpuId) u64 {
    return @offsetOf(Box, "replies") + @as(u64, vcpu) * @sizeOf(mailbox.Reply);
}

fn read32(self: *Tile, offset: u64) Backend.Error!u32 {
    var bytes: [4]u8 = undefined;
    self.card.read(self.card.ctx, offset, &bytes) catch return error.HypervisorFault;
    return std.mem.readInt(u32, &bytes, .little);
}

fn write(self: *Tile, offset: u64, value: anytype) Backend.Error!void {
    var bytes: [@sizeOf(@TypeOf(value))]u8 = undefined;
    std.mem.writeInt(@TypeOf(value), &bytes, value, .little);
    self.card.write(self.card.ctx, offset, &bytes) catch return error.HypervisorFault;
}

/// The data goes first, because the sequence is what makes it valid.
fn reply(self: *Tile, vcpu: Backend.VcpuId, data: u64) Backend.Error!void {
    const at = replyAt(vcpu);
    try self.write(at + @offsetOf(mailbox.Reply, "data"), data);
    try self.write(at + @offsetOf(mailbox.Reply, "sequence"), self.harts[vcpu].seen);
    self.harts[vcpu].waiting = .nothing;
}

/// What the firmware of a hart that failed wrote about it.
pub fn fault(self: *Tile, vcpu: Backend.VcpuId) Backend.Error!Fault {
    var request: mailbox.Request = undefined;
    self.card.read(self.card.ctx, requestAt(vcpu), std.mem.asBytes(&request)) catch return error.HypervisorFault;
    return .{ .cause = request.fault_cause, .pc = request.fault_pc, .value = request.fault_value };
}

fn addVcpu(ctx: *anyopaque) Backend.Error!Backend.VcpuId {
    const self = cast(ctx);
    if (self.added >= mailbox.harts) return error.TooManyVcpus;
    defer self.added += 1;
    return self.added;
}

fn setInterrupt(ctx: *anyopaque, vcpu: Backend.VcpuId, level: bool) Backend.Error!void {
    const self = cast(ctx);
    const hart = try self.hartOf(vcpu);
    if (hart.level == level) return;
    // The interrupt says work is done, so the guest must be able to see it first.
    if (level) self.card.flush(self.card.ctx) catch return error.HypervisorFault;
    try self.write(replyAt(vcpu) + @offsetOf(mailbox.Reply, "external"), @as(u32, @intFromBool(level)));
    self.card.interrupt(self.card.ctx, @intCast(vcpu)) catch return error.HypervisorFault;
    hart.level = level;
}

fn run(ctx: *anyopaque, vcpu: Backend.VcpuId) Backend.Error!Backend.Exit {
    const self = cast(ctx);
    const hart = try self.hartOf(vcpu);
    // The caller has done the write by the time it asks for the next exit.
    if (hart.waiting == .write) try self.reply(vcpu, 0);

    const at = requestAt(vcpu);
    for (0..self.looks) |_| {
        switch (@as(mailbox.State, @fromBackingInt(try self.read32(at + @offsetOf(mailbox.Request, "state"))))) {
            .shutdown, .stopped => return .shutdown,
            .reboot => return .reset,
            .failed => return error.HypervisorFault,
            else => {},
        }
        const sequence = try self.read32(at + @offsetOf(mailbox.Request, "sequence"));
        if (sequence != hart.seen) {
            hart.seen = sequence;
            return self.exit(vcpu);
        }
        self.card.pause(self.card.ctx);
    }
    return .interrupted;
}

/// Read the request whose sequence was just seen.
fn exit(self: *Tile, vcpu: Backend.VcpuId) Backend.Error!Backend.Exit {
    var request: mailbox.Request = undefined;
    self.card.read(self.card.ctx, requestAt(vcpu), std.mem.asBytes(&request)) catch return error.HypervisorFault;
    const size: Backend.Size = switch (request.bytes) {
        1 => .byte,
        2 => .half,
        4 => .word,
        8 => .double,
        else => return error.HypervisorFault,
    };
    if (request.write != 0) {
        self.harts[vcpu].waiting = .write;
        return .{ .mmio_write = .{ .gpa = request.address, .size = size, .value = request.data } };
    }
    self.harts[vcpu].waiting = .read;
    return .{ .mmio_read = .{ .gpa = request.address, .size = size, .dest = 0 } };
}

fn completeMmioRead(ctx: *anyopaque, vcpu: Backend.VcpuId, value: u64) Backend.Error!void {
    const self = cast(ctx);
    if ((try self.hartOf(vcpu)).waiting != .read) return error.HypervisorFault;
    try self.reply(vcpu, value);
}

/// The registers of the guest stay with the firmware.
fn setRegister(ctx: *anyopaque, vcpu: Backend.VcpuId, reg: Backend.Register, value: u64) Backend.Error!void {
    _ = .{ reg, value };
    _ = try cast(ctx).hartOf(vcpu);
    return error.NoSuchRegister;
}

fn getRegister(ctx: *anyopaque, vcpu: Backend.VcpuId, reg: Backend.Register) Backend.Error!u64 {
    _ = reg;
    _ = try cast(ctx).hartOf(vcpu);
    return error.NoSuchRegister;
}

/// A mailbox in plain memory, with the firmware played by the test.
const Fake = struct {
    bytes: [@sizeOf(Box)]u8 = @splat(0),
    interrupts: [mailbox.harts]u32 = @splat(0),
    flushes: u32 = 0,
    lost: bool = false,

    fn card(self: *Fake) Card {
        return .{ .ctx = self, .read = Fake.read, .write = Fake.write, .interrupt = interrupt, .flush = flush, .pause = pause };
    }

    fn of(ctx: *anyopaque) *Fake {
        return @ptrCast(@alignCast(ctx));
    }

    fn read(ctx: *anyopaque, offset: u64, into: []u8) Card.Error!void {
        const self = of(ctx);
        if (self.lost) return error.CardLost;
        @memcpy(into, self.bytes[@intCast(offset)..][0..into.len]);
    }

    fn write(ctx: *anyopaque, offset: u64, bytes: []const u8) Card.Error!void {
        const self = of(ctx);
        if (self.lost) return error.CardLost;
        @memcpy(self.bytes[@intCast(offset)..][0..bytes.len], bytes);
    }

    fn interrupt(ctx: *anyopaque, hart: u2) Card.Error!void {
        of(ctx).interrupts[hart] += 1;
    }

    fn flush(ctx: *anyopaque) Card.Error!void {
        of(ctx).flushes += 1;
    }

    fn pause(ctx: *anyopaque) void {
        _ = ctx;
    }

    fn put(self: *Fake, hart: u32, request: mailbox.Request) void {
        @memcpy(self.bytes[@intCast(requestAt(hart))..][0..@sizeOf(mailbox.Request)], std.mem.asBytes(&request));
    }

    fn answer(self: *Fake, hart: u32) mailbox.Reply {
        return std.mem.bytesToValue(mailbox.Reply, self.bytes[@intCast(replyAt(hart))..][0..@sizeOf(mailbox.Reply)]);
    }
};

fn asked(sequence: u32, is_write: bool, bytes: u32, address: u64, data: u64) mailbox.Request {
    var request = std.mem.zeroes(mailbox.Request);
    request.sequence = sequence;
    request.write = @intFromBool(is_write);
    request.bytes = bytes;
    request.state = .running;
    request.address = address;
    request.data = data;
    return request;
}

test "a read of one hart is an exit, and its value goes back to that hart" {
    var fake: Fake = .{};
    var tile: Tile = .{ .card = fake.card() };
    const hv = tile.backend();
    _ = try hv.addVcpu();
    const second = try hv.addVcpu();

    try testing.expectEqual(@as(Backend.Exit, .interrupted), try hv.run(second));
    fake.put(1, asked(1, false, 4, 0x1000_1000, 0));
    const exited = try hv.run(second);
    try testing.expectEqual(@as(u64, 0x1000_1000), exited.mmio_read.gpa);
    try testing.expectEqual(Backend.Size.word, exited.mmio_read.size);
    try hv.completeMmioRead(second, 0x74726976);
    try testing.expectEqual(@as(u64, 0x74726976), fake.answer(1).data);
    try testing.expectEqual(@as(u32, 1), fake.answer(1).sequence);
    try testing.expectEqual(@as(u32, 0), fake.answer(0).sequence);
}

test "a write is answered when the next exit is asked for" {
    var fake: Fake = .{};
    var tile: Tile = .{ .card = fake.card() };
    const hv = tile.backend();
    const first = try hv.addVcpu();

    fake.put(0, asked(1, true, 8, 0x0c00_0000, 7));
    const exited = try hv.run(first);
    try testing.expectEqual(@as(u64, 7), exited.mmio_write.value);
    try testing.expectEqual(@as(u32, 0), fake.answer(0).sequence);
    try testing.expectEqual(@as(Backend.Exit, .interrupted), try hv.run(first));
    try testing.expectEqual(@as(u32, 1), fake.answer(0).sequence);
}

test "the interrupt line interrupts the hart on a change, after a flush when it rises" {
    var fake: Fake = .{};
    var tile: Tile = .{ .card = fake.card() };
    const hv = tile.backend();
    const first = try hv.addVcpu();

    try hv.setInterrupt(first, false);
    try testing.expectEqual(@as(u32, 0), fake.interrupts[0]);
    try hv.setInterrupt(first, true);
    try hv.setInterrupt(first, true);
    try testing.expectEqual(@as(u32, 1), fake.answer(0).external);
    try hv.setInterrupt(first, false);
    try testing.expectEqual(@as(u32, 0), fake.answer(0).external);
    try testing.expectEqual(@as(u32, 2), fake.interrupts[0]);
    try testing.expectEqual(@as(u32, 1), fake.flushes);
}

test "what the firmware says it does ends the run" {
    var fake: Fake = .{};
    var tile: Tile = .{ .card = fake.card() };
    const hv = tile.backend();
    const first = try hv.addVcpu();

    var request = asked(0, false, 4, 0, 0);
    request.state = .shutdown;
    fake.put(0, request);
    try testing.expectEqual(@as(Backend.Exit, .shutdown), try hv.run(first));
    request.state = .reboot;
    fake.put(0, request);
    try testing.expectEqual(@as(Backend.Exit, .reset), try hv.run(first));
    request.state = .failed;
    request.fault_cause = 5;
    fake.put(0, request);
    try testing.expectError(error.HypervisorFault, hv.run(first));
    try testing.expectEqual(@as(u64, 5), (try tile.fault(first)).cause);
}

test "a lost card and an access of a strange size are faults" {
    var fake: Fake = .{};
    var tile: Tile = .{ .card = fake.card() };
    const hv = tile.backend();
    const first = try hv.addVcpu();

    fake.put(0, asked(1, false, 3, 0, 0));
    try testing.expectError(error.HypervisorFault, hv.run(first));
    fake.lost = true;
    try testing.expectError(error.HypervisorFault, hv.run(first));
    try testing.expectError(error.NoSuchVcpu, hv.run(1));
}
