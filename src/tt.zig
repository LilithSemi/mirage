//! `mirage run --machine tt-bh-x280`: the card, the files the command line names and the terminal.

const std = @import("std");
const builtin = @import("builtin");
const tt = @import("tenstorrent");
const mailbox = @import("tenstorrent-mailbox");
const device = @import("mirage-device");
const netmod = @import("mirage-net");
const fsmod = @import("mirage-fs");
const Machine = @import("mirage-machine").tt_bh_x280;
const GuestMemory = @import("mirage-memory").GuestMemory;
const Options = @import("Options.zig");
const Disk = @import("Disk.zig");
const Console = @import("river.zig").Console;
const host = @import("host.zig");

const l2cpu = tt.l2cpu;
const protocol = l2cpu.protocol;

const max_cards = 8;
/// The tree goes below the loader, which leaves the start of memory to the firmware.
const tree_at = protocol.code - (1 << 20);
const guest_mac = [_]u8{ 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
const file_limit: std.Io.Limit = .limited(1 << 33);

pub fn run(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, say: *std.Io.Writer, options: Options) !void {
    if (try options.complain(say, mailbox.harts)) return;
    const asked: ?u8 = if (options.machine.get("card")) |text| try std.fmt.parseInt(u8, text, 10) else null;
    const arg: ?u64 = if (options.machine.get("arg")) |text| try std.fmt.parseInt(u64, text, 0) else null;

    const cwd = std.Io.Dir.cwd();
    const blob = try cwd.readFileAlloc(io, options.machine.get("dtb").?, gpa, file_limit);
    defer gpa.free(blob);
    const firmware = try cwd.readFileAlloc(io, options.firmware.?, gpa, file_limit);
    defer gpa.free(firmware);
    var disk: ?Disk = null;
    defer if (disk) |*one| one.close();
    if (options.disk) |path| disk = try Disk.openOrSay(io, path, 1, say) orelse std.process.exit(1);

    var offered: ?fsmod.Export = null;
    defer if (offered) |*one| one.deinit();
    if (options.share_count > 0) {
        offered = try fsmod.Export.init(gpa, io);
        for (options.shares[0..options.share_count]) |each| try offered.?.offer(each.name, each.at, each.writable);
    }
    const asked_room = try gpa.alloc(u8, device.virtio.Fs.buffer_size);
    defer gpa.free(asked_room);
    const answered_room = try gpa.alloc(u8, device.virtio.Fs.buffer_size);
    defer gpa.free(answered_room);

    var nat: netmod.Nat = .{
        .guest_ip = .{ 10, 0, 2, 15 },
        .guest_mac = guest_mac,
        .gateway_ip = .{ 10, 0, 2, 2 },
        .gateway_mac = .{ 0x52, 0x54, 0x00, 0x12, 0x34, 0x57 },
        .resolver = host.hostResolver(io, gpa),
    };
    defer nat.deinit();

    var opened = try open(io, asked, say) orelse {
        try say.writeAll("no card has a tile that is free\n");
        try say.flush();
        std.process.exit(1);
    };
    defer opened.card.close();
    try say.print("card {d}, tile {d}\n", .{ opened.number, opened.tile });
    try say.flush();

    const mapped = try l2cpu.mapMemory(&opened.card, opened.tile);
    defer l2cpu.unmapMemory(&opened.card, mapped);

    var regions: [1]GuestMemory.Region = undefined;
    var memory: GuestMemory = .{ .regions = &regions };
    var link: Link = .{ .card = &opened.card, .io = io, .tile = opened.tile, .memory = &memory };

    const driven = Console.take();
    defer Console.give();
    var console: device.Uart16550 = .{ .sink = out, .watch = options.stop_on orelse &.{} };
    const deadline: ?i96 = if (options.seconds) |limit|
        std.Io.Clock.awake.now(io).nanoseconds + @as(i96, limit) * std.time.ns_per_s
    else
        null;
    if (driven) try say.writeAll("the console is yours, control and ] to leave\r\n");
    try say.flush();

    // Each turn is one boot of the guest.
    while (true) {
        var block: device.virtio.Block = undefined;
        var net: device.virtio.Net = undefined;
        var share: device.virtio.Fs = undefined;
        var devices: Machine.Devices = .{};
        if (disk) |*one| {
            block.init(one.bytes);
            block.onFlush(.{ .ctx = one, .run = Disk.flush });
            devices.block = &block;
        }
        if (options.nat) {
            net.init(guest_mac);
            devices.net = &net;
        }
        if (offered) |*one| {
            share.init(fsmod.Export.tag, .{ .ctx = one, .answer = host.answerFs }, asked_room, answered_room);
            devices.fs = &share;
        }

        var machine: Machine = undefined;
        try machine.init(io, link.cardInterface(), &memory, blob, devices);
        const ram = machine.tree.ram;
        if (ram.base != l2cpu.dram_cached or ram.len > mapped.bytes.len) {
            try say.print("the tree's memory is not within {x}+{x}, which is what a tile gives\n", .{ l2cpu.dram_cached, mapped.bytes.len });
            return;
        }
        regions[0] = .{ .gpa = ram.base, .len = ram.len, .backing = .{ .shared = mapped.bytes[0..@intCast(ram.len)] } };
        memory.written = null;

        const at = if (options.firmware_at == 0) l2cpu.dram_cached else options.firmware_at;
        try place(&opened.card, opened.tile, at, firmware);
        try l2cpu.load(&opened.card, opened.tile, tree_at, blob);
        try machine.prepare();

        var sequences: [mailbox.harts]u32 = undefined;
        const harts = machine.tree.harts;
        for (0..harts) |hart| sequences[hart] = try l2cpu.run(&opened.card, opened.tile, @intCast(hart), at, arg orelse tree_at);

        var session: Session = .{
            .machine = &machine,
            .console = &console,
            .out = out,
            .io = io,
            .keys = driven,
            .net = devices.net,
            .nat = if (options.nat) &nat else null,
            .memory = &memory,
            .deadline = deadline,
        };
        const outcome = machine.run(.{ .ctx = &session, .step = Session.step }) catch |err| {
            try machine.stop();
            return err;
        };
        session.pump();
        try out.flush();

        var back = true;
        if (outcome != .lost) {
            try machine.stop();
            for (0..harts) |hart| {
                _ = l2cpu.wait(&opened.card, io, opened.tile, @intCast(hart), sequences[hart], .fromSeconds(2)) catch |err| {
                    try say.print("hart {d} did not come back to the loader: {t}\n", .{ hart, err });
                    back = false;
                };
            }
        }
        const failed = switch (outcome) {
            .reboot => if (back) continue else true,
            .shutdown => false,
            .stopped => session.timed_out and options.stop_on != null,
            .failed => |what| failed: {
                try say.print("the firmware of hart {d} failed: cause={x} pc={x} value={x}\n", .{ what.hart, what.fault.cause, what.fault.pc, what.fault.value });
                break :failed true;
            },
            .lost => lost: {
                try say.writeAll("the card stopped answering\n");
                break :lost true;
            },
        };
        const unsaid = options.stop_on != null and !console.said and !session.quit;
        if (unsaid) try say.print("the guest never said {s}\n", .{options.stop_on.?});
        if (failed or unsaid or !back) {
            try say.flush();
            Console.give();
            std.process.exit(1);
        }
        return;
    }
}

const Opened = struct { card: tt.Device, number: u8, tile: u2 };

/// The card that was asked for, or else the first one with a tile that is free. The claim on it
/// is held until it closes.
fn open(io: std.Io, asked: ?u8, say: *std.Io.Writer) !?Opened {
    var number: u8 = asked orelse 0;
    const end: u8 = if (asked) |one| one +| 1 else max_cards;
    while (number < end) : (number += 1) {
        var card = tt.Device.open(number) catch |err| {
            if (asked != null) try say.print("cannot open card {d}: {t}\n", .{ number, err });
            continue;
        };
        const tile = claimTile(&card, io) catch |err| {
            try say.print("card {d}: {t}\n", .{ number, err });
            card.close();
            continue;
        };
        if (tile) |one| return .{ .card = card, .number = number, .tile = one };
        card.close();
    }
    return null;
}

fn claimTile(card: *tt.Device, io: std.Io) !?u2 {
    if (!card.isP150a()) return null;
    card.claim() catch |err| switch (err) {
        error.CardInUse => return null,
        else => return err,
    };
    try card.powerOn();
    const status = try l2cpu.status(card);
    var states: [4]Machine.State = undefined;
    for (&states, 0..) |*state, index| {
        const tile: u2 = @intCast(index);
        state.* = if (!status.released(tile))
            .in_reset
        else if (try l2cpu.idle(card, tile) or try reclaim(card, io, tile))
            .idle
        else
            .busy;
    }
    const tile = Machine.choose(states) orelse return null;
    if (states[tile] == .in_reset) try l2cpu.boot(card, io, tile);
    return tile;
}

/// Stop the firmware that a run which died left behind. The claim says nobody else runs it.
fn reclaim(card: *tt.Device, io: std.Io, tile: u2) !bool {
    const at = l2cpu.tiles[tile];
    var bytes: [4]u8 = undefined;
    try card.read(at, mailbox.address + @offsetOf(mailbox.Mailbox, "magic"), &bytes);
    if (std.mem.readInt(u32, &bytes, .little) != mailbox.magic) return false;
    std.mem.writeInt(u32, &bytes, 1, .little);
    try card.write(at, mailbox.address + @offsetOf(mailbox.Mailbox, "stop"), &bytes);
    for (0..mailbox.harts) |hart| try l2cpu.interrupt(card, tile, @intCast(hart));
    try io.sleep(.fromMilliseconds(100), .awake);
    return l2cpu.idle(card, tile);
}

/// Put the firmware where it is linked to run.
fn place(card: *tt.Device, tile: u2, at: u64, bytes: []const u8) !void {
    const end = std.math.add(u64, at, bytes.len) catch return error.FirmwareDoesNotFit;
    // A small program may sit in the loader's own megabyte, past the loader.
    if (at >= protocol.program and end <= protocol.code + protocol.size) return l2cpu.write(card, tile, at, bytes);
    if (end > tree_at) return error.FirmwareDoesNotFit;
    return l2cpu.load(card, tile, at, bytes);
}

/// The mailbox of a tile. All the harts' threads share the card, so one access goes at a time.
const Link = struct {
    card: *tt.Device,
    io: std.Io,
    tile: u2,
    memory: *GuestMemory,
    mutex: std.Io.Mutex = .init,

    fn cardInterface(self: *Link) Machine.Card {
        return .{ .ctx = self, .read = read, .write = write, .interrupt = interrupt, .flush = flush, .pause = pause };
    }

    fn of(ctx: *anyopaque) *Link {
        return @ptrCast(@alignCast(ctx));
    }

    fn read(ctx: *anyopaque, offset: u64, into: []u8) Machine.Card.Error!void {
        const self = of(ctx);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.card.read(l2cpu.tiles[self.tile], mailbox.address + offset, into) catch return error.CardLost;
    }

    fn write(ctx: *anyopaque, offset: u64, bytes: []const u8) Machine.Card.Error!void {
        const self = of(ctx);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.card.write(l2cpu.tiles[self.tile], mailbox.address + offset, bytes) catch return error.CardLost;
    }

    fn interrupt(ctx: *anyopaque, hart: u2) Machine.Card.Error!void {
        const self = of(ctx);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        l2cpu.interrupt(self.card, self.tile, hart) catch return error.CardLost;
    }

    /// Writes to the mapping are combined and unordered, and the mailbox is another path. A read
    /// of the last byte written pushes them to the card.
    fn flush(ctx: *anyopaque) Machine.Card.Error!void {
        const self = of(ctx);
        switch (builtin.cpu.arch) {
            .x86_64 => asm volatile ("mfence" ::: .{ .memory = true }),
            .aarch64 => asm volatile ("dsb sy" ::: .{ .memory = true }),
            else => @compileError("no memory barrier for this architecture"),
        }
        const last = self.memory.written orelse return;
        _ = @as(*const volatile u8, last).*;
    }

    fn pause(ctx: *anyopaque) void {
        const self = of(ctx);
        self.io.sleep(.fromMicroseconds(50), .awake) catch {};
    }
};

/// The work between exits that belongs to whoever runs the guest: its console, its network and
/// the time it has.
const Session = struct {
    machine: *Machine,
    console: *device.Uart16550,
    out: *std.Io.Writer,
    io: std.Io,
    keys: bool,
    net: ?*device.virtio.Net,
    nat: ?*netmod.Nat,
    memory: *GuestMemory,
    deadline: ?i96,
    timed_out: bool = false,
    quit: bool = false,

    fn step(ctx: *anyopaque) bool {
        const self: *Session = @ptrCast(@alignCast(ctx));
        self.pump();
        if (self.console.said) return false;
        if (self.keys) {
            var typed: [64]u8 = undefined;
            var got: []const u8 = Console.poll(&typed);
            if (std.mem.indexOfScalar(u8, got, Console.farewell)) |end| {
                self.quit = true;
                got = got[0..end];
            }
            // What the ring has no room for is lost, as on a serial line.
            if (got.len > 0) _ = self.machine.feed(got) catch return false;
            if (self.quit) return false;
        }
        if (self.deadline) |when| if (std.Io.Clock.awake.now(self.io).nanoseconds > when) {
            self.timed_out = true;
            return false;
        };
        return true;
    }

    fn pump(self: *Session) void {
        var bytes: [512]u8 = undefined;
        const said = self.machine.drain(&bytes) catch return;
        const port = self.console.device(0);
        for (said) |byte| port.vtable.write(port.ctx, 0, .byte, byte);
        if (said.len > 0) self.out.flush() catch {};
        self.pumpNet();
    }

    fn pumpNet(self: *Session) void {
        const net = self.net orelse return;
        const nat = self.nat orelse return;
        var frame: [device.virtio.Net.max_frame]u8 = undefined;
        var answer: [device.virtio.Net.max_frame]u8 = undefined;
        for (0..64) |_| {
            const length = (net.receive(self.memory, &frame) catch break) orelse break;
            if (nat.fromGuest(frame[0..length], &answer)) |reply| _ = net.send(self.memory, reply) catch break;
        }
        if (nat.poll(&answer)) |reply| _ = net.send(self.memory, reply) catch return;
    }
};
