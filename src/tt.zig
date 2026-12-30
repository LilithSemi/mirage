//! `mirage run --machine tt-bh-x280`: the card, the files the command line names and the terminal.

const std = @import("std");
const device = @import("mirage-device");
const netmod = @import("mirage-net");
const fsmod = @import("mirage-fs");
const Machine = @import("mirage-machine").tt_bh_x280;
const Runner = Machine.Runner;
const Options = @import("Options.zig");
const Disk = @import("Disk.zig");
const Console = @import("river.zig").Console;
const host = @import("host.zig");

const guest_mac = [_]u8{ 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 };
const file_limit: std.Io.Limit = .limited(1 << 33);

pub fn run(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, say: *std.Io.Writer, options: Options) !void {
    if (try options.complain(say, 4)) return;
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

    const runner = Runner.create(gpa, io, blob, firmware, out, .{
        .card = asked,
        .arg = arg,
        .firmware_at = options.firmware_at,
        .say = say,
    }) catch |err| switch (err) {
        error.NoFreeTile => {
            try say.writeAll("no card has a tile that is free\n");
            try say.flush();
            std.process.exit(1);
        },
        else => return err,
    };
    defer runner.destroy();
    try say.print("card {d}, tile {d}\n", .{ runner.number, runner.tile });
    runner.console.watch = options.stop_on orelse &.{};

    const driven = Console.take();
    defer Console.give();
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

        runner.boot(devices) catch |err| switch (err) {
            error.MemoryNotOfATile => {
                try say.writeAll("the memory of the tree is not the memory of a tile\n");
                try say.flush();
                std.process.exit(1);
            },
            else => return err,
        };
        var session: Session = .{
            .runner = runner,
            .io = io,
            .keys = driven,
            .net = devices.net,
            .nat = if (options.nat) &nat else null,
            .deadline = deadline,
        };
        const outcome = try runner.go(.{ .ctx = &session, .step = Session.step });
        try out.flush();
        if (!runner.returned) try say.writeAll("a hart did not come back to the loader\n");

        const failed = switch (outcome) {
            .reboot => if (runner.returned) continue else true,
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
        const unsaid = options.stop_on != null and !runner.console.said and !session.quit;
        if (unsaid) try say.print("the guest never said {s}\n", .{options.stop_on.?});
        if (failed or unsaid or !runner.returned) {
            try say.flush();
            Console.give();
            std.process.exit(1);
        }
        return;
    }
}

/// What the command line adds between exits: keys, the network and the time the guest has.
const Session = struct {
    runner: *Runner,
    io: std.Io,
    keys: bool,
    net: ?*device.virtio.Net,
    nat: ?*netmod.Nat,
    deadline: ?i96,
    timed_out: bool = false,
    quit: bool = false,

    fn step(ctx: *anyopaque) bool {
        const self: *Session = @ptrCast(@alignCast(ctx));
        self.pumpNet();
        if (self.keys) {
            var typed: [64]u8 = undefined;
            var got: []const u8 = Console.poll(&typed);
            if (std.mem.indexOfScalar(u8, got, Console.farewell)) |end| {
                self.quit = true;
                got = got[0..end];
            }
            // What the ring has no room for is lost, as on a serial line.
            if (got.len > 0) _ = self.runner.machine.feed(got) catch return false;
            if (self.quit) return false;
        }
        if (self.deadline) |when| if (std.Io.Clock.awake.now(self.io).nanoseconds > when) {
            self.timed_out = true;
            return false;
        };
        return true;
    }

    fn pumpNet(self: *Session) void {
        const net = self.net orelse return;
        const nat = self.nat orelse return;
        var frame: [device.virtio.Net.max_frame]u8 = undefined;
        var answer: [device.virtio.Net.max_frame]u8 = undefined;
        for (0..64) |_| {
            const length = (net.receive(&self.runner.memory, &frame) catch break) orelse break;
            if (nat.fromGuest(frame[0..length], &answer)) |reply| _ = net.send(&self.runner.memory, reply) catch break;
        }
        if (nat.poll(&answer)) |reply| _ = net.send(&self.runner.memory, reply) catch return;
    }
};
