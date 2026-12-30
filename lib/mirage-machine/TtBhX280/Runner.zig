//! A `tt-bh-x280` machine on a real card: the claim on a tile, its memory, the firmware of its
//! harts and the console. Linux only.
//!
//! ```zig
//! const runner = try Runner.create(gpa, io, blob, firmware, sink, .{});
//! defer runner.destroy();
//! try runner.boot(.{});
//! const outcome = try runner.go(host);
//! ```

const std = @import("std");
const builtin = @import("builtin");
const tt = @import("tenstorrent");
const mailbox = @import("tenstorrent-mailbox");
const core = @import("mirage-core");
const device = @import("mirage-device");
const GuestMemory = @import("mirage-memory").GuestMemory;
const Machine = @import("../TtBhX280.zig");

const l2cpu = tt.l2cpu;
const protocol = l2cpu.protocol;

const Runner = @This();

const max_cards = 8;
/// The tree goes below the loader, which leaves the start of memory to the firmware.
pub const tree_at = protocol.code - (1 << 20);

pub const Options = struct {
    /// Null takes the first card with a tile that is free.
    card: ?u8 = null,
    /// Where the firmware is loaded and entered. Zero is the start of memory.
    firmware_at: u64 = 0,
    /// What each hart gets after its number. Null gives the address of the tree.
    arg: ?u64 = null,
    /// Where to say why a card could not be used.
    say: ?*std.Io.Writer = null,
};

gpa: std.mem.Allocator,
io: std.Io,
/// Both must outlive the runner.
blob: []const u8,
firmware: []const u8,
options: Options,
card: tt.Device,
number: u8,
tile: u2,
mapped: l2cpu.Memory,
regions: [1]GuestMemory.Region,
memory: GuestMemory,
link: Link,
/// What the guest prints goes through here. Set `console.watch` to have `go` end at a text.
console: device.Uart16550,
sink: *std.Io.Writer,
/// Good from `boot` on.
machine: Machine,
sequences: [mailbox.harts]u32,
started: u32,
/// False if a hart did not come back to the loader, so the tile cannot be booted again.
returned: bool,
next: ?core.Launch.Host,

/// Claim a tile and map its memory. Nothing runs on it until `boot`.
pub fn create(
    gpa: std.mem.Allocator,
    io: std.Io,
    blob: []const u8,
    firmware: []const u8,
    sink: *std.Io.Writer,
    options: Options,
) !*Runner {
    const self = try gpa.create(Runner);
    errdefer gpa.destroy(self);
    self.gpa = gpa;
    self.io = io;
    self.blob = blob;
    self.firmware = firmware;
    self.options = options;
    self.sink = sink;
    self.console = .{ .sink = sink };
    self.started = 0;
    self.returned = true;
    try self.open();
    errdefer self.card.close();
    self.mapped = try l2cpu.mapMemory(&self.card, self.tile);
    self.memory = .{ .regions = &self.regions };
    self.link = .{ .card = &self.card, .io = io, .tile = self.tile, .memory = &self.memory };
    return self;
}

/// Stop the harts and give the card back. The tile stays out of reset with its loader running.
pub fn destroy(self: *Runner) void {
    self.halt();
    l2cpu.unmapMemory(&self.card, self.mapped);
    self.card.close();
    self.gpa.destroy(self);
}

/// Load the firmware and the tree, and start the harts.
pub fn boot(self: *Runner, devices: Machine.Devices) !void {
    try self.machine.init(self.io, self.link.cardInterface(), &self.memory, self.blob, devices);
    const ram = self.machine.tree.ram;
    if (ram.base != l2cpu.dram_cached or ram.len > self.mapped.bytes.len) return error.MemoryNotOfATile;
    self.regions[0] = .{ .gpa = ram.base, .len = ram.len, .backing = .{ .shared = self.mapped.bytes[0..@intCast(ram.len)] } };
    self.memory.written = null;

    const at = if (self.options.firmware_at == 0) l2cpu.dram_cached else self.options.firmware_at;
    try self.place(at);
    try l2cpu.load(&self.card, self.tile, tree_at, self.blob);
    try self.machine.prepare();
    while (self.started < self.machine.tree.harts) : (self.started += 1) {
        self.sequences[self.started] = try l2cpu.run(&self.card, self.tile, @intCast(self.started), at, self.options.arg orelse tree_at);
    }
}

/// Serve the guest until it ends, `host` says to, or it prints what the console watches for.
/// The harts are back in the loader afterwards, so a `reboot` is another `boot`.
pub fn go(self: *Runner, host: ?core.Launch.Host) !Machine.Outcome {
    self.next = host;
    errdefer self.halt();
    const outcome = try self.machine.run(.{ .ctx = self, .step = step });
    self.drain();
    if (outcome == .lost) self.started = 0 else self.halt();
    return outcome;
}

fn step(ctx: *anyopaque) bool {
    const self: *Runner = @ptrCast(@alignCast(ctx));
    self.drain();
    if (self.console.said) return false;
    const host = self.next orelse return true;
    return host.step(host.ctx);
}

fn drain(self: *Runner) void {
    var bytes: [512]u8 = undefined;
    const said = self.machine.drain(&bytes) catch return;
    const port = self.console.device(0);
    for (said) |byte| port.vtable.write(port.ctx, 0, .byte, byte);
    if (said.len > 0) self.sink.flush() catch {};
}

fn halt(self: *Runner) void {
    if (self.started == 0) return;
    self.returned = true;
    self.machine.stop() catch {
        self.returned = false;
    };
    for (0..self.started) |hart| {
        _ = l2cpu.wait(&self.card, self.io, self.tile, @intCast(hart), self.sequences[hart], .fromSeconds(2)) catch {
            self.returned = false;
        };
    }
    self.started = 0;
}

/// Put the firmware where it is linked to run.
fn place(self: *Runner, at: u64) !void {
    const end = std.math.add(u64, at, self.firmware.len) catch return error.FirmwareDoesNotFit;
    // A small program may sit in the loader's own megabyte, past the loader.
    if (at >= protocol.program and end <= protocol.code + protocol.size) {
        return l2cpu.write(&self.card, self.tile, at, self.firmware);
    }
    if (end > tree_at) return error.FirmwareDoesNotFit;
    return l2cpu.load(&self.card, self.tile, at, self.firmware);
}

/// Take the card that was asked for, or else the first one with a tile that is free. The claim on
/// it is held until it closes.
fn open(self: *Runner) !void {
    const asked = self.options.card;
    var number: u8 = asked orelse 0;
    const end: u8 = if (asked) |one| one +| 1 else max_cards;
    while (number < end) : (number += 1) {
        self.card = tt.Device.open(number) catch |err| {
            if (asked != null) try self.complain(number, err);
            continue;
        };
        const tile = self.claimTile() catch |err| {
            try self.complain(number, err);
            self.card.close();
            continue;
        };
        if (tile) |one| {
            self.number = number;
            self.tile = one;
            return;
        }
        self.card.close();
    }
    return error.NoFreeTile;
}

fn complain(self: *Runner, number: u8, err: anyerror) !void {
    const say = self.options.say orelse return;
    try say.print("card {d}: {t}\n", .{ number, err });
}

fn claimTile(self: *Runner) !?u2 {
    const card = &self.card;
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
        else if (try l2cpu.idle(card, tile) or try self.reclaim(tile))
            .idle
        else
            .busy;
    }
    const tile = Machine.choose(states) orelse return null;
    if (states[tile] == .in_reset) try l2cpu.boot(card, self.io, tile);
    return tile;
}

/// Stop the firmware that a run which died left behind. The claim says nobody else runs it.
fn reclaim(self: *Runner, tile: u2) !bool {
    const at = l2cpu.tiles[tile];
    var bytes: [4]u8 = undefined;
    try self.card.read(at, mailbox.address + @offsetOf(mailbox.Mailbox, "magic"), &bytes);
    if (std.mem.readInt(u32, &bytes, .little) != mailbox.magic) return false;
    std.mem.writeInt(u32, &bytes, 1, .little);
    try self.card.write(at, mailbox.address + @offsetOf(mailbox.Mailbox, "stop"), &bytes);
    for (0..mailbox.harts) |hart| try l2cpu.interrupt(&self.card, tile, @intCast(hart));
    try self.io.sleep(.fromMilliseconds(100), .awake);
    return l2cpu.idle(&self.card, tile);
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
