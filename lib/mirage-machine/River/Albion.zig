//! Albion beside a River hart: the boot port and the channel 0 window of the bus, and the
//! serial port of the enclave.
//!
//! River has no DRAM gate, bus guard or mailbox interrupt for the enclave yet, so this has
//! none either.

const std = @import("std");
const albion = @import("mirage-albion");
const device = @import("mirage-device");

const Bus = device.Bus;
pub const Enclave = albion.Enclave;

const Albion = @This();

pub const Config = struct {
    /// The mask ROM of the enclave as an ELF, and the device tree of the same Albion build.
    rom: []const u8,
    tree: []const u8,
    /// Where the hart finds the boot port and channel 0 of the mailbox.
    boot: u64,
    window: u64,
    /// Seeds the noise source of the enclave.
    seed: [32]u8,
    /// Takes the serial port of the enclave, a line at a time.
    say: *std.Io.Writer,
};

pub const boot_len = 0x100;
pub const window_len = albion.Mailbox.channel_size;

gpa: std.mem.Allocator,
enclave: Enclave,
dram: []const u8,
dram_base: u64,
boot_base: u64,
window_base: u64,
noise: std.Random.DefaultCsprng,
say: *std.Io.Writer,
line: [200]u8 = undefined,
used: usize = 0,

/// On the heap, because the enclave holds the address.
pub fn create(gpa: std.mem.Allocator, config: Config, dram_base: u64, dram: []const u8) Enclave.Error!*Albion {
    const self = try gpa.create(Albion);
    errdefer gpa.destroy(self);
    self.* = .{
        .gpa = gpa,
        .enclave = undefined,
        .dram = dram,
        .dram_base = dram_base,
        .boot_base = config.boot,
        .window_base = config.window,
        .noise = .init(config.seed),
        .say = config.say,
    };
    self.enclave = try .init(gpa, config.tree, config.rom, .{ .ctx = self, .vtable = &host });
    errdefer self.enclave.deinit();
    // The window is channel 0 of the mailbox.
    if (self.enclave.mailbox.count == 0) return error.MissingDevice;
    return self;
}

pub fn destroy(self: *Albion) void {
    self.enclave.deinit();
    self.gpa.destroy(self);
}

pub fn bootPort(self: *Albion) Bus.Device {
    return .{ .base = self.boot_base, .len = boot_len, .ctx = self, .vtable = &.{ .read = readBoot, .write = writeBoot } };
}

pub fn window(self: *Albion) Bus.Device {
    return .{ .base = self.window_base, .len = window_len, .ctx = self, .vtable = &.{ .read = readWindow, .write = writeWindow } };
}

const host: Enclave.Host.VTable = .{
    .readDram = readDram,
    .hartsInReset = hartsInReset,
    .random = random,
    .say = serial,
};

fn cast(ctx: *anyopaque) *Albion {
    return @ptrCast(@alignCast(ctx));
}

fn readDram(ctx: *anyopaque, address: u32) ?u32 {
    const self = cast(ctx);
    const at = std.math.sub(u64, address, self.dram_base) catch return null;
    if (at >= self.dram.len or self.dram.len - at < 4) return null;
    return std.mem.readInt(u32, self.dram[@intCast(at)..][0..4], .little);
}

/// The machine does not run the hart during a hold.
fn hartsInReset(ctx: *anyopaque) bool {
    return cast(ctx).enclave.boot.hold;
}

fn random(ctx: *anyopaque, into: []u8) void {
    cast(ctx).noise.fill(into);
}

fn serial(ctx: *anyopaque, byte: u8) void {
    const self = cast(ctx);
    if (byte == '\r') return;
    if (byte != '\n') {
        self.line[self.used] = byte;
        self.used += 1;
        if (self.used < self.line.len) return;
    }
    self.say.print("albion: {s}\n", .{self.line[0..self.used]}) catch {};
    self.say.flush() catch {};
    self.used = 0;
}

// Both ports take 32 bit accesses. A narrow read gives its part of the word.

fn part(word: u32, offset: u64) u64 {
    return word >> @intCast(8 * (offset & 3));
}

fn readBoot(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    if (size == .double) return 0;
    return part(cast(ctx).enclave.boot.hostRead(@intCast(offset & ~@as(u64, 3))), offset);
}

fn writeBoot(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    cast(ctx).enclave.boot.hostWrite(@intCast(offset), @truncate(value), size == .word);
}

fn readWindow(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    if (size == .double) return 0;
    return part(cast(ctx).enclave.mailbox.read(.host, @intCast(offset & ~@as(u64, 3))), offset);
}

fn writeWindow(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    cast(ctx).enclave.mailbox.write(.host, @intCast(offset), @truncate(value), size == .word);
}
