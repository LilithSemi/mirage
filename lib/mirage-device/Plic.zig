//! The platform interrupt controller: which device interrupts are waiting, which of them a
//! context is listening for, and which one it takes next.
//!
//! A source is a level. The device holding it says when it starts and when it stops, and this
//! controller never decides that for it. A context claims the waiting source with the highest
//! priority above its threshold, and the lowest numbered source wins a tie.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const Plic = @This();

/// Sources this controller answers for, source zero included and never usable. One word of bits
/// covers them, which is what keeps the pending and enable sets to a single word each.
pub const max_sources = 32;

/// Contexts that may listen.
/// A River hart has two, and each of four harts in supervisor mode has one.
pub const max_contexts = 4;

/// The window the device tree gives it.
pub const len = 0x400_0000;

pub const reg = struct {
    pub fn priority(source: u32) u64 {
        return 4 * source;
    }
    pub const pending = 0x1000;
    pub fn enable(context: u32) u64 {
        return 0x2000 + 0x80 * @as(u64, context);
    }
    pub fn threshold(context: u32) u64 {
        return 0x20_0000 + 0x1000 * @as(u64, context);
    }
    pub fn claim(context: u32) u64 {
        return threshold(context) + 4;
    }
};

sources: u32,
contexts: u32,
priority: [max_sources]u32 = @splat(0),
/// Which sources are waiting, one bit each. Source zero is never one of them.
waiting: u32 = 0,
enabled: [max_contexts]u32 = @splat(0),
threshold: [max_contexts]u32 = @splat(0),

pub fn device(self: *Plic, base: u64) Bus.Device {
    // Source zero is not a source, so the highest one a board may ask for is one below the
    // count. A board asking for more than the arrays hold is the board being wrong, and it is
    // caught here rather than indexed past once a guest runs.
    std.debug.assert(self.sources < max_sources);
    std.debug.assert(self.contexts <= max_contexts);
    return .{
        .base = base,
        .len = len,
        .ctx = self,
        .vtable = &.{ .read = Plic.read, .write = Plic.write },
    };
}

/// Say a device's interrupt line is up. The device owns the line, so it says when it goes down
/// again with `lower`.
pub fn raise(self: *Plic, source: u32) void {
    if (source == 0 or source > self.sources) return;
    self.waiting |= @as(u32, 1) << @intCast(source);
}

pub fn lower(self: *Plic, source: u32) void {
    if (source == 0 or source > self.sources) return;
    self.waiting &= ~(@as(u32, 1) << @intCast(source));
}

/// The source this context would claim next, or zero where there is none.
fn next(self: *Plic, context: u32) u32 {
    if (context >= self.contexts) return 0;

    var best: u32 = 0;
    var best_priority: u32 = 0;
    var source: u32 = 1;
    while (source <= self.sources) : (source += 1) {
        const bit = @as(u32, 1) << @intCast(source);
        if (self.waiting & bit == 0) continue;
        if (self.enabled[context] & bit == 0) continue;

        const priority = self.priority[source];
        if (priority <= self.threshold[context]) continue;
        // The first source at a priority keeps it, so the lowest numbered one wins a tie.
        if (priority > best_priority) {
            best = source;
            best_priority = priority;
        }
    }
    return best;
}

pub fn signalled(self: *Plic, context: u32) bool {
    return self.next(context) != 0;
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    _ = size;
    const self: *Plic = @ptrCast(@alignCast(ctx));

    if (offset >= reg.threshold(0)) {
        const from = offset - reg.threshold(0);
        const context: u32 = @intCast(from / 0x1000);
        if (context >= self.contexts) return 0;

        if (from % 0x1000 == 4) {
            // Claiming takes the source away. The handler is about to run, and a source still
            // waiting would be taken twice.
            const source = self.next(context);
            self.lower(source);
            return source;
        }
        return if (from % 0x1000 == 0) self.threshold[context] else 0;
    }

    if (offset >= reg.enable(0)) {
        const from = offset - reg.enable(0);
        const context: u32 = @intCast(from / 0x80);
        if (context >= self.contexts or from % 0x80 != 0) return 0;
        return self.enabled[context];
    }

    if (offset >= reg.pending) {
        return if (offset == reg.pending) self.waiting else 0;
    }

    const source = offset / 4;
    if (source > self.sources) return 0;
    return self.priority[source];
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    _ = size;
    const self: *Plic = @ptrCast(@alignCast(ctx));

    if (offset >= reg.threshold(0)) {
        const from = offset - reg.threshold(0);
        const context: u32 = @intCast(from / 0x1000);
        if (context >= self.contexts) return;

        // A complete says the handler has finished. The source was taken away when it was
        // claimed, so there is nothing left here to undo.
        if (from % 0x1000 == 0) self.threshold[context] = @truncate(value);
        return;
    }

    if (offset >= reg.enable(0)) {
        const from = offset - reg.enable(0);
        const context: u32 = @intCast(from / 0x80);
        if (context >= self.contexts or from % 0x80 != 0) return;
        self.enabled[context] = @truncate(value);
        return;
    }

    // The pending set belongs to the devices. A guest cannot make an interrupt happen.
    if (offset >= reg.pending) return;

    const source = offset / 4;
    // Source zero has no priority to set, because it is not a source.
    if (source == 0 or source > self.sources) return;
    self.priority[source] = @truncate(value);
}

/// The one hart of a Delta board listens twice, in machine mode and in supervisor mode.
const machine = 0;
const supervisor = 1;

fn board() Plic {
    return .{ .sources = 5, .contexts = 2 };
}

test "each of four harts hears only the source it listens for" {
    var plic: Plic = .{ .sources = 5, .contexts = 4 };
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(1), .word, 1);
    bus.write(at + reg.enable(3), .word, 1 << 1);
    plic.raise(1);
    for (0..3) |context| try std.testing.expect(!plic.signalled(@intCast(context)));
    try testing.expectEqual(@as(u64, 1), bus.read(at + reg.claim(3), .word));
}

test "a context takes nothing until it is listening for the source" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    plic.raise(1);
    try std.testing.expect(!plic.signalled(machine));
    try testing.expectEqual(@as(u64, 0), bus.read(at + reg.claim(machine), .word));

    // A priority of zero never passes a threshold of zero, so a source needs both.
    bus.write(at + reg.priority(1), .word, 7);
    bus.write(at + reg.enable(machine), .word, 1 << 1);
    try std.testing.expect(plic.signalled(machine));
    try testing.expectEqual(@as(u64, 1), bus.read(at + reg.claim(machine), .word));
}

test "a claim takes the source away and a complete lets the next one through" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(1), .word, 1);
    bus.write(at + reg.priority(2), .word, 1);
    bus.write(at + reg.enable(machine), .word, (1 << 1) | (1 << 2));
    plic.raise(1);
    plic.raise(2);

    // Equal priority, so the lower numbered source goes first.
    try testing.expectEqual(@as(u64, 1), bus.read(at + reg.claim(machine), .word));
    bus.write(at + reg.claim(machine), .word, 1);
    try testing.expectEqual(@as(u64, 2), bus.read(at + reg.claim(machine), .word));
    bus.write(at + reg.claim(machine), .word, 2);
    try testing.expectEqual(@as(u64, 0), bus.read(at + reg.claim(machine), .word));
}

test "the higher priority source is taken first whatever its number" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(1), .word, 1);
    bus.write(at + reg.priority(4), .word, 6);
    bus.write(at + reg.enable(machine), .word, (1 << 1) | (1 << 4));
    plic.raise(1);
    plic.raise(4);

    try testing.expectEqual(@as(u64, 4), bus.read(at + reg.claim(machine), .word));
}

test "a threshold holds back everything that does not pass it" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(1), .word, 3);
    bus.write(at + reg.enable(machine), .word, 1 << 1);
    bus.write(at + reg.threshold(machine), .word, 3);
    plic.raise(1);

    // The threshold is a floor the priority must pass, so equal is held back.
    try std.testing.expect(!plic.signalled(machine));
    bus.write(at + reg.threshold(machine), .word, 2);
    try std.testing.expect(plic.signalled(machine));
}

test "two contexts listen separately on the one controller" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(2), .word, 4);
    bus.write(at + reg.enable(supervisor), .word, 1 << 2);
    plic.raise(2);

    // The one source, and only the context that asked for it hears about it.
    try std.testing.expect(!plic.signalled(machine));
    try std.testing.expect(plic.signalled(supervisor));
    try testing.expectEqual(@as(u64, 2), bus.read(at + reg.claim(supervisor), .word));
}

test "a source that stops before it is claimed is not claimed" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(3), .word, 2);
    bus.write(at + reg.enable(machine), .word, 1 << 3);
    plic.raise(3);
    // The uart's line drops when the guest empties it, which can happen before the handler runs.
    plic.lower(3);

    try std.testing.expect(!plic.signalled(machine));
    try testing.expectEqual(@as(u64, 0), bus.read(at + reg.claim(machine), .word));
}

test "each context has its own threshold" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(1), .word, 3);
    bus.write(at + reg.enable(machine), .word, 1 << 1);
    bus.write(at + reg.enable(supervisor), .word, 1 << 1);
    // The machine context alone is held back, so a threshold that reached the other context
    // would show up here.
    bus.write(at + reg.threshold(machine), .word, 5);
    plic.raise(1);

    try std.testing.expect(!plic.signalled(machine));
    try std.testing.expect(plic.signalled(supervisor));
    try testing.expectEqual(@as(u64, 5), bus.read(at + reg.threshold(machine), .word));
    try testing.expectEqual(@as(u64, 0), bus.read(at + reg.threshold(supervisor), .word));
}

test "a guest cannot make an interrupt happen" {
    var plic = board();
    var devices = [_]Bus.Device{plic.device(0x400_0000)};
    var bus: Bus = .{ .devices = &devices };
    const at = 0x400_0000;

    bus.write(at + reg.priority(1), .word, 4);
    bus.write(at + reg.enable(machine), .word, 1 << 1);
    // The pending set belongs to the devices that drive the lines, so a guest writing it changes
    // nothing and a driver cannot raise the interrupt it is waiting for.
    bus.write(at + reg.pending, .word, 1 << 1);

    try std.testing.expect(!plic.signalled(machine));
    try testing.expectEqual(@as(u64, 0), bus.read(at + reg.pending, .word));
    try testing.expectEqual(@as(u64, 0), bus.read(at + reg.claim(machine), .word));
}
