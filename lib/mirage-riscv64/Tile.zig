//! The machine of a guest whose harts are on a card, as its device tree describes it. It has
//! memory, a PLIC with a supervisor context for each hart, and virtio devices.

const std = @import("std");
const dtree = @import("dtree");
const device = @import("mirage-device");
const testing = @import("mirage-testing");
const Board = @import("Board.zig");

const Tile = @This();

pub const Window = Board.Window;
const cell = Board.cell;
const number = Board.number;

pub const max_virtio = 8;
const max_skipped = 16;
const max_depth = 8;
const max_harts = 4;
const supervisor_external = 9;
const machine_external = 11;

pub const Virtio = struct { window: Window, irq: u32 };

ram: Window,
plic: Window,
sources: u32,
harts: u32,
/// The PLIC contexts, each at its place in `interrupts-extended`. A tree may list the machine
/// mode ones too.
contexts: u32,
/// The supervisor context of each hart.
supervisor: [max_harts]u32,
/// In the order of the tree.
virtio: [max_virtio]Virtio,
virtio_count: usize,
/// Devices of the tree with no model here. The names point into the blob.
skipped: [max_skipped][]const u8,
skipped_count: usize,

pub const Error = error{
    BadTree,
    NoMemory,
    NoPlic,
    BadContexts,
    BadInterrupt,
    BadWindow,
    TooManyDevices,
};

const Node = struct {
    name: []const u8 = "",
    address_cells: u32 = 2,
    size_cells: u32 = 1,
    compatible: []const u8 = "",
    device_type: []const u8 = "",
    reg: []const u8 = "",
    interrupts: []const u8 = "",
    extended: []const u8 = "",
    ndev: u32 = 0,

    fn is(self: Node, name: []const u8) bool {
        var each = std.mem.splitScalar(u8, self.compatible, 0);
        while (each.next()) |one| if (std.mem.eql(u8, one, name)) return true;
        return false;
    }
};

pub fn parse(blob: []const u8) Error!Tile {
    const reader = dtree.Reader.initBuffer(blob) catch return error.BadTree;
    var walk = reader.nodeIterator();
    var stack: [max_depth]Node = undefined;
    var depth: usize = 0;

    var self: Tile = .{
        .ram = .{ .base = 0, .len = 0 },
        .plic = .{ .base = 0, .len = 0 },
        .sources = 0,
        .harts = 0,
        .contexts = 0,
        .supervisor = @splat(0),
        .virtio = undefined,
        .virtio_count = 0,
        .skipped = undefined,
        .skipped_count = 0,
    };

    while (walk.next() catch return error.BadTree) |token| switch (token) {
        .begin => |begin| {
            if (depth == max_depth) return error.BadTree;
            stack[depth] = .{ .name = begin.name };
            depth += 1;
        },
        .prop => |prop| {
            if (depth == 0) return error.BadTree;
            const node = &stack[depth - 1];
            if (std.mem.eql(u8, prop.name, "#address-cells")) {
                node.address_cells = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.eql(u8, prop.name, "#size-cells")) {
                node.size_cells = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.eql(u8, prop.name, "compatible")) {
                node.compatible = prop.value;
            } else if (std.mem.eql(u8, prop.name, "device_type")) {
                node.device_type = std.mem.sliceTo(prop.value, 0);
            } else if (std.mem.eql(u8, prop.name, "reg")) {
                node.reg = prop.value;
            } else if (std.mem.eql(u8, prop.name, "interrupts")) {
                node.interrupts = prop.value;
            } else if (std.mem.eql(u8, prop.name, "interrupts-extended")) {
                node.extended = prop.value;
            } else if (std.mem.eql(u8, prop.name, "riscv,ndev")) {
                node.ndev = cell(prop.value, 0) orelse return error.BadTree;
            }
        },
        .end => {
            if (depth == 0) return error.BadTree;
            depth -= 1;
            if (depth == 0) continue;
            const node = stack[depth];
            const parent = stack[depth - 1];
            if (node.reg.len == 0) continue;
            // Only the root and a simple bus hold devices at bus addresses.
            if (depth != 1 and !parent.is("simple-bus")) continue;
            if (std.mem.eql(u8, node.device_type, "memory")) {
                self.ram = try window(node, parent);
            } else {
                try self.add(node, parent);
            }
        },
    };

    if (self.ram.len == 0) return error.NoMemory;
    if (self.plic.len == 0) return error.NoPlic;
    for (self.virtio[0..self.virtio_count], 0..) |one, index| {
        if (one.irq == 0 or one.irq > self.sources) return error.BadInterrupt;
        if (one.window.overlaps(self.ram) or one.window.overlaps(self.plic)) return error.BadWindow;
        for (self.virtio[index + 1 .. self.virtio_count]) |other| {
            if (one.window.overlaps(other.window)) return error.BadWindow;
        }
    }
    return self;
}

fn window(node: Node, parent: Node) Error!Window {
    const base = try number(node.reg, 0, parent.address_cells);
    const len = try number(node.reg, parent.address_cells, parent.size_cells);
    if (len == 0) return error.BadWindow;
    _ = std.math.add(u64, base, len) catch return error.BadWindow;
    return .{ .base = base, .len = len };
}

fn add(self: *Tile, node: Node, parent: Node) Error!void {
    if (node.is("sifive,plic-1.0.0")) {
        self.plic = try window(node, parent);
        if (self.plic.len != device.Plic.len) return error.BadWindow;
        // Only the virtio devices raise a source here, so the higher ones of a real tree are
        // never pending.
        self.sources = @min(node.ndev, device.Plic.max_sources - 1);
        // Each context is a phandle and an interrupt number.
        const count = node.extended.len / 8;
        if (node.extended.len % 8 != 0 or count > device.Plic.max_contexts) return error.BadContexts;
        self.contexts = @intCast(count);
        self.harts = 0;
        for (0..count) |index| {
            const cause = cell(node.extended, index * 2 + 1);
            if (cause == machine_external) continue;
            if (cause != supervisor_external or self.harts == max_harts) return error.BadContexts;
            self.supervisor[self.harts] = @intCast(index);
            self.harts += 1;
        }
        if (self.harts == 0) return error.BadContexts;
    } else if (node.is("virtio,mmio")) {
        if (self.virtio_count == max_virtio) return error.TooManyDevices;
        const at = try window(node, parent);
        if (at.len < device.virtio.Mmio.len) return error.BadWindow;
        const irq = cell(node.interrupts, 0) orelse return error.BadTree;
        self.virtio[self.virtio_count] = .{ .window = at, .irq = irq };
        self.virtio_count += 1;
    } else if (self.skipped_count < max_skipped) {
        self.skipped[self.skipped_count] = node.name;
        self.skipped_count += 1;
    }
}

/// What a test changes in the sample tree.
const Sample = struct {
    harts: u32 = 4,
    cause: u32 = supervisor_external,
    irq: u32 = 1,
    memory: bool = true,
};

fn sample(gpa: std.mem.Allocator, options: Sample) ![]u8 {
    var tree = dtree.Builder.init(gpa);
    defer tree.deinit();

    try tree.beginNode("");
    try tree.propU32("#address-cells", 2);
    try tree.propU32("#size-cells", 2);
    if (options.memory) {
        try tree.beginNode("memory@400030000000");
        try tree.propString("device_type", "memory");
        try tree.propCells("reg", &.{ 0x4000, 0x3000_0000, 0, 0xd000_0000 });
        try tree.endNode();
    }
    try tree.beginNode("plic@c000000");
    try tree.propString("compatible", "sifive,plic-1.0.0");
    try tree.propCells("reg", &.{ 0, 0x0c00_0000, 0, 0x400_0000 });
    try tree.propU32("riscv,ndev", 8);
    var extended: [10]u32 = @splat(options.cause);
    for (0..options.harts) |hart| extended[hart * 2] = @intCast(hart + 1);
    try tree.propCells("interrupts-extended", extended[0 .. options.harts * 2]);
    try tree.endNode();
    try tree.beginNode("virtio@10001000");
    try tree.propString("compatible", "virtio,mmio");
    try tree.propCells("reg", &.{ 0, 0x1000_1000, 0, 0x1000 });
    try tree.propU32("interrupts", options.irq);
    try tree.endNode();
    try tree.endNode();
    return tree.finish();
}

fn parsed(options: Sample) !Tile {
    const blob = try sample(testing.allocator(), options);
    defer testing.allocator().free(blob);
    var tile = try parse(blob);
    tile.skipped_count = 0;
    return tile;
}

test "a tree gives the memory, a context for each hart and the virtio windows" {
    const tile = try parsed(.{});
    try testing.expectEqual(@as(u64, 0x4000_3000_0000), tile.ram.base);
    try testing.expectEqual(@as(u64, 0xd000_0000), tile.ram.len);
    try testing.expectEqual(@as(u32, 4), tile.harts);
    try testing.expectEqual(@as(u32, 8), tile.sources);
    try testing.expectEqual(@as(usize, 1), tile.virtio_count);
    try testing.expectEqual(@as(u64, 0x1000_1000), tile.virtio[0].window.base);
}

test "a tree with machine contexts too gives the supervisor context of each hart" {
    var tree = dtree.Builder.init(testing.allocator());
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
    try tree.propU32("riscv,ndev", 128);
    try tree.propCells("interrupts-extended", &.{ 1, 11, 1, 9, 2, 11, 2, 9 });
    try tree.endNode();
    try tree.endNode();
    const blob = try tree.finish();
    defer testing.allocator().free(blob);

    const tile = try parse(blob);
    try testing.expectEqual(@as(u32, 2), tile.harts);
    try testing.expectEqual(@as(u32, 4), tile.contexts);
    try testing.expectEqual(@as(u32, 1), tile.supervisor[0]);
    try testing.expectEqual(@as(u32, 3), tile.supervisor[1]);
    try testing.expectEqual(@as(u32, device.Plic.max_sources - 1), tile.sources);
}

test "a tree that cannot be this machine is refused" {
    try testing.expectError(error.NoMemory, parsed(.{ .memory = false }));
    try testing.expectError(error.BadContexts, parsed(.{ .cause = 0xb }));
    try testing.expectError(error.BadContexts, parsed(.{ .harts = 5 }));
    try testing.expectError(error.BadInterrupt, parsed(.{ .irq = 9 }));
    try testing.expectError(error.BadTree, parse("junk"));
}
