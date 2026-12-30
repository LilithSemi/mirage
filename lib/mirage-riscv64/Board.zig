//! A River board as its device tree describes it.

const std = @import("std");
const dtree = @import("dtree");
const device = @import("mirage-device");
const testing = @import("mirage-testing");

const Board = @This();

pub const Kind = enum {
    maskrom,
    flash,
    sram,
    clint,
    plic,
    aplic_machine,
    aplic_supervisor,
    imsic_machine,
    imsic_supervisor,
    uart,
    sdhci,
    ctrl_proto,
    spd_info,
    reset,
    display,
    flash_port,
};

pub const Window = struct {
    base: u64,
    len: u64,

    pub fn overlaps(self: Window, other: Window) bool {
        return self.base < other.base + other.len and other.base < self.base + self.len;
    }
};

pub const Entry = struct { kind: Kind, window: Window, irq: u32 = 0, shift: u2 = 0 };

pub const max_entries = 16;
/// The bytes of the memory controller's `spd_info` block.
pub const spd_info_len = 64;
pub const max_skipped = 32;
const max_depth = 8;

/// The interrupts the controller's two contexts drive, machine first.
const contexts = [_]u32{ 0xb, 0x9 };

ram: Window,
entries: [max_entries]Entry,
count: usize,
/// Devices of the tree with no model here. The names point into the blob.
skipped: [max_skipped][]const u8,
skipped_count: usize,
/// The interrupt sources of the PLIC or of the APLIC.
sources: u32,
/// The board has an APLIC and an IMSIC in place of a PLIC.
aia: bool,
/// The hart has the Ssaia CSRs.
ssaia: bool,
/// Where the first stage and the firmware start in the flash.
fsbl_offset: u64,
firmware_offset: ?u64,
/// The partitions of the flash, in the order the tree lists them.
partitions: [device.FlashPort.max_partitions]device.FlashPort.Partition,
partition_count: usize,
/// The mode of the display, where there is one.
screen: device.ScanoutDisplay.Mode = .{},
/// The `model` of the root node. It points into the blob.
model: []const u8,

pub const Error = error{
    BadTree,
    NoMemory,
    NoFlash,
    NoClint,
    NoPlic,
    NoSsaia,
    NoFsbl,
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
    label: []const u8 = "",
    reg: []const u8 = "",
    interrupts: []const u8 = "",
    extended: []const u8 = "",
    reg_shift: u32 = 0,
    spd_base: []const u8 = "",
    spd_size: u32 = 0,
    ndev: u32 = 0,
    num_ids: u32 = 0,
    num_sources: u32 = 0,
    extensions: []const u8 = "",
    children: bool = false,
    screen: device.ScanoutDisplay.Mode = .{},

    fn is(self: Node, name: []const u8) bool {
        var each = std.mem.splitScalar(u8, self.compatible, 0);
        while (each.next()) |one| if (std.mem.eql(u8, one, name)) return true;
        return false;
    }

    fn has(self: Node, extension: []const u8) bool {
        var each = std.mem.splitScalar(u8, self.extensions, 0);
        while (each.next()) |one| if (std.mem.eql(u8, one, extension)) return true;
        return false;
    }
};

pub fn cell(value: []const u8, index: usize) ?u32 {
    if (value.len < (index + 1) * 4) return null;
    return std.mem.readInt(u32, value[index * 4 ..][0..4], .big);
}

pub fn number(value: []const u8, at: usize, cells: u32) error{BadTree}!u64 {
    if (cells < 1 or cells > 2) return error.BadTree;
    var result: u64 = 0;
    for (0..cells) |index| result = result << 32 | (cell(value, at + index) orelse return error.BadTree);
    return result;
}

fn window(node: Node, parent: Node) Error!Window {
    const base = try number(node.reg, 0, parent.address_cells);
    const len = try number(node.reg, parent.address_cells, parent.size_cells);
    if (len == 0) return error.BadWindow;
    _ = std.math.add(u64, base, len) catch return error.BadWindow;
    return .{ .base = base, .len = len };
}

/// Take one property of a display node. A name that is not part of the mode is left alone.
fn screenProp(mode: *device.ScanoutDisplay.Mode, name: []const u8, value: u32) void {
    const h = &mode.horizontal;
    const v = &mode.vertical;
    const fields = [_]struct { []const u8, *u32 }{
        .{ "hactive", &h.active },           .{ "vactive", &v.active },
        .{ "hfront-porch", &h.front_porch }, .{ "vfront-porch", &v.front_porch },
        .{ "hsync-len", &h.sync },           .{ "vsync-len", &v.sync },
        .{ "hback-porch", &h.back_porch },   .{ "vback-porch", &v.back_porch },
        .{ "strides", &mode.stride },        .{ "pixel-clock-hz", &mode.pixel_clock },
    };
    for (fields) |field| {
        if (std.mem.eql(u8, name, field[0])) field[1].* = value;
    }
    if (std.mem.eql(u8, name, "hsync-active")) h.positive = value != 0;
    if (std.mem.eql(u8, name, "vsync-active")) v.positive = value != 0;
}

pub fn parse(blob: []const u8) Error!Board {
    const reader = dtree.Reader.initBuffer(blob) catch return error.BadTree;
    var walk = reader.nodeIterator();
    var stack: [max_depth]Node = undefined;
    var depth: usize = 0;

    var self: Board = .{
        .ram = .{ .base = 0, .len = 0 },
        .entries = undefined,
        .count = 0,
        .skipped = undefined,
        .skipped_count = 0,
        .sources = 0,
        .aia = false,
        .ssaia = false,
        .fsbl_offset = 0,
        .firmware_offset = null,
        .model = "",
        .partitions = undefined,
        .partition_count = 0,
    };
    var fsbl: ?u64 = null;

    while (walk.next() catch return error.BadTree) |token| switch (token) {
        .begin => |begin| {
            if (depth == max_depth) return error.BadTree;
            stack[depth] = .{ .name = begin.name };
            depth += 1;
        },
        .prop => |prop| {
            if (depth == 0) return error.BadTree;
            const node = &stack[depth - 1];
            const text = std.mem.sliceTo(prop.value, 0);
            if (std.mem.eql(u8, prop.name, "#address-cells")) {
                node.address_cells = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.eql(u8, prop.name, "#size-cells")) {
                node.size_cells = cell(prop.value, 0) orelse return error.BadTree;
            } else if (depth == 1 and std.mem.eql(u8, prop.name, "model")) {
                self.model = text;
            } else if (std.mem.eql(u8, prop.name, "compatible")) {
                node.compatible = prop.value;
            } else if (std.mem.eql(u8, prop.name, "device_type")) {
                node.device_type = text;
            } else if (std.mem.eql(u8, prop.name, "label")) {
                node.label = text;
            } else if (std.mem.eql(u8, prop.name, "reg")) {
                node.reg = prop.value;
            } else if (std.mem.eql(u8, prop.name, "interrupts")) {
                node.interrupts = prop.value;
            } else if (std.mem.eql(u8, prop.name, "interrupts-extended")) {
                node.extended = prop.value;
            } else if (std.mem.eql(u8, prop.name, "reg-shift")) {
                node.reg_shift = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.eql(u8, prop.name, "harbor,spd-info-base")) {
                node.spd_base = prop.value;
            } else if (std.mem.eql(u8, prop.name, "harbor,spd-info-size")) {
                node.spd_size = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.startsWith(u8, prop.name, "harbor,")) {
                if (cell(prop.value, 0)) |value| screenProp(&node.screen, prop.name["harbor,".len..], value);
            } else if (std.mem.eql(u8, prop.name, "riscv,ndev")) {
                node.ndev = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.eql(u8, prop.name, "riscv,num-ids")) {
                node.num_ids = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.eql(u8, prop.name, "riscv,num-sources")) {
                node.num_sources = cell(prop.value, 0) orelse return error.BadTree;
            } else if (std.mem.eql(u8, prop.name, "riscv,children")) {
                node.children = true;
            } else if (std.mem.eql(u8, prop.name, "riscv,isa-extensions")) {
                node.extensions = prop.value;
            }
        },
        .end => {
            if (depth == 0) return error.BadTree;
            depth -= 1;
            if (depth == 0) continue;
            const node = stack[depth];
            const parent = stack[depth - 1];
            if (std.mem.eql(u8, node.device_type, "cpu")) {
                if (node.has("ssaia")) self.ssaia = true;
                continue;
            }
            if (node.reg.len == 0) continue;

            if (depth >= 2 and stack[depth - 2].is("jedec,spi-nor")) {
                const offset = try number(node.reg, 0, parent.address_cells);
                if (self.partition_count < self.partitions.len) {
                    const size = try number(node.reg, parent.address_cells, parent.size_cells);
                    self.partitions[self.partition_count] = .{ .base = offset, .len = size };
                    self.partition_count += 1;
                }
                if (std.mem.eql(u8, node.label, "river-fsbl")) fsbl = offset;
                if (std.mem.eql(u8, node.label, "river-firmware")) self.firmware_offset = offset;
                continue;
            }
            // Only the root and a simple bus hold devices at bus addresses.
            if (depth != 1 and !parent.is("simple-bus")) continue;
            if (std.mem.eql(u8, node.device_type, "memory")) {
                self.ram = try window(node, parent);
                continue;
            }
            if (node.spd_base.len > 0) {
                const base = try number(node.spd_base, 0, @intCast(node.spd_base.len / 4));
                if (node.spd_size != spd_info_len) return error.BadWindow;
                try self.append(.{ .kind = .spd_info, .window = .{ .base = base, .len = spd_info_len } });
                continue;
            }
            try self.add(node, parent);
        },
    };

    if (self.ram.len == 0) return error.NoMemory;
    const flash = self.find(.flash) orelse return error.NoFlash;
    if (self.find(.clint) == null) return error.NoClint;
    var aia: u32 = 0;
    for ([_]Kind{ .aplic_machine, .aplic_supervisor, .imsic_machine, .imsic_supervisor }) |kind| {
        if (self.find(kind) != null) aia += 1;
    }
    self.aia = aia != 0;
    if (self.aia) {
        // Half of the set, or a controller of each kind, is no board.
        if (aia != 4 or self.find(.plic) != null) return error.BadTree;
        if (!self.ssaia) return error.NoSsaia;
    } else if (self.find(.plic) == null) return error.NoPlic;
    self.fsbl_offset = fsbl orelse return error.NoFsbl;
    if (self.fsbl_offset >= flash.window.len) return error.BadWindow;
    if (self.firmware_offset) |offset| if (offset >= flash.window.len) return error.BadWindow;

    for (self.entries[0..self.count], 0..) |one, index| {
        if (one.irq > self.sources) return error.BadInterrupt;
        if (one.window.overlaps(self.ram)) return error.BadWindow;
        for (self.entries[index + 1 .. self.count]) |other| {
            if (one.window.overlaps(other.window)) return error.BadWindow;
        }
    }
    return self;
}

fn add(self: *Board, node: Node, parent: Node) Error!void {
    const kind: ?Kind = if (node.is("harbor,maskrom"))
        .maskrom
    else if (node.is("jedec,spi-nor"))
        .flash
    else if (node.is("harbor,sram"))
        .sram
    else if (node.is("riscv,clint0"))
        .clint
    else if (node.is("sifive,plic-1.0.0"))
        .plic
    else if (node.is("riscv,aplic"))
        if (node.children) .aplic_machine else .aplic_supervisor
    else if (node.is("riscv,imsics"))
        try imsicLevel(node)
    else if (node.is("ns16550a"))
        .uart
    else if (node.is("harbor,sdhci"))
        .sdhci
    else if (node.is("river,ctrl-proto"))
        .ctrl_proto
    else if (node.is("harbor,reset-controller"))
        .reset
    else if (node.is("harbor,display"))
        .display
    else if (node.is("harbor,spi-flash-port"))
        .flash_port
    else
        null;

    const known = kind orelse return self.skip(node.name);
    if (self.find(known) != null) return self.skip(node.name);

    var entry: Entry = .{ .kind = known, .window = try window(node, parent) };
    if (node.interrupts.len > 0) entry.irq = cell(node.interrupts, 0) orelse return error.BadTree;
    const len = entry.window.len;
    switch (known) {
        .clint => if (len != device.Clint.len) return error.BadWindow,
        .sdhci => if (len != device.Sdio.len) return error.BadWindow,
        .ctrl_proto => if (len != device.CtrlProto.len) return error.BadWindow,
        .reset => if (len != device.ResetController.len) return error.BadWindow,
        .plic => {
            if (len != device.Plic.len) return error.BadWindow;
            if (node.ndev >= device.Plic.max_sources) return error.BadInterrupt;
            self.sources = node.ndev;
            // Each context is a phandle and an interrupt number.
            if (node.extended.len != contexts.len * 8) return error.BadContexts;
            for (contexts, 0..) |want, index| {
                if (cell(node.extended, index * 2 + 1) != want) return error.BadContexts;
            }
        },
        .aplic_machine, .aplic_supervisor => {
            if (len != device.Aplic.len) return error.BadWindow;
            if (node.num_sources == 0 or node.num_sources >= device.Aplic.max_sources) return error.BadInterrupt;
            // The two domains count the same wires.
            if (self.sources != 0 and self.sources != node.num_sources) return error.BadInterrupt;
            self.sources = node.num_sources;
        },
        .imsic_machine, .imsic_supervisor => {
            if (len != device.Imsic.len) return error.BadWindow;
            if (node.num_ids != device.Imsic.max_id) return error.BadInterrupt;
        },
        .uart => {
            if (node.reg_shift > 3) return error.BadWindow;
            entry.shift = @intCast(node.reg_shift);
            if (len < @as(u64, device.Uart16550.len) << entry.shift) return error.BadWindow;
        },
        .flash_port => if (len != device.FlashPort.len) return error.BadWindow,
        .display => {
            if (len != device.ScanoutDisplay.len) return error.BadWindow;
            self.screen = node.screen;
        },
        .maskrom, .flash, .sram, .spd_info => {},
    }
    try self.append(entry);
}

/// Which privilege an IMSIC node serves, from the interrupt it drives.
fn imsicLevel(node: Node) Error!Kind {
    return switch (cell(node.extended, 1) orelse return error.BadContexts) {
        contexts[0] => .imsic_machine,
        contexts[1] => .imsic_supervisor,
        else => error.BadContexts,
    };
}

fn append(self: *Board, entry: Entry) Error!void {
    if (self.count == max_entries) return error.TooManyDevices;
    self.entries[self.count] = entry;
    self.count += 1;
}

fn skip(self: *Board, name: []const u8) void {
    if (self.skipped_count == max_skipped) return;
    self.skipped[self.skipped_count] = name;
    self.skipped_count += 1;
}

pub fn find(self: *const Board, kind: Kind) ?Entry {
    for (self.entries[0..self.count]) |one| {
        if (one.kind == kind) return one;
    }
    return null;
}

/// What a test changes in the sample tree.
pub const Sample = struct {
    ram: u32 = 32 * 1024 * 1024,
    fsbl: u32 = 0x30_0000,
    firmware: u32 = 0x40_0000,
    flash: bool = true,
    sdhci: bool = true,
    swapped_contexts: bool = false,
    reset: bool = false,
    controller: enum { plic, aia, half_aia } = .plic,
    ssaia: bool = true,
    /// Adds a device that has no model.
    extra: bool = false,
};

fn open(tree: *dtree.Builder, name: []const u8, compatible: []const u8, base: u32, len: u32) !void {
    try tree.beginNode(name);
    try tree.propString("compatible", compatible);
    try tree.propCells("reg", &.{ base, len });
}

/// A small tree in the layout of Delta V1, for tests. The caller frees it.
pub fn sample(gpa: std.mem.Allocator, options: Sample) ![]u8 {
    var tree = dtree.Builder.init(gpa);
    defer tree.deinit();

    try tree.beginNode("");
    try tree.propU32("#address-cells", 1);
    try tree.propU32("#size-cells", 1);

    try tree.beginNode("cpus");
    try tree.propU32("#address-cells", 1);
    try tree.propU32("#size-cells", 0);
    try tree.beginNode("cpu@0");
    try tree.propString("device_type", "cpu");
    try tree.propString("riscv,isa-extensions", if (options.ssaia) "ssaia" else "sstc");
    try tree.propU32("reg", 0);
    try tree.endNode();
    try tree.endNode();

    try tree.beginNode("memory@80000000");
    try tree.propString("device_type", "memory");
    try tree.propCells("reg", &.{ 0x8000_0000, options.ram });
    try tree.endNode();

    try tree.beginNode("soc");
    try tree.propString("compatible", "simple-bus");
    try tree.propU32("#address-cells", 1);
    try tree.propU32("#size-cells", 1);

    try open(&tree, "maskrom@10000", "harbor,maskrom", 0x1_0000, 0x800);
    try tree.endNode();
    try open(&tree, "sram@8000000", "harbor,sram", 0x800_0000, 0x1_0000);
    try tree.endNode();
    try open(&tree, "clint0@2000000", "riscv,clint0", 0x200_0000, 0x1_0000);
    try tree.endNode();
    if (options.controller == .plic) {
        try open(&tree, "plic@4000000", "sifive,plic-1.0.0", 0x400_0000, 0x400_0000);
        try tree.propU32("riscv,ndev", 5);
        const first: u32 = if (options.swapped_contexts) 0x9 else 0xb;
        const second: u32 = if (options.swapped_contexts) 0xb else 0x9;
        try tree.propCells("interrupts-extended", &.{ 1, first, 1, second });
        try tree.endNode();
    } else {
        try open(&tree, "aplic@c004000", "riscv,aplic", 0xc00_4000, 0x4000);
        try tree.propU32("riscv,num-sources", 8);
        try tree.endNode();
        try open(&tree, "aplic@c000000", "riscv,aplic", 0xc00_0000, 0x4000);
        try tree.propU32("riscv,num-sources", 8);
        try tree.propU32("riscv,children", 2);
        try tree.endNode();
        try open(&tree, "imsics@28000000", "riscv,imsics", 0x2800_0000, 0x1000);
        try tree.propU32("riscv,num-ids", 63);
        try tree.propCells("interrupts-extended", &.{ 1, 0x9 });
        try tree.endNode();
        if (options.controller == .aia) {
            try open(&tree, "imsics@24000000", "riscv,imsics", 0x2400_0000, 0x1000);
            try tree.propU32("riscv,num-ids", 63);
            try tree.propCells("interrupts-extended", &.{ 1, 0xb });
            try tree.endNode();
        }
    }
    try open(&tree, "ns16550a@10000000", "ns16550a", 0x1000_0000, 0x1000);
    try tree.propU32("interrupts", 1);
    try tree.propU32("reg-shift", 2);
    try tree.endNode();
    if (options.sdhci) {
        try open(&tree, "sdhci@10001000", "harbor,sdhci", 0x1000_1000, 0x1000);
        try tree.propU32("interrupts", 2);
        try tree.endNode();
    }
    if (options.reset) {
        try open(&tree, "reset-controller@10003000", "harbor,reset-controller", 0x1000_3000, 0x1000);
        try tree.endNode();
    }
    if (options.extra) {
        try open(&tree, "watchdog@10004000", "harbor,watchdog", 0x1000_4000, 0x1000);
        try tree.endNode();
    }
    if (options.flash) {
        try open(&tree, "spi-nor@20000000", "jedec,spi-nor", 0x2000_0000, 16 * 1024 * 1024);
        try tree.beginNode("partitions");
        try tree.propU32("#address-cells", 1);
        try tree.propU32("#size-cells", 1);
        for ([_]struct { []const u8, []const u8, u32 }{
            .{ "partition@1", "river-fsbl", options.fsbl },
            .{ "partition@2", "river-firmware", options.firmware },
        }) |partition| {
            try tree.beginNode(partition[0]);
            try tree.propString("label", partition[1]);
            try tree.propCells("reg", &.{ partition[2], 0x10_0000 });
            try tree.endNode();
        }
        try tree.endNode();
        try tree.endNode();
    }

    try tree.endNode();
    try tree.endNode();
    return tree.finish();
}

fn parsed(options: Sample) !Board {
    const blob = try sample(testing.allocator(), options);
    defer testing.allocator().free(blob);
    var board = try parse(blob);
    // The names point into the blob, which is gone when this returns.
    board.skipped_count = 0;
    return board;
}

test "a tree gives the memory, the devices and the flash partitions" {
    const board = try parsed(.{});
    try testing.expectEqual(@as(u64, 0x8000_0000), board.ram.base);
    try testing.expectEqual(@as(u64, 32 * 1024 * 1024), board.ram.len);
    try testing.expectEqual(@as(u64, 0x2000_0000), board.find(.flash).?.window.base);
    try testing.expectEqual(@as(u32, 1), board.find(.uart).?.irq);
    try testing.expectEqual(@as(u2, 2), board.find(.uart).?.shift);
    try testing.expectEqual(@as(u32, 2), board.find(.sdhci).?.irq);
    try testing.expectEqual(@as(u32, 5), board.sources);
    try std.testing.expect(!board.aia);
    try testing.expectEqual(@as(u64, 0x30_0000), board.fsbl_offset);
    try testing.expectEqual(@as(?u64, 0x40_0000), board.firmware_offset);
}

test "a tree with an APLIC and an IMSIC is an AIA board" {
    const board = try parsed(.{ .controller = .aia });
    try std.testing.expect(board.aia and board.ssaia);
    try testing.expectEqual(@as(u32, 8), board.sources);
    try testing.expectEqual(@as(u64, 0xc00_0000), board.find(.aplic_machine).?.window.base);
    try testing.expectEqual(@as(u64, 0xc00_4000), board.find(.aplic_supervisor).?.window.base);
    try testing.expectEqual(@as(u64, 0x2400_0000), board.find(.imsic_machine).?.window.base);
    try testing.expectEqual(@as(u64, 0x2800_0000), board.find(.imsic_supervisor).?.window.base);
    try testing.expectError(error.BadTree, parsed(.{ .controller = .half_aia }));
    try testing.expectError(error.NoSsaia, parsed(.{ .controller = .aia, .ssaia = false }));
}

test "a device with no model is named" {
    const blob = try sample(testing.allocator(), .{ .extra = true });
    defer testing.allocator().free(blob);
    const board = try parse(blob);
    try testing.expectEqual(@as(usize, 1), board.skipped_count);
    try testing.expectEqualSlices(u8, "watchdog@10004000", board.skipped[0]);
}

test "a tree that cannot be a river board is refused" {
    try testing.expectError(error.NoFlash, parsed(.{ .flash = false }));
    try testing.expectError(error.BadContexts, parsed(.{ .swapped_contexts = true }));
    try testing.expectError(error.BadTree, parse("junk"));
    try testing.expectError(error.BadWindow, parsed(.{ .ram = 0 }));
    try std.testing.expect((try parsed(.{ .sdhci = false })).find(.sdhci) == null);
}
