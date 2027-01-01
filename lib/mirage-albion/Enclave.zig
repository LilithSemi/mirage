//! The enclave: the processor, its memories and its devices, mapped as its device tree says.
//!
//! An emulated enclave has a public device secret and a noise source that the host
//! controls, so it protects nothing.

const std = @import("std");
const dtree = @import("dtree");
const Core = @import("Core.zig");
const Mailbox = @import("Mailbox.zig");
const Boot = @import("Boot.zig");

const Enclave = @This();

/// What the machine around the enclave gives to it.
pub const Host = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// A word of the DRAM of the host, or null for a bus error.
        readDram: *const fn (ctx: *anyopaque, address: u32) ?u32,
        /// All harts of the host are in reset.
        hartsInReset: *const fn (ctx: *anyopaque) bool,
        random: *const fn (ctx: *anyopaque, into: []u8) void,
        /// One byte of the serial port.
        say: *const fn (ctx: *anyopaque, byte: u8) void,
    };
};

/// The values the root device trusts.
pub const Root = struct {
    keys: [2][32]u8 = @splat(@splat(0)),
    revoked: [2]bool = @splat(true),
    floor: u32 = 0,
    /// A tree never holds the secret, so this is the public one of a dev build.
    secret: [32]u8 = "albion dev device secret: public".*,
};

pub const Error = error{ BadTree, MissingDevice, UnknownDevice, UnknownCore, UnsupportedRoot, BadRom } || std.mem.Allocator.Error;

const Kind = enum { rom, ram, id, root, serial, boot, trng, mailbox, window };

const compatibles = [_]struct { []const u8, Kind }{
    .{ "harbor,maskrom", .rom },
    .{ "lilithsemi,tcm", .ram },
    .{ "lilithsemi,albion-id", .id },
    .{ "lilithsemi,albion-root", .root },
    .{ "lilithsemi,albion-serial", .serial },
    .{ "lilithsemi,albion-boot-control", .boot },
    .{ "harbor,trng-noise", .trng },
    .{ "lilithsemi,albion-mailbox", .mailbox },
    .{ "lilithsemi,albion-host-window", .window },
};

const Range = struct {
    base: u32 = 0,
    len: u32 = 0,

    fn offset(self: Range, address: u32) ?u32 {
        const at = address -% self.base;
        return if (at < self.len) at else null;
    }
};

const Map = struct {
    ranges: std.EnumArray(Kind, Range) = .initFill(.{}),
    channels: u32 = 0,
    masters: u32 = 0,
    tier: u32 = 0,
    /// ARCHID, IMPID, FEATURES and SECURITY.
    id: [4]u32 = @splat(0),
    root: Root = .{},
    strict: bool = false,
    dram: Range = .{},

    const tiers = [_][]const u8{ "ap1-n", "ap1-mi", "ap1-s", "ap1-f", "ap1-ma" };

    const Node = struct {
        compatible: []const u8 = "",
        reg: []const u8 = "",
        core: []const u8 = "",
        channels: []const u8 = "",
        masters: []const u8 = "",
        dram: []const u8 = "",
        id: []const u8 = "",
        mode: []const u8 = "",
        source: []const u8 = "",
        key0: []const u8 = "",
        key1: []const u8 = "",
        floor: []const u8 = "",
    };

    fn parse(blob: []const u8) Error!Map {
        const reader = dtree.Reader.initBuffer(blob) catch return error.BadTree;
        var walk = reader.nodeIterator();
        var map: Map = .{};
        var node: Node = .{};
        var depth: usize = 0;
        var soc: bool = false;
        while (walk.next() catch return error.BadTree) |token| switch (token) {
            .begin => |begin| {
                depth += 1;
                if (depth == 2) soc = std.mem.eql(u8, begin.name, "soc");
                node = .{};
            },
            .prop => |prop| {
                inline for (.{
                    .{ "compatible", "compatible" },
                    .{ "reg", "reg" },
                    .{ "lilithsemi,core", "core" },
                    .{ "lilithsemi,channels", "channels" },
                    .{ "lilithsemi,masters", "masters" },
                    .{ "lilithsemi,dram", "dram" },
                    .{ "lilithsemi,id", "id" },
                    .{ "lilithsemi,mode", "mode" },
                    .{ "lilithsemi,source", "source" },
                    .{ "lilithsemi,key0", "key0" },
                    .{ "lilithsemi,key1", "key1" },
                    .{ "lilithsemi,floor", "floor" },
                }) |pair| {
                    if (std.mem.eql(u8, prop.name, pair[0])) @field(node, pair[1]) = prop.value;
                }
            },
            .end => {
                if (depth == 3 and soc) try map.add(node);
                if (depth == 0) return error.BadTree;
                depth -= 1;
                node = .{};
            },
        };
        for ([_]Kind{ .rom, .ram, .id, .root }) |kind| {
            if (map.ranges.get(kind).len == 0) return error.MissingDevice;
        }
        if (map.channels > Mailbox.max_channels or map.masters > 8) return error.BadTree;
        return map;
    }

    fn add(self: *Map, node: Node) Error!void {
        const first = std.mem.sliceTo(node.compatible, 0);
        const kind = for (compatibles) |each| {
            if (std.mem.eql(u8, first, each[0])) break each[1];
        } else return error.UnknownDevice;
        self.ranges.set(kind, try range(node.reg));
        switch (kind) {
            .id => {
                const name = std.mem.sliceTo(node.core, 0);
                self.tier = for (tiers, 1..) |each, tier| {
                    if (std.mem.eql(u8, name, each)) break @intCast(tier);
                } else return error.UnknownCore;
                for (&self.id, 0..) |*word, i| word.* = try cell(node.id, i);
            },
            .root => {
                // The values of the ports and of the fuses are not in a tree.
                if (!std.mem.eql(u8, std.mem.sliceTo(node.source, 0), "build")) return error.UnsupportedRoot;
                for ([_][]const u8{ node.key0, node.key1 }, 0..) |value, i| {
                    if (value.len == 0) continue;
                    self.root.keys[i] = try key(value);
                    self.root.revoked[i] = false;
                }
                self.root.floor = try cell(node.floor, 0);
            },
            .mailbox => self.channels = try cell(node.channels, 0),
            .boot => {
                self.masters = try cell(node.masters, 0);
                const mode = std.mem.sliceTo(node.mode, 0);
                self.strict = std.mem.eql(u8, mode, "strict");
                if (!self.strict and !std.mem.eql(u8, mode, "dev")) return error.BadTree;
            },
            .window => self.dram = try range(node.dram),
            else => {},
        }
    }

    fn key(value: []const u8) Error![32]u8 {
        const digits = std.mem.sliceTo(value, 0);
        var out: [32]u8 = undefined;
        if (digits.len != 2 * out.len) return error.BadTree;
        _ = std.fmt.hexToBytes(&out, digits) catch return error.BadTree;
        return out;
    }

    fn cell(value: []const u8, index: usize) Error!u32 {
        if (value.len < 4 * (index + 1)) return error.BadTree;
        return std.mem.readInt(u32, value[4 * index ..][0..4], .big);
    }

    fn range(value: []const u8) Error!Range {
        return .{ .base = try cell(value, 0), .len = try cell(value, 1) };
    }
};

gpa: std.mem.Allocator,
host: Host,
map: Map,
core: Core,
rom: []u8,
ram: []u8,
mailbox: Mailbox,
boot: Boot,
/// A write to the lock register hides the secret and lets the processor run code from RAM.
locked: bool = false,
noise: bool = false,
page: u32 = 0,

/// `tree` and `rom` must come from one build of Albion: the ROM takes its memory map from that tree.
pub fn init(gpa: std.mem.Allocator, tree: []const u8, rom: []const u8, host: Host) Error!Enclave {
    const map = try Map.parse(tree);
    const rom_bytes = try gpa.alloc(u8, map.ranges.get(.rom).len);
    errdefer gpa.free(rom_bytes);
    try loadElf(rom, map.ranges.get(.rom), rom_bytes);
    const ram = try gpa.alloc(u8, map.ranges.get(.ram).len);
    @memset(ram, 0);
    return .{
        .gpa = gpa,
        .host = host,
        .map = map,
        .core = processor(map),
        .rom = rom_bytes,
        .ram = ram,
        .mailbox = .{ .count = @intCast(map.channels) },
        .boot = .init(map.strict, @intCast(map.masters)),
    };
}

fn processor(map: Map) Core {
    return .init(map.ranges.get(.rom).base, .{
        .impid = map.id[1],
        .user = map.tier > 1,
        .pmp_entries = ([_]u5{ 0, 8, 8, 16, 16 })[map.tier - 1],
    });
}

/// Put the enclave as its reset leaves it.
pub fn reset(self: *Enclave) void {
    @memset(self.ram, 0);
    self.core = processor(self.map);
    self.mailbox = .{ .count = self.mailbox.count };
    self.boot = .init(self.map.strict, @intCast(self.map.masters));
    self.locked = false;
    self.noise = false;
    self.page = 0;
}

pub fn deinit(self: *Enclave) void {
    self.gpa.free(self.rom);
    self.gpa.free(self.ram);
}

/// Runs at most `most` instructions. Returns false when the processor waits for a message.
pub fn run(self: *Enclave, most: usize) bool {
    self.boot.harts(self.host.vtable.hartsInReset(self.host.ctx));
    for (0..most) |_| {
        const holds = self.boot.hold;
        if (!self.core.step(self, self.mailbox.coreInterrupt())) return false;
        // The host must act on the request before the firmware reads the answer.
        if (self.boot.hold != holds) break;
    }
    return true;
}

/// PT_LOAD segments of a 32 bit little endian ELF, by their physical address.
fn loadElf(elf: []const u8, rom: Range, into: []u8) Error!void {
    @memset(into, 0);
    if (elf.len < 52 or !std.mem.eql(u8, elf[0..6], "\x7fELF\x01\x01")) return error.BadRom;
    const headers = std.mem.readInt(u32, elf[28..32], .little);
    const size = std.mem.readInt(u16, elf[42..44], .little);
    const count = std.mem.readInt(u16, elf[44..46], .little);
    if (size < 32 or @as(u64, headers) + @as(u64, size) * count > elf.len) return error.BadRom;
    for (0..count) |i| {
        const header = elf[headers + i * size ..][0..32];
        const kind = std.mem.readInt(u32, header[0..4], .little);
        const offset = std.mem.readInt(u32, header[4..8], .little);
        const address = std.mem.readInt(u32, header[12..16], .little);
        const len = std.mem.readInt(u32, header[16..20], .little);
        if (kind != @backingInt(std.elf.PT.LOAD) or len == 0) continue;
        const at = rom.offset(address) orelse return error.BadRom;
        if (len > rom.len - at or @as(u64, offset) + len > elf.len) return error.BadRom;
        @memcpy(into[at..][0..len], elf[offset..][0..len]);
    }
}

fn memory(self: *Enclave, address: u32, len: u3) ?struct { bytes: []u8, writable: bool } {
    for ([_]Kind{ .rom, .ram }) |kind| {
        const at = self.map.ranges.get(kind).offset(address) orelse continue;
        const bytes = if (kind == .rom) self.rom else self.ram;
        if (len > bytes.len - at) return null;
        return .{ .bytes = bytes[at..][0..len], .writable = kind == .ram };
    }
    return null;
}

pub fn fetch(self: *Enclave, address: u32) ?u16 {
    // Code in the RAM runs only after the ROM locks the secret of the device.
    if (!self.locked and self.map.ranges.get(.rom).offset(address) == null) return null;
    const found = self.memory(address, 2) orelse return null;
    return std.mem.readInt(u16, found.bytes[0..2], .little);
}

pub fn load(self: *Enclave, address: u32, len: u3) ?u32 {
    if (self.memory(address, len)) |found| {
        var value: u32 = 0;
        for (found.bytes, 0..) |byte, i| value |= @as(u32, byte) << @intCast(8 * i);
        return value;
    }
    const word = self.register(address) orelse return null;
    return word >> @intCast(8 * (address & 3));
}

fn register(self: *Enclave, address: u32) ?u32 {
    for (std.enums.values(Kind)) |kind| {
        if (kind == .rom or kind == .ram) continue;
        const at = self.map.ranges.get(kind).offset(address & ~@as(u32, 3)) orelse continue;
        return switch (kind) {
            .id => self.map.id[at >> 2 & 3],
            .root => self.rootRead(at),
            .serial => switch (at >> 2) {
                0 => 0x0001_0000,
                1 => 0x6000,
                3 => 1,
                else => 0,
            },
            .boot => self.boot.read(at),
            .trng => switch (at >> 2) {
                // A word waits, and each ring passed its first samples.
                0 => if (self.noise) 0b101 else 0,
                1 => self.random(),
                else => 0,
            },
            .mailbox => self.mailbox.read(.core, at),
            .window => self.windowRead(at),
            .rom, .ram => unreachable,
        };
    }
    return null;
}

pub fn store(self: *Enclave, address: u32, len: u3, value: u32) bool {
    if (self.memory(address, len)) |found| {
        if (!found.writable) return false;
        for (found.bytes, 0..) |*byte, i| byte.* = @truncate(value >> @intCast(8 * i));
        return true;
    }
    const full = len == 4;
    for (std.enums.values(Kind)) |kind| {
        if (kind == .rom or kind == .ram) continue;
        const at = self.map.ranges.get(kind).offset(address) orelse continue;
        switch (kind) {
            .id => {},
            .root => if (at >> 2 == 2) {
                self.locked = true;
            },
            .serial => if (at == 0) self.host.vtable.say(self.host.ctx, @truncate(value)),
            .boot => self.boot.write(at, value, full),
            .trng => if (at >> 2 == 2) {
                if (value == 0xA) self.noise = true;
                if (value == 0x5) self.noise = false;
            },
            .mailbox => self.mailbox.write(.core, at, value, full),
            .window => {
                // Only the page register takes a write.
                if (at != 0x1_0000) return false;
                if (full) self.page = value & 0xffff_0000;
            },
            .rom, .ram => unreachable,
        }
        return true;
    }
    return false;
}

fn random(self: *Enclave) u32 {
    var bytes: [4]u8 = undefined;
    self.host.vtable.random(self.host.ctx, &bytes);
    return std.mem.readInt(u32, &bytes, .little);
}

fn rootRead(self: *const Enclave, at: u32) u32 {
    return switch (at >> 2) {
        0 => 1 | @as(u32, @intFromBool(self.map.root.revoked[0])) << 1 |
            @as(u32, @intFromBool(self.map.root.revoked[1])) << 2 | @as(u32, @intFromBool(self.locked)) << 3,
        1 => self.map.root.floor,
        8...23 => std.mem.readInt(u32, self.map.root.keys[(at - 0x20) / 32][at % 32 ..][0..4], .little),
        24...31 => if (self.locked) 0 else std.mem.readInt(u32, self.map.root.secret[at - 0x60 ..][0..4], .little),
        else => 0,
    };
}

fn windowRead(self: *Enclave, at: u32) ?u32 {
    const dram = self.map.dram;
    return switch (at) {
        0...0xffff => blk: {
            const address = self.page | at;
            if (!self.boot.dram_on or dram.offset(address) == null) break :blk null;
            break :blk self.host.vtable.readDram(self.host.ctx, address);
        },
        0x1_0000 => self.page,
        0x1_0004 => dram.base,
        0x1_0008 => dram.base +% dram.len -% 1,
        else => null,
    };
}

const testing = @import("mirage-testing");

/// An ELF with no segments.
const empty_rom = "\x7fELF\x01\x01" ++ @as([36]u8, @splat(0)) ++ "\x20\x00" ++ @as([8]u8, @splat(0));

fn sample(source: []const u8) ![]u8 {
    var tree = dtree.Builder.init(testing.allocator());
    defer tree.deinit();
    try tree.beginNode("");
    try tree.beginNode("soc");
    try tree.beginNode("maskrom@20000000");
    try tree.propString("compatible", "harbor,maskrom");
    try tree.propCells("reg", &.{ 0x2000_0000, 0x100 });
    try tree.endNode();
    try tree.beginNode("tcm@80000000");
    try tree.propString("compatible", "lilithsemi,tcm");
    try tree.propCells("reg", &.{ 0x8000_0000, 0x100 });
    try tree.endNode();
    try tree.beginNode("albion-id@40000000");
    try tree.propString("compatible", "lilithsemi,albion-id");
    try tree.propCells("reg", &.{ 0x4000_0000, 0x10 });
    try tree.propString("lilithsemi,core", "ap1-s");
    try tree.propCells("lilithsemi,id", &.{ 7, 0x10301, 0x3f, 2 });
    try tree.endNode();
    try tree.beginNode("albion-root@40002000");
    try tree.propString("compatible", "lilithsemi,albion-root");
    try tree.propCells("reg", &.{ 0x4000_2000, 0x80 });
    try tree.propString("lilithsemi,source", source);
    try tree.propString("lilithsemi,key1", "0102030405060708000000000000000000000000000000000000000000000000");
    try tree.propU32("lilithsemi,floor", 3);
    try tree.endNode();
    try tree.beginNode("albion-boot-control@40003000");
    try tree.propString("compatible", "lilithsemi,albion-boot-control");
    try tree.propCells("reg", &.{ 0x4000_3000, 0x100 });
    try tree.propU32("lilithsemi,masters", 5);
    try tree.propString("lilithsemi,mode", "strict");
    try tree.endNode();
    try tree.endNode();
    try tree.endNode();
    return tree.finish();
}

test "the ID block, the root values and the boot mode come from the tree" {
    const gpa = testing.allocator();
    const blob = try sample("build");
    defer gpa.free(blob);
    var enclave = try Enclave.init(gpa, blob, empty_rom, undefined);
    defer enclave.deinit();

    for ([_]u32{ 7, 0x10301, 0x3f, 2 }, 0..) |word, i| {
        try testing.expectEqual(word, enclave.load(0x4000_0000 + 4 * @as(u32, @intCast(i)), 4).?);
    }
    try testing.expectEqual(@as(u32, 0x10301), enclave.core.impid);
    // Key 0 is not in the tree, so it is revoked.
    try testing.expectEqual(@as(u32, 0b011), enclave.load(0x4000_2000, 4).?);
    try testing.expectEqual(@as(u32, 3), enclave.load(0x4000_2004, 4).?);
    try testing.expectEqual(@as(u32, 0), enclave.load(0x4000_2020, 4).?);
    try testing.expectEqual(@as(u32, 0x0403_0201), enclave.load(0x4000_2040, 4).?);
    try std.testing.expect(enclave.boot.strict);
}

test "root values that the tree does not give are refused" {
    const gpa = testing.allocator();
    const blob = try sample("fuse");
    defer gpa.free(blob);
    try testing.expectError(error.UnsupportedRoot, Enclave.init(gpa, blob, empty_rom, undefined));
}
