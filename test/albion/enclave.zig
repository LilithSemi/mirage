//! The real ROM and firmware of Albion, driven through the mailbox as a host drives them.

const std = @import("std");
const albion = @import("mirage-albion");

const Enclave = albion.Enclave;

const tree = @embedFile("albion.dtb");
const rom = @embedFile("albion-rom.elf");
const image = @embedFile("albion-fw.img");

const manifest_len = 1732;
const data_max = 4084;
const limit = 4_000_000_000;

const Machine = struct {
    enclave: Enclave = undefined,
    dram: []u8,
    in_reset: bool = false,
    said: std.ArrayList(u8) = .empty,
    prng: std.Random.DefaultPrng = .init(1),

    const host: Enclave.Host.VTable = .{
        .readDram = readDram,
        .hartsInReset = hartsInReset,
        .random = random,
        .say = say,
    };

    fn from(ctx: *anyopaque) *Machine {
        return @ptrCast(@alignCast(ctx));
    }

    fn readDram(ctx: *anyopaque, address: u32) ?u32 {
        const at = address -% 0x8000_0000;
        const dram = from(ctx).dram;
        if (at >= dram.len or dram.len - at < 4) return null;
        return std.mem.readInt(u32, dram[at..][0..4], .little);
    }

    fn hartsInReset(ctx: *anyopaque) bool {
        return from(ctx).in_reset;
    }

    fn random(ctx: *anyopaque, into: []u8) void {
        from(ctx).prng.fill(into);
    }

    fn say(ctx: *anyopaque, byte: u8) void {
        from(ctx).said.append(std.testing.allocator, byte) catch {};
    }

    /// Runs the enclave until the reply of `channel` waits.
    fn settle(self: *Machine, channel: u32) !void {
        var ran: u64 = 0;
        while (ran < limit) : (ran += 1000) {
            if (self.enclave.mailbox.read(.host, channel * 0x2000 + 4) & 2 != 0) return;
            _ = self.enclave.run(1000);
            self.in_reset = self.enclave.boot.hold;
        }
        std.debug.print("no reply, the enclave said:\n{s}\n", .{self.said.items});
        return error.NoReply;
    }

    /// Sends one message on a channel and gives the status of the reply.
    fn call(self: *Machine, channel: u32, command: u16, data: []const u8) !u32 {
        const mailbox = &self.enclave.mailbox;
        const base = channel * 0x2000;
        var message: [4096]u8 = @splat(0);
        message[0] = 1;
        std.mem.writeInt(u16, message[2..4], command, .little);
        @memcpy(message[8..][0..data.len], data);
        const len = 8 + data.len;
        for (0..std.math.divCeil(usize, len, 4) catch unreachable) |i| {
            const word = std.mem.readInt(u32, message[4 * i ..][0..4], .little);
            mailbox.write(.host, base + 0x1000 + @as(u32, @intCast(4 * i)), word, true);
        }
        mailbox.write(.host, base + 8, @intCast(len), true);
        mailbox.write(.host, base + 12, 1, true);
        try self.settle(channel);
        return mailbox.read(.host, base + 0x1004);
    }

    fn reply(self: *Machine, channel: u32, index: u32) u32 {
        return self.enclave.mailbox.read(.host, channel * 0x2000 + 0x1008 + 4 * index);
    }

    /// Loads the firmware the way a first loader does, and starts it.
    fn boot(self: *Machine) !void {
        try std.testing.expectEqual(0, try self.call(0, 2, image[0..manifest_len]));
        var at: u32 = 0;
        const data = image[manifest_len..];
        while (at < data.len) {
            const len = @min(data.len - at, data_max - 4);
            var part: [data_max]u8 = @splat(0);
            std.mem.writeInt(u32, part[0..4], at, .little);
            @memcpy(part[4..][0..len], data[at..][0..len]);
            const padded = std.mem.alignForward(usize, len, 4);
            try std.testing.expectEqual(0, try self.call(0, 3, part[0 .. 4 + padded]));
            at += @intCast(len);
        }
        try std.testing.expectEqual(0, try self.call(0, 4, ""));
    }
};

test "the ROM takes the signed firmware, and the firmware answers" {
    const gpa = std.testing.allocator;
    var machine: Machine = .{ .dram = try gpa.alloc(u8, 1 << 20) };
    defer gpa.free(machine.dram);
    defer machine.said.deinit(gpa);
    @memset(machine.dram, 0);
    machine.enclave = try .init(gpa, tree, rom, .{ .ctx = &machine, .vtable = &Machine.host });
    defer machine.enclave.deinit();

    errdefer std.debug.print("the enclave said:\n{s}\n", .{machine.said.items});
    try machine.boot();
    // `identity`: ARCHID, IMPID, FEATURES and SECURITY.
    try std.testing.expectEqual(0, try machine.call(1, 1, ""));
    try std.testing.expectEqual(0x10300, machine.reply(1, 1));
    try std.testing.expect(machine.enclave.boot.dram_on);
    std.debug.print("{s}\n", .{machine.said.items});
}

const main_image = @embedFile("main.img");
const manifest_at = 0x80f0_0000;

/// Puts the main firmware in the DRAM as a loader does, and asks for the check.
/// `damage` changes one byte of the data after the signature.
fn check(damage: bool) !albion.Boot.Result {
    const gpa = std.testing.allocator;
    var machine: Machine = .{ .dram = try gpa.alloc(u8, 16 << 20) };
    defer gpa.free(machine.dram);
    defer machine.said.deinit(gpa);
    @memset(machine.dram, 0);

    const size = std.mem.readInt(u32, main_image[8..12], .little);
    const load = std.mem.readInt(u32, main_image[16..20], .little) - 0x8000_0000;
    @memcpy(machine.dram[load..][0..size], main_image[manifest_len..][0..size]);
    @memcpy(machine.dram[manifest_at - 0x8000_0000 ..][0..manifest_len], main_image[0..manifest_len]);
    if (damage) machine.dram[load] ^= 1;

    machine.enclave = try .init(gpa, tree, rom, .{ .ctx = &machine, .vtable = &Machine.host });
    defer machine.enclave.deinit();
    errdefer std.debug.print("the enclave said:\n{s}\n", .{machine.said.items});
    try machine.boot();

    var address: [8]u8 = @splat(0);
    std.mem.writeInt(u32, address[0..4], manifest_at, .little);
    try std.testing.expectEqual(0, try machine.call(0, 5, &address));

    const boot = &machine.enclave.boot;
    var held = false;
    var ran: u64 = 0;
    while (boot.result == .none or boot.hold) : (ran += 1000) {
        try std.testing.expect(ran < limit);
        _ = machine.enclave.run(1000);
        held = held or boot.hold;
        machine.in_reset = boot.hold;
    }
    try std.testing.expect(held);
    if (boot.result == .verified) {
        const code = std.mem.readInt(u32, main_image[12..16], .little);
        try std.testing.expectEqual(load + 0x8000_0000 + code, boot.entry);
    }
    return boot.result;
}

test "a signed main firmware is verified, with the harts held" {
    try std.testing.expectEqual(albion.Boot.Result.verified, try check(false));
}

test "a changed main firmware is not verified" {
    try std.testing.expectEqual(albion.Boot.Result.not_verified, try check(true));
}
