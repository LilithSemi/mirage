//! The enclave processor against the host, over a program that the compiler made for it.

const std = @import("std");
const albion = @import("mirage-albion");
const work = @import("work.zig");

const program = @embedFile("program");

const Memory = struct {
    bytes: []u8,

    pub fn fetch(self: *Memory, address: u32) ?u16 {
        return @truncate(self.load(address, 2) orelse return null);
    }

    pub fn load(self: *Memory, address: u32, len: u3) ?u32 {
        if (address >= self.bytes.len or self.bytes.len - address < len) return null;
        var value: u32 = 0;
        for (0..len) |i| value |= @as(u32, self.bytes[address + i]) << @intCast(8 * i);
        return value;
    }

    pub fn store(self: *Memory, address: u32, len: u3, value: u32) bool {
        if (address >= self.bytes.len or self.bytes.len - address < len) return false;
        for (0..len) |i| self.bytes[address + i] = @truncate(value >> @intCast(8 * i));
        return true;
    }
};

test "compiled code gives the results that the host gives" {
    const gpa = std.testing.allocator;
    var memory: Memory = .{ .bytes = try gpa.alloc(u8, 0x50000) };
    defer gpa.free(memory.bytes);

    for ([_]u32{ 0, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x1234_5678 }) |seed| {
        @memset(memory.bytes, 0);
        @memcpy(memory.bytes[0..program.len], program);
        try std.testing.expect(memory.store(0x40000, 4, seed));

        var core: albion.Core = .init(0, .{ .impid = 0, .user = false, .pmp_entries = 0 });
        var steps: usize = 0;
        while (core.step(&memory, false)) : (steps += 1) {
            try std.testing.expect(steps < 10_000_000);
        }
        try std.testing.expectEqual(@as(u32, 0), core.mcause);

        var want: [work.len]u32 = @splat(0);
        work.run(seed, &want);
        var got: [work.len]u32 = undefined;
        for (&got, 0..) |*word, i| word.* = memory.load(@intCast(0x40004 + 4 * i), 4).?;
        try std.testing.expectEqualSlices(u32, &want, &got);
    }
}
