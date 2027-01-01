//! Arithmetic that the enclave processor and the host must agree on.

const std = @import("std");

pub const len = 32;

/// Fills `out` with results that depend on `seed`.
pub fn run(seed: u32, out: *[len]u32) void {
    var state = seed;
    var wide: u64 = seed;
    var digest: std.crypto.hash.sha2.Sha256 = .init(.{});
    for (0..200) |_| {
        state = state *% 0x0019_660d +% 0x3c6e_f35f;
        wide = wide *% 0x5851_f42d_4c95_7f2d +% state;
        const a = state;
        const b: u32 = @truncate(wide >> 17);
        const sa: i32 = @bitCast(a);
        const sb: i32 = @bitCast(b);
        const values = [_]u32{
            @clz(a),                                    @ctz(b),
            @popCount(a ^ b),                           @max(a, b),
            @bitCast(@min(sa, sb)),                     @byteSwap(a),
            std.math.rotl(u32, a, b % 32),              a & ~b,
            @truncate(wide / (b | 1)),                  @truncate(wide % (a | 1)),
            @bitCast(@divTrunc(sa, sb | 1)),            a / (b | 1),
            @bitCast(@as(i32, @as(i8, @truncate(sa)))), @truncate(@as(u64, a) * b >> 32),
            a +% (b << 2),                              @bitCast(@as(i32, @truncate(@as(i64, sa) * sb >> 32))),
        };
        digest.update(std.mem.asBytes(&values));
        for (values, 0..) |value, i| out[i] = std.math.rotl(u32, out[i], 1) ^ value;
    }
    var hash: [32]u8 = undefined;
    digest.final(&hash);
    for (out[16..24], 0..) |*word, i| word.* = std.mem.readInt(u32, hash[4 * i ..][0..4], .little);
}
