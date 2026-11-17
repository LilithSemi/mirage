//! IEEE 754 arithmetic for the F and D extensions, written with integers.
//!
//! A host float operation always rounds to nearest even and does not report its flags. A guest
//! chooses its rounding mode and reads the five flags, so every result here comes from an exact
//! integer value that one rounding step turns into a float. The RISC-V rules differ from the host
//! in a few places: a NaN result is always the canonical NaN, tininess is judged after rounding,
//! and the minimum and maximum have their own rules for NaN and for the two zeros.

const std = @import("std");
const testing = @import("mirage-testing");

/// The rounding modes of the `rm` field and of `frm`.
pub const Round = enum(u3) {
    nearest_even = 0,
    zero = 1,
    down = 2,
    up = 3,
    nearest_max = 4,
};

/// The bits of `fflags`.
pub const flag = struct {
    pub const inexact: u8 = 1 << 0;
    pub const underflow: u8 = 1 << 1;
    pub const overflow: u8 = 1 << 2;
    pub const divide_by_zero: u8 = 1 << 3;
    pub const invalid: u8 = 1 << 4;
};

/// What an operation reads and writes besides its operands.
pub const Env = struct {
    rm: Round = .nearest_even,
    flags: u8 = 0,
};

/// The bit for each class that `fclass` reports.
pub const class = struct {
    pub const negative_infinity: u16 = 1 << 0;
    pub const negative_normal: u16 = 1 << 1;
    pub const negative_subnormal: u16 = 1 << 2;
    pub const negative_zero: u16 = 1 << 3;
    pub const positive_zero: u16 = 1 << 4;
    pub const positive_subnormal: u16 = 1 << 5;
    pub const positive_normal: u16 = 1 << 6;
    pub const positive_infinity: u16 = 1 << 7;
    pub const signaling_nan: u16 = 1 << 8;
    pub const quiet_nan: u16 = 1 << 9;
};

/// Every value is held as a sign, an integer significand and a power of two. This is wide enough
/// for the product of two doubles and for the aligned sum of a fused operation.
const Wide = u256;

/// The bit that the leading bit of an operand takes in a sum, which leaves room above it for a
/// carry and a hundred and more bits below it for the part of the smaller operand that shifts out.
const aligned_top = 200;

const Unpacked = struct { sign: bool, exp: i32, sig: Wide };

fn bitLen(x: Wide) i32 {
    return @intCast(256 - @clz(x));
}

fn shl(x: Wide, n: i32) Wide {
    if (n >= 256) return 0;
    return x << @intCast(n);
}

fn shr(x: Wide, n: i32) Wide {
    if (n >= 256) return 0;
    return x >> @intCast(n);
}

/// Shift right and set bit 0 when a set bit left. A later rounding step still sees that the value
/// had something below its last bit.
fn shrJam(x: Wide, n: i32) Wide {
    if (n <= 0) return x;
    if (n >= 256) return @intFromBool(x != 0);
    const lost = x & ((@as(Wide, 1) << @intCast(n)) -% 1) != 0;
    return (x >> @intCast(n)) | @intFromBool(lost);
}

/// The square root of an integer, rounded down.
fn isqrt(x: Wide) Wide {
    var rest = x;
    var result: Wide = 0;
    var bit: Wide = @as(Wide, 1) << 254;
    while (bit > x) bit >>= 2;
    while (bit != 0) : (bit >>= 2) {
        if (rest >= result + bit) {
            rest -= result + bit;
            result = (result >> 1) + bit;
        } else {
            result >>= 1;
        }
    }
    return result;
}

const Rounded = struct { q: Wide, inexact: bool };

/// Round `sig * 2^exp` to a multiple of `2^lsb`, and give the multiple. `sticky` says that the
/// true value is a little above `sig * 2^exp`, and then `sig` must reach more than two bits past
/// the place that `lsb` names.
fn roundTo(sig: Wide, exp: i32, lsb: i32, sticky: bool, sign: bool, rm: Round) Rounded {
    const shift = lsb - exp;
    if (shift <= 0) {
        std.debug.assert(!sticky);
        return .{ .q = shl(sig, -shift), .inexact = false };
    }

    const Half = enum { below, tie, above };
    var q: Wide = 0;
    var half: Half = .below;
    var lost = sticky;
    if (shift > bitLen(sig)) {
        lost = lost or sig != 0;
    } else {
        q = shr(sig, shift);
        const mask = if (shift >= 256) ~@as(Wide, 0) else (@as(Wide, 1) << @intCast(shift)) - 1;
        const rem = sig & mask;
        const mid = shl(1, shift - 1);
        half = if (rem > mid) .above else if (rem == mid) (if (sticky) Half.above else Half.tie) else .below;
        lost = lost or rem != 0;
    }

    const up = switch (rm) {
        .nearest_even => half == .above or (half == .tie and q & 1 == 1),
        .zero => false,
        .down => lost and sign,
        .up => lost and !sign,
        .nearest_max => half != .below,
    };
    return .{ .q = q + @intFromBool(up), .inexact = lost };
}

/// A float format, as an unsigned integer of the same width.
pub fn Format(comptime Bits: type, comptime exp_bits: comptime_int) type {
    return struct {
        pub const mant_bits = @bitSizeOf(Bits) - 1 - exp_bits;
        const prec = mant_bits + 1;
        pub const bias = (1 << (exp_bits - 1)) - 1;
        const emin = 1 - bias;
        pub const exp_all = (1 << exp_bits) - 1;
        const Signed = @Int(.signed, @bitSizeOf(Bits));

        pub const sign_bit: Bits = 1 << (@bitSizeOf(Bits) - 1);
        pub const mant_mask: Bits = (1 << mant_bits) - 1;
        pub const quiet_bit: Bits = 1 << (mant_bits - 1);
        pub const inf: Bits = @as(Bits, exp_all) << mant_bits;
        /// The one NaN that an operation produces.
        pub const nan: Bits = inf | quiet_bit;
        const max_finite: Bits = ((@as(Bits, exp_all) - 1) << mant_bits) | mant_mask;

        pub fn isNan(x: Bits) bool {
            return x & ~sign_bit > inf;
        }

        pub fn isSignaling(x: Bits) bool {
            return isNan(x) and x & quiet_bit == 0;
        }

        fn isInf(x: Bits) bool {
            return x & ~sign_bit == inf;
        }

        fn isZero(x: Bits) bool {
            return x & ~sign_bit == 0;
        }

        fn zero(sign: bool) Bits {
            return if (sign) sign_bit else 0;
        }

        fn negative(x: Bits) bool {
            return x & sign_bit != 0;
        }

        fn unpack(x: Bits) Unpacked {
            const biased: i32 = @intCast((x >> mant_bits) & exp_all);
            const frac: Wide = x & mant_mask;
            if (biased == 0) return .{ .sign = negative(x), .exp = emin - mant_bits, .sig = frac };
            return .{
                .sign = negative(x),
                .exp = biased - bias - mant_bits,
                .sig = frac | (@as(Wide, 1) << mant_bits),
            };
        }

        /// Round an exact value to this format, and raise the flags for what the rounding did.
        /// `sig` may be zero only when `sticky` is clear.
        fn pack(env: *Env, sign: bool, exp: i32, sig: Wide, sticky: bool) Bits {
            if (sig == 0) return zero(sign);
            const top = exp + bitLen(sig) - 1;
            const unbounded = top - (prec - 1);
            const bounded = @max(top, emin) - (prec - 1);

            // Tininess is judged on the value rounded as if the exponent had no lower limit.
            const wide = roundTo(sig, exp, unbounded, sticky, sign, env.rm);
            const tiny = unbounded + bitLen(wide.q) - 1 < emin;

            const r = roundTo(sig, exp, bounded, sticky, sign, env.rm);
            const len = bitLen(r.q);
            if (r.q != 0 and bounded + len - 1 > bias) {
                env.flags |= flag.overflow | flag.inexact;
                const to_inf = switch (env.rm) {
                    .nearest_even, .nearest_max => true,
                    .zero => false,
                    .down => sign,
                    .up => !sign,
                };
                return if (to_inf) inf | zero(sign) else max_finite | zero(sign);
            }
            if (r.inexact) {
                env.flags |= flag.inexact;
                if (tiny) env.flags |= flag.underflow;
            }
            if (len < prec) return @as(Bits, @intCast(r.q)) | zero(sign);

            const biased: Bits = @intCast(bounded + len - 1 + bias);
            const mantissa: Bits = @intCast(shr(r.q, len - prec) & mant_mask);
            return (biased << mant_bits) | mantissa | zero(sign);
        }

        fn nanResult(env: *Env, a: Bits, b: Bits) Bits {
            if (isSignaling(a) or isSignaling(b)) env.flags |= flag.invalid;
            return nan;
        }

        fn aligned(x: Unpacked) Unpacked {
            const n = aligned_top - (bitLen(x.sig) - 1);
            return .{ .sign = x.sign, .exp = x.exp - n, .sig = shl(x.sig, n) };
        }

        fn addUnpacked(env: *Env, x: Unpacked, y: Unpacked) Bits {
            if (x.sig == 0 and y.sig == 0) {
                return zero(if (x.sign == y.sign) x.sign else env.rm == .down);
            }
            if (x.sig == 0) return pack(env, y.sign, y.exp, y.sig, false);
            if (y.sig == 0) return pack(env, x.sign, x.exp, x.sig, false);

            var hi = aligned(x);
            var lo = aligned(y);
            if (hi.exp < lo.exp or (hi.exp == lo.exp and hi.sig < lo.sig)) std.mem.swap(Unpacked, &hi, &lo);
            const small = shrJam(lo.sig, hi.exp - lo.exp);
            const sum = if (hi.sign == lo.sign) hi.sig + small else hi.sig - small;
            if (sum == 0) return zero(env.rm == .down);
            return pack(env, hi.sign, hi.exp, sum, false);
        }

        pub fn add(env: *Env, a: Bits, b: Bits) Bits {
            if (isNan(a) or isNan(b)) return nanResult(env, a, b);
            if (isInf(a) and isInf(b)) {
                if (negative(a) != negative(b)) {
                    env.flags |= flag.invalid;
                    return nan;
                }
                return a;
            }
            if (isInf(a)) return a;
            if (isInf(b)) return b;
            return addUnpacked(env, unpack(a), unpack(b));
        }

        pub fn sub(env: *Env, a: Bits, b: Bits) Bits {
            return add(env, a, b ^ sign_bit);
        }

        pub fn mul(env: *Env, a: Bits, b: Bits) Bits {
            if (isNan(a) or isNan(b)) return nanResult(env, a, b);
            const sign = negative(a) != negative(b);
            if (isInf(a) or isInf(b)) {
                if (isZero(a) or isZero(b)) {
                    env.flags |= flag.invalid;
                    return nan;
                }
                return inf | zero(sign);
            }
            if (isZero(a) or isZero(b)) return zero(sign);
            const x = unpack(a);
            const y = unpack(b);
            return pack(env, sign, x.exp + y.exp, x.sig * y.sig, false);
        }

        pub fn div(env: *Env, a: Bits, b: Bits) Bits {
            if (isNan(a) or isNan(b)) return nanResult(env, a, b);
            const sign = negative(a) != negative(b);
            if (isInf(a)) {
                if (isInf(b)) {
                    env.flags |= flag.invalid;
                    return nan;
                }
                return inf | zero(sign);
            }
            if (isInf(b)) return zero(sign);
            if (isZero(b)) {
                if (isZero(a)) {
                    env.flags |= flag.invalid;
                    return nan;
                }
                env.flags |= flag.divide_by_zero;
                return inf | zero(sign);
            }
            if (isZero(a)) return zero(sign);

            // Both significands move to the same width, so the quotient has at least prec + 4 bits.
            var x = unpack(a);
            var y = unpack(b);
            const nx = prec - bitLen(x.sig);
            const ny = prec - bitLen(y.sig);
            x = .{ .sign = sign, .exp = x.exp - nx, .sig = shl(x.sig, nx) };
            y = .{ .sign = sign, .exp = y.exp - ny, .sig = shl(y.sig, ny) };
            const extra = prec + 5;
            const dividend = shl(x.sig, extra);
            return pack(env, sign, x.exp - y.exp - extra, dividend / y.sig, dividend % y.sig != 0);
        }

        pub fn sqrt(env: *Env, a: Bits) Bits {
            if (isNan(a)) return nanResult(env, a, a);
            if (isZero(a)) return a;
            if (negative(a)) {
                env.flags |= flag.invalid;
                return nan;
            }
            if (isInf(a)) return a;

            const x = unpack(a);
            // The root has its leading bit at half the width of the radicand, and the exponent
            // must be even for the root to be a power of two.
            var s = 2 * prec + 8 - bitLen(x.sig);
            if (@mod(x.exp - s, 2) != 0) s += 1;
            const radicand = shl(x.sig, s);
            const root = isqrt(radicand);
            return pack(env, false, @divExact(x.exp - s, 2), root, root * root != radicand);
        }

        /// `a * b + c`, rounded once. The product and the addend carry the signs the caller gives.
        pub fn fma(env: *Env, a: Bits, b: Bits, c: Bits) Bits {
            const product_sign = negative(a) != negative(b);
            const a_inf = isInf(a);
            const b_inf = isInf(b);
            if ((a_inf and isZero(b)) or (b_inf and isZero(a))) {
                env.flags |= flag.invalid;
                return nan;
            }
            if (isNan(a) or isNan(b) or isNan(c)) {
                if (isSignaling(a) or isSignaling(b) or isSignaling(c)) env.flags |= flag.invalid;
                return nan;
            }
            if (a_inf or b_inf) {
                if (isInf(c) and negative(c) != product_sign) {
                    env.flags |= flag.invalid;
                    return nan;
                }
                return inf | zero(product_sign);
            }
            if (isInf(c)) return c;

            const x = unpack(a);
            const y = unpack(b);
            const product: Unpacked = .{ .sign = product_sign, .exp = x.exp + y.exp, .sig = x.sig * y.sig };
            return addUnpacked(env, product, unpack(c));
        }

        /// Convert a value of another format. Narrowing rounds, and widening is exact.
        pub fn from(env: *Env, comptime Source: type, x: Source.Word) Bits {
            if (Source.isNan(x)) {
                if (Source.isSignaling(x)) env.flags |= flag.invalid;
                return nan;
            }
            const sign = Source.negative(x);
            if (Source.isInf(x)) return inf | zero(sign);
            if (Source.isZero(x)) return zero(sign);
            const u = Source.unpack(x);
            return pack(env, sign, u.exp, u.sig, false);
        }

        pub const Word = Bits;

        /// An integer, rounded to this format.
        pub fn fromInt(env: *Env, comptime Int: type, value: Int) Bits {
            const magnitude: Wide = if (value < 0) @as(Wide, @intCast(-@as(i128, value))) else @intCast(value);
            return pack(env, value < 0, 0, magnitude, false);
        }

        /// Round to an integer by the rounding mode, and saturate what does not fit. A NaN gives
        /// the largest value.
        pub fn toInt(env: *Env, comptime Int: type, x: Bits) Int {
            const info = @typeInfo(Int).int;
            const most: Int = std.math.maxInt(Int);
            const least: Int = std.math.minInt(Int);
            if (isNan(x)) {
                env.flags |= flag.invalid;
                return most;
            }
            const sign = negative(x);
            const saturated = if (sign) least else most;
            if (isInf(x)) {
                env.flags |= flag.invalid;
                return saturated;
            }

            const u = unpack(x);
            var magnitude: Wide = 0;
            var inexact = false;
            if (u.sig != 0) {
                if (u.exp > 64) {
                    env.flags |= flag.invalid;
                    return saturated;
                }
                const r = roundTo(u.sig, u.exp, 0, false, sign, env.rm);
                magnitude = r.q;
                inexact = r.inexact;
            }

            const limit: Wide = if (info.signedness == .signed)
                (@as(Wide, 1) << (info.bits - 1)) - @intFromBool(!sign)
            else if (sign)
                0
            else
                (@as(Wide, 1) << info.bits) - 1;
            if (magnitude > limit) {
                env.flags |= flag.invalid;
                return saturated;
            }
            if (inexact) env.flags |= flag.inexact;
            if (!sign) return @intCast(magnitude);
            if (info.signedness == .unsigned) return 0;
            return @intCast(-@as(i128, @intCast(magnitude)));
        }

        fn key(x: Bits) Signed {
            const magnitude: Signed = @intCast(x & ~sign_bit);
            return if (negative(x)) -magnitude else magnitude;
        }

        /// Equal, which a quiet NaN does not raise a flag for.
        pub fn eq(env: *Env, a: Bits, b: Bits) bool {
            if (isNan(a) or isNan(b)) {
                if (isSignaling(a) or isSignaling(b)) env.flags |= flag.invalid;
                return false;
            }
            return key(a) == key(b);
        }

        pub fn lt(env: *Env, a: Bits, b: Bits) bool {
            if (isNan(a) or isNan(b)) {
                env.flags |= flag.invalid;
                return false;
            }
            return key(a) < key(b);
        }

        pub fn le(env: *Env, a: Bits, b: Bits) bool {
            if (isNan(a) or isNan(b)) {
                env.flags |= flag.invalid;
                return false;
            }
            return key(a) <= key(b);
        }

        pub fn min(env: *Env, a: Bits, b: Bits) Bits {
            if (isSignaling(a) or isSignaling(b)) env.flags |= flag.invalid;
            if (isNan(a) and isNan(b)) return nan;
            if (isNan(a)) return b;
            if (isNan(b)) return a;
            if (key(a) != key(b)) return if (key(a) < key(b)) a else b;
            return if (negative(a)) a else b;
        }

        pub fn max(env: *Env, a: Bits, b: Bits) Bits {
            if (isSignaling(a) or isSignaling(b)) env.flags |= flag.invalid;
            if (isNan(a) and isNan(b)) return nan;
            if (isNan(a)) return b;
            if (isNan(b)) return a;
            if (key(a) != key(b)) return if (key(a) > key(b)) a else b;
            return if (negative(a)) b else a;
        }

        pub fn classify(x: Bits) u16 {
            const sign = negative(x);
            if (isNan(x)) return if (isSignaling(x)) class.signaling_nan else class.quiet_nan;
            if (isInf(x)) return if (sign) class.negative_infinity else class.positive_infinity;
            if (isZero(x)) return if (sign) class.negative_zero else class.positive_zero;
            const subnormal = (x >> mant_bits) & exp_all == 0;
            if (sign) return if (subnormal) class.negative_subnormal else class.negative_normal;
            return if (subnormal) class.positive_subnormal else class.positive_normal;
        }

        /// The sign of `a` replaced by the sign of `b`, by a rule that never reads a value.
        pub fn signInject(a: Bits, b: Bits, how: enum { copy, flip, xor }) Bits {
            const sign = switch (how) {
                .copy => b & sign_bit,
                .flip => ~b & sign_bit,
                .xor => (a ^ b) & sign_bit,
            };
            return (a & ~sign_bit) | sign;
        }
    };
}

pub const Single = Format(u32, 8);
pub const Double = Format(u64, 11);

/// A single held in a sixty four bit register has ones in the upper half.
pub fn box(single: u32) u64 {
    return 0xffff_ffff_0000_0000 | @as(u64, single);
}

/// The single in a register, or the canonical NaN when the upper half is not all ones.
pub fn unbox(register: u64) u32 {
    if (register >> 32 != 0xffff_ffff) return Single.nan;
    return @truncate(register);
}

const Rng = struct {
    state: u64,

    fn next(self: *Rng) u64 {
        self.state ^= self.state << 13;
        self.state ^= self.state >> 7;
        self.state ^= self.state << 17;
        return self.state;
    }

    /// A pattern drawn so that special exponents and short significands turn up often, and so
    /// that most operations land in the middle of the range.
    fn pattern(self: *Rng, comptime F: type) F.Word {
        const raw: F.Word = @truncate(self.next());
        const near: u32 = @intCast(self.next() % 17);
        const body = raw & (F.sign_bit | F.mant_mask);
        const short = body & ~(F.mant_mask >> @intCast(self.next() % F.mant_bits));
        return switch (self.next() % 6) {
            0 => raw,
            1 => raw & ~(F.mant_mask >> @intCast(self.next() % F.mant_bits)),
            2 => body,
            3 => body | (@as(F.Word, F.exp_all - 1 - near % 3) << F.mant_bits),
            4 => body | (@as(F.Word, F.bias - 8 + near) << F.mant_bits),
            else => short | (@as(F.Word, F.bias - 8 + near) << F.mant_bits),
        };
    }
};

fn host(comptime F: type, x: F.Word) if (F == Single) f32 else f64 {
    return @bitCast(x);
}

test "single and double add, subtract, multiply, divide and root agree with the host to the last bit" {
    var rng: Rng = .{ .state = 0x2545_f491_4f6c_dd1d };
    inline for (.{ Single, Double }) |F| {
        var count: usize = 0;
        for (0..40_000) |_| {
            const a = rng.pattern(F);
            const b = rng.pattern(F);
            const c = rng.pattern(F);
            const x = host(F, a);
            const y = host(F, b);
            const z = host(F, c);
            var env: Env = .{};
            const checks = .{
                .{ F.add(&env, a, b), x + y },
                .{ F.sub(&env, a, b), x - y },
                .{ F.mul(&env, a, b), x * y },
                .{ F.div(&env, a, b), x / y },
                .{ F.sqrt(&env, a), @sqrt(x) },
                .{ F.fma(&env, a, b, c), @mulAdd(@TypeOf(x), x, y, z) },
            };
            inline for (checks) |check| {
                const want: F.Word = @bitCast(check[1]);
                if (std.math.isNan(check[1])) {
                    try std.testing.expect(F.isNan(check[0]));
                    try testing.expectEqual(F.nan, check[0]);
                } else {
                    try testing.expectEqual(want, check[0]);
                    count += 1;
                }
            }
        }
        try std.testing.expect(count > 100_000);
    }
}

test "a float converts to the other width and an integer converts to a float as the host does" {
    var rng: Rng = .{ .state = 0x9e37_79b9_7f4a_7c15 };
    for (0..40_000) |_| {
        const d = rng.pattern(Double);
        var env: Env = .{};
        const narrow = Single.from(&env, Double, d);
        const host_narrow: f32 = @floatCast(host(Double, d));
        if (std.math.isNan(host_narrow)) {
            try testing.expectEqual(Single.nan, narrow);
        } else {
            try testing.expectEqual(@as(u32, @bitCast(host_narrow)), narrow);
        }

        const s = rng.pattern(Single);
        const wide = Double.from(&env, Single, s);
        const host_wide: f64 = @floatCast(host(Single, s));
        if (std.math.isNan(host_wide)) {
            try testing.expectEqual(Double.nan, wide);
        } else {
            try testing.expectEqual(@as(u64, @bitCast(host_wide)), wide);
        }

        const i: i64 = @bitCast(rng.next() >> @intCast(rng.next() % 64));
        try testing.expectEqual(@as(u64, @bitCast(@as(f64, @floatFromInt(i)))), Double.fromInt(&env, i64, i));
        try testing.expectEqual(@as(u32, @bitCast(@as(f32, @floatFromInt(i)))), Single.fromInt(&env, i64, i));
        const u = rng.next() >> @intCast(rng.next() % 64);
        try testing.expectEqual(@as(u64, @bitCast(@as(f64, @floatFromInt(u)))), Double.fromInt(&env, u64, u));
    }
}

test "a conversion to an integer toward zero truncates as the host does inside the range" {
    var rng: Rng = .{ .state = 0x1234_5678_9abc_def1 };
    var env: Env = .{ .rm = .zero };
    for (0..40_000) |_| {
        const d = rng.pattern(Double);
        const x = host(Double, d);
        if (std.math.isNan(x) or @abs(x) >= 9.0e18) continue;
        try testing.expectEqual(@as(i64, @intFromFloat(x)), Double.toInt(&env, i64, d));
    }
}

test "directed roundings bracket the nearest result and the inexact flag says whether they differ" {
    var rng: Rng = .{ .state = 0xdead_beef_cafe_f00d };
    inline for (.{ Single, Double }) |F| {
        for (0..20_000) |_| {
            const a = rng.pattern(F);
            const b = rng.pattern(F);
            const c = rng.pattern(F);
            if (F.isNan(a) or F.isNan(b) or F.isNan(c)) continue;
            for (0..4) |op| {
                var down: Env = .{ .rm = .down };
                var up: Env = .{ .rm = .up };
                var near: Env = .{};
                const lo = apply(F, op, &down, a, b, c);
                const hi = apply(F, op, &up, a, b, c);
                const mid = apply(F, op, &near, a, b, c);
                if (F.isNan(lo)) continue;
                try std.testing.expect(F.key(lo) <= F.key(mid));
                try std.testing.expect(F.key(mid) <= F.key(hi));
                const rounded = down.flags & flag.inexact != 0;
                try testing.expectEqual(rounded, up.flags & flag.inexact != 0);
                try testing.expectEqual(rounded, near.flags & flag.inexact != 0);
                if (!rounded) {
                    try testing.expectEqual(F.key(lo), F.key(hi));
                } else {
                    // The two neighbours of an inexact value are one step of the encoding apart,
                    // and the zeros and the infinities sit at the ends of that line.
                    try testing.expectEqual(F.key(lo) + 1, F.key(hi));
                }
            }
        }
    }
}

fn apply(comptime F: type, op: usize, env: *Env, a: F.Word, b: F.Word, c: F.Word) F.Word {
    return switch (op) {
        0 => F.add(env, a, b),
        1 => F.mul(env, a, b),
        2 => F.div(env, a, b),
        else => F.fma(env, a, b, c),
    };
}

test "an exact result raises no flag and a rounded one raises inexact" {
    var env: Env = .{};
    // One and two are exact in a double, and one third is not.
    try testing.expectEqual(@as(u64, 0x4008_0000_0000_0000), Double.add(&env, 0x3ff0_0000_0000_0000, 0x4000_0000_0000_0000));
    try testing.expectEqual(@as(u8, 0), env.flags);
    try testing.expectEqual(@as(u64, 0x3fd5_5555_5555_5555), Double.div(&env, 0x3ff0_0000_0000_0000, 0x4008_0000_0000_0000));
    try testing.expectEqual(flag.inexact, env.flags);
}

test "a sum that overflows gives infinity or the largest number by the mode, with overflow and inexact" {
    const max: u64 = 0x7fef_ffff_ffff_ffff;
    const cases = [_]struct { rm: Round, want: u64 }{
        .{ .rm = .nearest_even, .want = 0x7ff0_0000_0000_0000 },
        .{ .rm = .nearest_max, .want = 0x7ff0_0000_0000_0000 },
        .{ .rm = .zero, .want = max },
        .{ .rm = .down, .want = max },
        .{ .rm = .up, .want = 0x7ff0_0000_0000_0000 },
    };
    for (cases) |case| {
        var env: Env = .{ .rm = case.rm };
        try testing.expectEqual(case.want, Double.add(&env, max, max));
        try testing.expectEqual(flag.overflow | flag.inexact, env.flags);
    }
    var env: Env = .{ .rm = .down };
    // The same sum of negative numbers goes the other way for the two directed modes.
    try testing.expectEqual(@as(u64, 0xfff0_0000_0000_0000), Double.add(&env, max | Double.sign_bit, max | Double.sign_bit));
}

test "a tiny inexact result raises underflow, and a tiny exact one does not" {
    var env: Env = .{};
    // The smallest normal times one half is exactly a subnormal, so nothing is raised.
    const min_normal: u64 = 0x0010_0000_0000_0000;
    try testing.expectEqual(@as(u64, 0x0008_0000_0000_0000), Double.mul(&env, min_normal, 0x3fe0_0000_0000_0000));
    try testing.expectEqual(@as(u8, 0), env.flags);
    // The smallest subnormal times one half is half of it, which rounds to even, zero.
    try testing.expectEqual(@as(u64, 0), Double.mul(&env, 1, 0x3fe0_0000_0000_0000));
    try testing.expectEqual(flag.underflow | flag.inexact, env.flags);
}

test "tininess is judged after rounding" {
    // The largest subnormal is 2^-1022 minus 2^-1074. Times one plus 2^-52 gives a value that is
    // just below 2^-1022 before rounding to the subnormal grid but only when rounded to 53 bits
    // it reaches 2^-1022, so the result is the smallest normal and is not tiny.
    var env: Env = .{};
    const largest_subnormal: u64 = 0x000f_ffff_ffff_ffff;
    const one_plus: u64 = 0x3ff0_0000_0000_0001;
    // The exact product is (2^52 - 1) * (2^52 + 1) * 2^-1074 * 2^-52 = (2^104 - 1) * 2^-1126,
    // which is below 2^-1022 and rounds up to it on 53 bits.
    try testing.expectEqual(@as(u64, 0x0010_0000_0000_0000), Double.mul(&env, largest_subnormal, one_plus));
    try testing.expectEqual(flag.inexact, env.flags);
}

test "a division by zero raises its flag only for a nonzero finite dividend" {
    var env: Env = .{};
    try testing.expectEqual(@as(u64, 0xfff0_0000_0000_0000), Double.div(&env, 0xbff0_0000_0000_0000, 0));
    try testing.expectEqual(flag.divide_by_zero, env.flags);

    env = .{};
    try testing.expectEqual(Double.nan, Double.div(&env, 0, 0));
    try testing.expectEqual(flag.invalid, env.flags);

    env = .{};
    try testing.expectEqual(@as(u64, 0x7ff0_0000_0000_0000), Double.div(&env, 0x7ff0_0000_0000_0000, 0));
    try testing.expectEqual(@as(u8, 0), env.flags);
}

test "invalid operations give the canonical NaN and raise invalid" {
    const inf = Single.inf;
    const cases = [_]struct { a: u32, b: u32, op: enum { add, mul, div } }{
        .{ .a = inf, .b = inf | Single.sign_bit, .op = .add },
        .{ .a = inf, .b = 0, .op = .mul },
        .{ .a = inf, .b = inf, .op = .div },
    };
    for (cases) |case| {
        var env: Env = .{};
        const got = switch (case.op) {
            .add => Single.add(&env, case.a, case.b),
            .mul => Single.mul(&env, case.a, case.b),
            .div => Single.div(&env, case.a, case.b),
        };
        try testing.expectEqual(@as(u32, 0x7fc0_0000), got);
        try testing.expectEqual(flag.invalid, env.flags);
    }
    var env: Env = .{};
    try testing.expectEqual(@as(u32, 0x7fc0_0000), Single.sqrt(&env, 0xbf80_0000));
    try testing.expectEqual(flag.invalid, env.flags);
    // The root of minus zero is minus zero and raises nothing.
    env = .{};
    try testing.expectEqual(@as(u32, 0x8000_0000), Single.sqrt(&env, 0x8000_0000));
    try testing.expectEqual(@as(u8, 0), env.flags);
}

test "a quiet NaN input raises nothing and a signaling one raises invalid, and both give the canonical NaN" {
    var env: Env = .{};
    // A quiet NaN with a payload, and a signaling NaN with a payload.
    const quiet: u32 = 0x7fc0_1234;
    const signaling: u32 = 0x7f80_1234;
    try testing.expectEqual(@as(u32, 0x7fc0_0000), Single.add(&env, quiet, 0x3f80_0000));
    try testing.expectEqual(@as(u8, 0), env.flags);
    try testing.expectEqual(@as(u32, 0x7fc0_0000), Single.add(&env, signaling, 0x3f80_0000));
    try testing.expectEqual(flag.invalid, env.flags);
}

test "a fused operation with infinity times zero raises invalid even beside a quiet NaN" {
    var env: Env = .{};
    try testing.expectEqual(Single.nan, Single.fma(&env, Single.inf, 0, Single.nan));
    try testing.expectEqual(flag.invalid, env.flags);
    env = .{};
    // A quiet NaN addend with finite factors raises nothing.
    try testing.expectEqual(Single.nan, Single.fma(&env, 0x3f80_0000, 0x3f80_0000, Single.nan));
    try testing.expectEqual(@as(u8, 0), env.flags);
}

test "a fused operation rounds once where a multiply then an add rounds twice" {
    // (1 + 2^-27)^2 - (1 + 2^-26) = 2^-54 exactly, and the product alone rounds the 2^-54 away.
    var env: Env = .{};
    const a: u64 = 0x3ff0_0000_0200_0000;
    const c: u64 = 0xbff0_0000_0400_0000;
    try testing.expectEqual(@as(u64, 0x3c90_0000_0000_0000), Double.fma(&env, a, a, c));
    try testing.expectEqual(@as(u8, 0), env.flags);
    try testing.expectEqual(@as(u64, 0), Double.add(&env, Double.mul(&env, a, a), c));
}

test "the sign of an exact zero sum is positive except when rounding down" {
    var env: Env = .{};
    try testing.expectEqual(@as(u64, 0), Double.add(&env, 0x3ff0_0000_0000_0000, 0xbff0_0000_0000_0000));
    env.rm = .down;
    try testing.expectEqual(Double.sign_bit, Double.add(&env, 0x3ff0_0000_0000_0000, 0xbff0_0000_0000_0000));
    // Two zeros of one sign keep it, whatever the mode.
    try testing.expectEqual(Double.sign_bit, Double.add(&env, Double.sign_bit, Double.sign_bit));
    env.rm = .nearest_even;
    try testing.expectEqual(@as(u64, 0), Double.add(&env, Double.sign_bit, 0));
}

test "the minimum and maximum pick a number over a NaN and order the two zeros" {
    var env: Env = .{};
    const one: u32 = 0x3f80_0000;
    const minus_zero: u32 = 0x8000_0000;
    try testing.expectEqual(one, Single.min(&env, Single.nan, one));
    try testing.expectEqual(one, Single.max(&env, one, Single.nan));
    try testing.expectEqual(Single.nan, Single.min(&env, Single.nan, Single.nan));
    try testing.expectEqual(@as(u8, 0), env.flags);
    try testing.expectEqual(minus_zero, Single.min(&env, 0, minus_zero));
    try testing.expectEqual(minus_zero, Single.min(&env, minus_zero, 0));
    try testing.expectEqual(@as(u32, 0), Single.max(&env, 0, minus_zero));
    try testing.expectEqual(@as(u32, 0), Single.max(&env, minus_zero, 0));
    // A signaling NaN raises invalid and the number still wins.
    try testing.expectEqual(one, Single.min(&env, 0x7f80_0001, one));
    try testing.expectEqual(flag.invalid, env.flags);
}

test "equality is quiet for a quiet NaN and the ordered comparisons are not" {
    var env: Env = .{};
    try std.testing.expect(!Single.eq(&env, Single.nan, Single.nan));
    try testing.expectEqual(@as(u8, 0), env.flags);
    try std.testing.expect(!Single.lt(&env, Single.nan, 0x3f80_0000));
    try testing.expectEqual(flag.invalid, env.flags);
    env = .{};
    try std.testing.expect(!Single.eq(&env, 0x7f80_0001, 0x7f80_0001));
    try testing.expectEqual(flag.invalid, env.flags);
    env = .{};
    // Zero equals minus zero, and minus one is below minus zero.
    try std.testing.expect(Single.eq(&env, 0, 0x8000_0000));
    try std.testing.expect(Single.le(&env, 0, 0x8000_0000));
    try std.testing.expect(!Single.lt(&env, 0, 0x8000_0000));
    try std.testing.expect(Single.lt(&env, 0xbf80_0000, 0x8000_0000));
    try testing.expectEqual(@as(u8, 0), env.flags);
}

test "each class has its own bit" {
    const cases = [_]struct { x: u32, want: u16 }{
        .{ .x = 0xff80_0000, .want = class.negative_infinity },
        .{ .x = 0xbf80_0000, .want = class.negative_normal },
        .{ .x = 0x8000_0001, .want = class.negative_subnormal },
        .{ .x = 0x8000_0000, .want = class.negative_zero },
        .{ .x = 0x0000_0000, .want = class.positive_zero },
        .{ .x = 0x007f_ffff, .want = class.positive_subnormal },
        .{ .x = 0x0080_0000, .want = class.positive_normal },
        .{ .x = 0x7f80_0000, .want = class.positive_infinity },
        .{ .x = 0x7f80_0001, .want = class.signaling_nan },
        .{ .x = 0xffc0_0000, .want = class.quiet_nan },
    };
    for (cases, 0..) |case, bit| {
        try testing.expectEqual(@as(u16, 1) << @intCast(bit), case.want);
        try testing.expectEqual(case.want, Single.classify(case.x));
    }
    try testing.expectEqual(class.negative_subnormal, Double.classify(0x800f_ffff_ffff_ffff));
    try testing.expectEqual(class.signaling_nan, Double.classify(0x7ff0_0000_0000_0001));
    try testing.expectEqual(class.quiet_nan, Double.classify(0x7ff8_0000_0000_0000));
}

test "a conversion to an integer saturates and raises invalid where the value does not fit" {
    var env: Env = .{ .rm = .zero };
    // 2^31 is one past the largest i32, and minus 2^31 fits.
    try testing.expectEqual(@as(i32, 0x7fff_ffff), Single.toInt(&env, i32, 0x4f00_0000));
    try testing.expectEqual(flag.invalid, env.flags);
    env.flags = 0;
    try testing.expectEqual(@as(i32, -0x8000_0000), Single.toInt(&env, i32, 0xcf00_0000));
    try testing.expectEqual(@as(u8, 0), env.flags);
    try testing.expectEqual(@as(i32, -0x8000_0000), Single.toInt(&env, i32, Single.inf | Single.sign_bit));
    try testing.expectEqual(flag.invalid, env.flags);
    // A NaN gives the largest number, signed or not.
    env.flags = 0;
    try testing.expectEqual(@as(u32, 0xffff_ffff), Single.toInt(&env, u32, Single.nan));
    try testing.expectEqual(@as(i64, std.math.maxInt(i64)), Double.toInt(&env, i64, Double.nan));
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), Double.toInt(&env, u64, Double.inf));
    // A negative number gives zero as an unsigned integer and raises invalid.
    env.flags = 0;
    try testing.expectEqual(@as(u32, 0), Single.toInt(&env, u32, 0xbf80_0000));
    try testing.expectEqual(flag.invalid, env.flags);
    // A negative number that rounds to zero is not out of range.
    env.flags = 0;
    try testing.expectEqual(@as(u32, 0), Single.toInt(&env, u32, 0xbf00_0000));
    try testing.expectEqual(flag.inexact, env.flags);
}

test "a conversion to an integer rounds by the mode" {
    // 2.5 and minus 2.5, which are ties.
    const cases = [_]struct { rm: Round, plus: i32, minus: i32 }{
        .{ .rm = .nearest_even, .plus = 2, .minus = -2 },
        .{ .rm = .nearest_max, .plus = 3, .minus = -3 },
        .{ .rm = .zero, .plus = 2, .minus = -2 },
        .{ .rm = .down, .plus = 2, .minus = -3 },
        .{ .rm = .up, .plus = 3, .minus = -2 },
    };
    for (cases) |case| {
        var env: Env = .{ .rm = case.rm };
        try testing.expectEqual(case.plus, Single.toInt(&env, i32, 0x4020_0000));
        try testing.expectEqual(case.minus, Single.toInt(&env, i32, 0xc020_0000));
        try testing.expectEqual(flag.inexact, env.flags);
    }
}

test "the square root of an exact square is exact and of two rounds" {
    var env: Env = .{};
    try testing.expectEqual(@as(u64, 0x4000_0000_0000_0000), Double.sqrt(&env, 0x4010_0000_0000_0000));
    try testing.expectEqual(@as(u8, 0), env.flags);
    // The double nearest the root of two is 0x3ff6a09e667f3bcd.
    try testing.expectEqual(@as(u64, 0x3ff6_a09e_667f_3bcd), Double.sqrt(&env, 0x4000_0000_0000_0000));
    try testing.expectEqual(flag.inexact, env.flags);
}

test "a single in a register is boxed and one that is not reads as the canonical NaN" {
    try testing.expectEqual(@as(u64, 0xffff_ffff_3f80_0000), box(0x3f80_0000));
    try testing.expectEqual(@as(u32, 0x3f80_0000), unbox(0xffff_ffff_3f80_0000));
    try testing.expectEqual(@as(u32, 0x7fc0_0000), unbox(0x0000_0000_3f80_0000));
    try testing.expectEqual(@as(u32, 0x7fc0_0000), unbox(0xffff_fffe_3f80_0000));
}

test "sign injection moves a sign and touches nothing else" {
    try testing.expectEqual(@as(u32, 0xbf80_0000), Single.signInject(0x3f80_0000, 0x8000_0000, .copy));
    try testing.expectEqual(@as(u32, 0x3f80_0000), Single.signInject(0xbf80_0000, 0x0000_0000, .copy));
    try testing.expectEqual(@as(u32, 0x3f80_0000), Single.signInject(0x3f80_0000, 0x8000_0000, .flip));
    try testing.expectEqual(@as(u32, 0xbf80_0000), Single.signInject(0x3f80_0000, 0x0000_0000, .flip));
    try testing.expectEqual(@as(u32, 0xbf80_0000), Single.signInject(0x3f80_0000, 0x8000_0000, .xor));
    try testing.expectEqual(@as(u32, 0x3f80_0000), Single.signInject(0xbf80_0000, 0x8000_0000, .xor));
    // A NaN payload is kept.
    try testing.expectEqual(@as(u32, 0xffc0_1234), Single.signInject(0x7fc0_1234, 0x8000_0000, .copy));
}
