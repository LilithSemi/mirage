//! Run one instruction of the RV64IMA set and the system instructions on a hart.
//!
//! An operation that this file does not write raises an illegal instruction trap that carries
//! the instruction word. The `else` arm of `run` does that, so an operation that nobody has
//! written yet traps and never does nothing.

const std = @import("std");
const testing = @import("mirage-testing");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const decode = @import("vulcan-target").riscv64.decode;

const Clock = @import("Clock.zig");
const Hart = @import("Hart.zig");

const Bus = device.Bus;
const csr = riscv64.csr;
const platform = riscv64.platform;

pub const Stepped = union(enum) {
    /// The instruction retired and `pc` has moved.
    ran,
    /// A `wfi`. The caller decides whether to wait or to come back.
    idle,
    /// The instruction took a trap, and the cause is named so a caller can count them.
    trapped: csr.Cause,
    /// An interrupt was taken in place of the instruction. `pc` is the handler.
    interrupted: csr.Interrupt,
};

/// Run one instruction, or take a pending interrupt in its place. A fault is taken here, because
/// the trap is how the guest sees it.
pub fn step(hart: *Hart) Stepped {
    if (hart.interrupt()) |which| {
        hart.cycles +%= Clock.cycles.simple;
        hart.trapInterrupt(which);
        return .{ .interrupted = which };
    }
    const fetched = hart.fetch() catch return take(hart);
    const instret = hart.instret;
    const cycles = hart.cycles;
    const outcome = run(hart, fetched) catch return take(hart);
    // An instruction that wrote a counter keeps what it wrote.
    if (hart.instret == instret) hart.instret +%= 1;
    if (hart.cycles == cycles) hart.cycles +%= Clock.cost(fetched.decoded.op);
    return outcome;
}

fn take(hart: *Hart) Stepped {
    hart.cycles +%= Clock.cycles.simple;
    const fault = hart.fault;
    hart.trap(fault);
    return .{ .trapped = fault.cause };
}

fn sext32(value: u32) u64 {
    return @bitCast(@as(i64, @as(i32, @bitCast(value))));
}

fn low32(value: u64) u32 {
    return @truncate(value);
}

fn signed(value: u64) i64 {
    return @bitCast(value);
}

fn bool64(value: bool) u64 {
    return @intFromBool(value);
}

fn shift6(value: u64) u6 {
    return @truncate(value);
}

fn shift5(value: u64) u5 {
    return @truncate(value);
}

fn mulh(a: u64, b: u64) u64 {
    const product = @as(i128, signed(a)) * @as(i128, signed(b));
    return @truncate(@as(u128, @bitCast(product)) >> 64);
}

fn mulhsu(a: u64, b: u64) u64 {
    const product = @as(i128, signed(a)) * @as(i128, b);
    return @truncate(@as(u128, @bitCast(product)) >> 64);
}

fn mulhu(a: u64, b: u64) u64 {
    return @truncate((@as(u128, a) * @as(u128, b)) >> 64);
}

/// The result the specification fixes for a divide that a host divide cannot take: a zero
/// divisor, and the most negative number divided by minus one.
fn div(a: u64, b: u64) u64 {
    if (b == 0) return std.math.maxInt(u64);
    if (signed(a) == std.math.minInt(i64) and signed(b) == -1) return a;
    return @bitCast(@divTrunc(signed(a), signed(b)));
}

fn rem(a: u64, b: u64) u64 {
    if (b == 0) return a;
    if (signed(a) == std.math.minInt(i64) and signed(b) == -1) return 0;
    return @bitCast(@rem(signed(a), signed(b)));
}

fn divu(a: u64, b: u64) u64 {
    if (b == 0) return std.math.maxInt(u64);
    return a / b;
}

fn remu(a: u64, b: u64) u64 {
    if (b == 0) return a;
    return a % b;
}

fn divw(a: u64, b: u64) u64 {
    const x: i32 = @bitCast(low32(a));
    const y: i32 = @bitCast(low32(b));
    if (y == 0) return std.math.maxInt(u64);
    if (x == std.math.minInt(i32) and y == -1) return sext32(@bitCast(x));
    return sext32(@bitCast(@divTrunc(x, y)));
}

fn remw(a: u64, b: u64) u64 {
    const x: i32 = @bitCast(low32(a));
    const y: i32 = @bitCast(low32(b));
    if (y == 0) return sext32(@bitCast(x));
    if (x == std.math.minInt(i32) and y == -1) return 0;
    return sext32(@bitCast(@rem(x, y)));
}

fn divuw(a: u64, b: u64) u64 {
    if (low32(b) == 0) return std.math.maxInt(u64);
    return sext32(low32(a) / low32(b));
}

fn remuw(a: u64, b: u64) u64 {
    if (low32(b) == 0) return sext32(low32(a));
    return sext32(low32(a) % low32(b));
}

/// A target is misaligned when bit 0 is set. With the compressed extension every other bit is
/// allowed, so an address on a two byte boundary does not trap.
fn aim(hart: *Hart, target: u64) Hart.Trapped!u64 {
    if (target & 1 != 0) {
        hart.fault = .{ .cause = .instruction_address_misaligned, .tval = target };
        return error.Trapped;
    }
    return target;
}

fn run(hart: *Hart, fetched: Hart.Fetched) Hart.Trapped!Stepped {
    const d = fetched.decoded;
    const a = hart.get(d.rs1);
    const b = hart.get(d.rs2);
    const imm: u64 = @bitCast(d.imm);
    const here = hart.pc;
    var next = here +% d.len;
    var outcome: Stepped = .ran;

    switch (d.op) {
        .lui => hart.set(d.rd, imm),
        .auipc => hart.set(d.rd, here +% imm),
        .jal => {
            next = try aim(hart, here +% imm);
            hart.set(d.rd, here +% d.len);
        },
        .jalr => {
            next = try aim(hart, (a +% imm) & ~@as(u64, 1));
            hart.set(d.rd, here +% d.len);
        },
        .beq => if (a == b) {
            next = try aim(hart, here +% imm);
        },
        .bne => if (a != b) {
            next = try aim(hart, here +% imm);
        },
        .blt => if (signed(a) < signed(b)) {
            next = try aim(hart, here +% imm);
        },
        .bge => if (signed(a) >= signed(b)) {
            next = try aim(hart, here +% imm);
        },
        .bltu => if (a < b) {
            next = try aim(hart, here +% imm);
        },
        .bgeu => if (a >= b) {
            next = try aim(hart, here +% imm);
        },

        .lb => hart.set(d.rd, try hart.load(a +% imm, .byte, true)),
        .lh => hart.set(d.rd, try hart.load(a +% imm, .half, true)),
        .lw => hart.set(d.rd, try hart.load(a +% imm, .word, true)),
        .ld => hart.set(d.rd, try hart.load(a +% imm, .double, true)),
        .lbu => hart.set(d.rd, try hart.load(a +% imm, .byte, false)),
        .lhu => hart.set(d.rd, try hart.load(a +% imm, .half, false)),
        .lwu => hart.set(d.rd, try hart.load(a +% imm, .word, false)),
        .sb => try hart.store(a +% imm, .byte, b),
        .sh => try hart.store(a +% imm, .half, b),
        .sw => try hart.store(a +% imm, .word, b),
        .sd => try hart.store(a +% imm, .double, b),

        .addi => hart.set(d.rd, a +% imm),
        .slti => hart.set(d.rd, bool64(signed(a) < d.imm)),
        .sltiu => hart.set(d.rd, bool64(a < imm)),
        .xori => hart.set(d.rd, a ^ imm),
        .ori => hart.set(d.rd, a | imm),
        .andi => hart.set(d.rd, a & imm),
        .slli => hart.set(d.rd, a << shift6(imm)),
        .srli => hart.set(d.rd, a >> shift6(imm)),
        .srai => hart.set(d.rd, @bitCast(signed(a) >> shift6(imm))),
        .addiw => hart.set(d.rd, sext32(low32(a +% imm))),
        .slliw => hart.set(d.rd, sext32(low32(a) << shift5(imm))),
        .srliw => hart.set(d.rd, sext32(low32(a) >> shift5(imm))),
        .sraiw => hart.set(d.rd, sext32(@bitCast(@as(i32, @bitCast(low32(a))) >> shift5(imm)))),

        .add => hart.set(d.rd, a +% b),
        .sub => hart.set(d.rd, a -% b),
        .sll => hart.set(d.rd, a << shift6(b)),
        .slt => hart.set(d.rd, bool64(signed(a) < signed(b))),
        .sltu => hart.set(d.rd, bool64(a < b)),
        .xor => hart.set(d.rd, a ^ b),
        .srl => hart.set(d.rd, a >> shift6(b)),
        .sra => hart.set(d.rd, @bitCast(signed(a) >> shift6(b))),
        .@"or" => hart.set(d.rd, a | b),
        .@"and" => hart.set(d.rd, a & b),
        .addw => hart.set(d.rd, sext32(low32(a +% b))),
        .subw => hart.set(d.rd, sext32(low32(a -% b))),
        .sllw => hart.set(d.rd, sext32(low32(a) << shift5(b))),
        .srlw => hart.set(d.rd, sext32(low32(a) >> shift5(b))),
        .sraw => hart.set(d.rd, sext32(@bitCast(@as(i32, @bitCast(low32(a))) >> shift5(b)))),

        .mul => hart.set(d.rd, a *% b),
        .mulh => hart.set(d.rd, mulh(a, b)),
        .mulhsu => hart.set(d.rd, mulhsu(a, b)),
        .mulhu => hart.set(d.rd, mulhu(a, b)),
        .div => hart.set(d.rd, div(a, b)),
        .divu => hart.set(d.rd, divu(a, b)),
        .rem => hart.set(d.rd, rem(a, b)),
        .remu => hart.set(d.rd, remu(a, b)),
        .mulw => hart.set(d.rd, sext32(low32(a) *% low32(b))),
        .divw => hart.set(d.rd, divw(a, b)),
        .divuw => hart.set(d.rd, divuw(a, b)),
        .remw => hart.set(d.rd, remw(a, b)),
        .remuw => hart.set(d.rd, remuw(a, b)),

        .lr_w => try loadReserved(hart, a, .word, d.rd),
        .lr_d => try loadReserved(hart, a, .double, d.rd),
        .sc_w => try storeConditional(hart, a, b, .word, d.rd),
        .sc_d => try storeConditional(hart, a, b, .double, d.rd),
        .amoswap_w => try atomic(hart, d, .swap, u32),
        .amoadd_w => try atomic(hart, d, .add, u32),
        .amoxor_w => try atomic(hart, d, .xor, u32),
        .amoand_w => try atomic(hart, d, .@"and", u32),
        .amoor_w => try atomic(hart, d, .@"or", u32),
        .amomin_w => try atomic(hart, d, .min, u32),
        .amomax_w => try atomic(hart, d, .max, u32),
        .amominu_w => try atomic(hart, d, .minu, u32),
        .amomaxu_w => try atomic(hart, d, .maxu, u32),
        .amoswap_d => try atomic(hart, d, .swap, u64),
        .amoadd_d => try atomic(hart, d, .add, u64),
        .amoxor_d => try atomic(hart, d, .xor, u64),
        .amoand_d => try atomic(hart, d, .@"and", u64),
        .amoor_d => try atomic(hart, d, .@"or", u64),
        .amomin_d => try atomic(hart, d, .min, u64),
        .amomax_d => try atomic(hart, d, .max, u64),
        .amominu_d => try atomic(hart, d, .minu, u64),
        .amomaxu_d => try atomic(hart, d, .maxu, u64),

        // The model holds no cache and no translation buffer, so these have nothing to flush.
        .fence, .fence_i => {},
        .sfence_vma => try needsMachine(hart, Hart.status.tvm, fetched.word),

        .csrrw => try csrOp(hart, d, fetched.word, .write, a),
        .csrrs => try csrOp(hart, d, fetched.word, .set, a),
        .csrrc => try csrOp(hart, d, fetched.word, .clear, a),
        .csrrwi => try csrOp(hart, d, fetched.word, .write, d.rs1),
        .csrrsi => try csrOp(hart, d, fetched.word, .set, d.rs1),
        .csrrci => try csrOp(hart, d, fetched.word, .clear, d.rs1),

        .ecall => return hart.raise(switch (hart.privilege) {
            .user => .ecall_from_u,
            .supervisor => .ecall_from_s,
            .machine => .ecall_from_m,
        }, 0),
        .ebreak => return hart.raise(.breakpoint, here),
        .mret => next = try returnFromTrap(hart, .machine, fetched.word),
        .sret => next = try returnFromTrap(hart, .supervisor, fetched.word),
        .wfi => {
            try needsMachine(hart, Hart.status.tw, fetched.word);
            outcome = .idle;
        },

        // Every other operation raises an illegal instruction: the floating point set, which this
        // hart has no registers for, and a word the decoder does not know.
        else => return illegal(hart, fetched.word),
    }

    hart.pc = next;
    return outcome;
}

const Csr = enum { write, set, clear };

/// A register that refuses the access raises an illegal instruction that carries the word.
/// The register forms hold a register number in `rs1` and the immediate forms hold the value
/// there, so `rs1 != 0` decides a write for all six. A plain write does not read when `rd` is x0.
fn csrOp(hart: *Hart, d: decode.Decoded, word: u32, kind: Csr, source: u64) Hart.Trapped!void {
    const writes = kind == .write or d.rs1 != 0;
    const reads = kind != .write or d.rd != 0;
    const old = if (reads) hart.csrRead(d.csr) catch return illegal(hart, word) else 0;
    if (writes) {
        const value = switch (kind) {
            .write => source,
            .set => old | source,
            .clear => old & ~source,
        };
        hart.csrWrite(d.csr, value) catch return illegal(hart, word);
    }
    hart.set(d.rd, old);
}

/// A load reserved faults as a load, where the other atomic operations fault as a store.
fn loadReserved(hart: *Hart, addr: u64, size: Bus.Size, rd: u5) Hart.Trapped!void {
    const value = try hart.load(addr, size, true);
    hart.reservation = .{ .addr = addr, .size = size };
    hart.set(rd, value);
}

fn storeConditional(hart: *Hart, addr: u64, value: u64, size: Bus.Size, rd: u5) Hart.Trapped!void {
    try hart.amoCheck(addr, size);
    const held = hart.reservation;
    hart.reservation = null;
    if (held) |taken| {
        if (taken.addr == addr and taken.size == size) {
            try hart.store(addr, size, value);
            return hart.set(rd, 0);
        }
    }
    hart.set(rd, 1);
}

const Amo = enum { swap, add, xor, @"and", @"or", min, max, minu, maxu };

fn combine(comptime T: type, kind: Amo, old: T, src: T) T {
    const S = @Int(.signed, @bitSizeOf(T));
    const old_signed: S = @bitCast(old);
    const src_signed: S = @bitCast(src);
    return switch (kind) {
        .swap => src,
        .add => old +% src,
        .xor => old ^ src,
        .@"and" => old & src,
        .@"or" => old | src,
        .min => if (old_signed < src_signed) old else src,
        .max => if (old_signed > src_signed) old else src,
        .minu => @min(old, src),
        .maxu => @max(old, src),
    };
}

fn atomic(hart: *Hart, d: decode.Decoded, kind: Amo, comptime T: type) Hart.Trapped!void {
    const size: Bus.Size = if (T == u32) .word else .double;
    const addr = hart.get(d.rs1);
    try hart.amoCheck(addr, size);
    const old = try hart.load(addr, size, true);
    const updated = combine(T, kind, @truncate(old), @truncate(hart.get(d.rs2)));
    try hart.store(addr, size, updated);
    hart.set(d.rd, old);
}

/// The privilege that `wfi` and `sfence.vma` ask for depends on a bit of `mstatus`: with the bit
/// set only machine mode may run them, and with it clear supervisor mode may too.
fn needsMachine(hart: *Hart, bit: u64, word: u32) Hart.Trapped!void {
    const level: Hart.Privilege = if (hart.mstatus & bit != 0) .machine else .supervisor;
    if (@backingInt(hart.privilege) < @backingInt(level)) return illegal(hart, word);
}

/// Return from a trap taken to `level`, and give the address to continue at.
fn returnFromTrap(hart: *Hart, level: Hart.Privilege, word: u32) Hart.Trapped!u64 {
    const bits = Hart.status;
    if (@backingInt(hart.privilege) < @backingInt(level)) return illegal(hart, word);
    var value = hart.mstatus;
    const previous: Hart.Privilege = switch (level) {
        .machine => blk: {
            const mpp: u2 = @truncate(value >> bits.mpp_shift);
            const from = std.enums.fromInt(Hart.Privilege, mpp) orelse .user;
            const enable = value & bits.mpie != 0;
            value &= ~(bits.mie | bits.mpie | bits.mpp);
            value |= bits.mpie;
            if (enable) value |= bits.mie;
            break :blk from;
        },
        else => blk: {
            if (hart.privilege == .supervisor and value & bits.tsr != 0) return illegal(hart, word);
            const from: Hart.Privilege = if (value & bits.spp != 0) .supervisor else .user;
            const enable = value & bits.spie != 0;
            value &= ~(bits.sie | bits.spie | bits.spp);
            value |= bits.spie;
            if (enable) value |= bits.sie;
            break :blk from;
        },
    };
    // Leaving machine mode ends the use of the load and store privilege of an earlier one.
    if (previous != .machine) value &= ~bits.mprv;
    hart.mstatus = value;
    hart.privilege = previous;
    return if (level == .machine) hart.mepc else hart.sepc;
}

fn illegal(hart: *Hart, word: u32) Hart.Trapped {
    hart.fault = .{ .cause = .illegal_instruction, .tval = word };
    return error.Trapped;
}

const Rig = Hart.Rig;

/// The task gate program: a loop, a multiply, word arithmetic and the divide edge cases. It
/// writes nine results from the start of RAM and then waits on a `wfi`.
const arith = [_]u8{
    0x13, 0x04, 0x10, 0x00, 0x13, 0x14, 0xf4, 0x01, 0x93, 0x02, 0x00, 0x00, 0x13, 0x03, 0x10, 0x00,
    0xb3, 0x82, 0x62, 0x00, 0x13, 0x03, 0x13, 0x00, 0x93, 0x03, 0xb0, 0x00, 0xe3, 0x4a, 0x73, 0xfe,
    0x23, 0x30, 0x54, 0x00, 0x13, 0x05, 0x80, 0x3e, 0x93, 0x05, 0x80, 0x3e, 0x33, 0x06, 0xb5, 0x02,
    0x23, 0x34, 0xc4, 0x00, 0x37, 0x05, 0x00, 0x80, 0x1b, 0x05, 0xf5, 0xff, 0x93, 0x05, 0x10, 0x00,
    0x3b, 0x06, 0xb5, 0x00, 0x23, 0x38, 0xc4, 0x00, 0x13, 0x05, 0x20, 0x4d, 0x93, 0x05, 0x00, 0x00,
    0x33, 0x46, 0xb5, 0x02, 0x23, 0x3c, 0xc4, 0x00, 0xb3, 0x66, 0xb5, 0x02, 0x23, 0x30, 0xd4, 0x02,
    0x13, 0x05, 0xf0, 0xff, 0x13, 0x15, 0xf5, 0x03, 0x93, 0x05, 0xf0, 0xff, 0x33, 0x46, 0xb5, 0x02,
    0x23, 0x34, 0xc4, 0x02, 0x37, 0x05, 0x00, 0x40, 0x9b, 0x55, 0x15, 0x00, 0x23, 0x38, 0xb4, 0x02,
    0x13, 0x05, 0xf0, 0xff, 0x93, 0x05, 0x10, 0x00, 0x33, 0xb6, 0xa5, 0x00, 0xb3, 0xa6, 0xa5, 0x00,
    0x23, 0x3c, 0xc4, 0x02, 0x23, 0x30, 0xd4, 0x04, 0x73, 0x00, 0x50, 0x10, 0x6f, 0xf0, 0xdf, 0xff,
};

/// One instruction for each operation of the base and M sets, written as a program that stores
/// sixty results at the address in `s0` and ends on an `ebreak`.
const ops = [_]u8{
    0x97, 0x12, 0x00, 0x00, 0x23, 0x30, 0x54, 0x00, 0x97, 0x02, 0x00, 0x00, 0x23, 0x34, 0x54, 0x00,
    0x93, 0x02, 0x10, 0x00, 0x13, 0x03, 0x00, 0x04, 0xb3, 0x93, 0x62, 0x00, 0x23, 0x38, 0x74, 0x00,
    0x13, 0x03, 0x00, 0x02, 0xbb, 0x93, 0x62, 0x00, 0x23, 0x3c, 0x74, 0x00, 0x13, 0x03, 0xf0, 0x01,
    0xbb, 0x93, 0x62, 0x00, 0x23, 0x30, 0x74, 0x02, 0x93, 0x02, 0xf0, 0xff, 0x13, 0x03, 0x00, 0x04,
    0xb3, 0xd3, 0x62, 0x00, 0x23, 0x34, 0x74, 0x02, 0x93, 0x02, 0x10, 0x00, 0x93, 0x92, 0xf2, 0x03,
    0x93, 0xd3, 0xf2, 0x43, 0x23, 0x38, 0x74, 0x02, 0x93, 0xd3, 0xf2, 0x03, 0x23, 0x3c, 0x74, 0x02,
    0xb7, 0x02, 0x00, 0x80, 0x9b, 0xd3, 0x42, 0x40, 0x23, 0x30, 0x74, 0x04, 0x13, 0x03, 0x40, 0x00,
    0xbb, 0xd3, 0x62, 0x00, 0x23, 0x34, 0x74, 0x04, 0xbb, 0xd3, 0x62, 0x40, 0x23, 0x38, 0x74, 0x04,
    0x9b, 0x82, 0xf2, 0xff, 0x13, 0x03, 0xf0, 0xff, 0xbb, 0x83, 0x62, 0x40, 0x23, 0x3c, 0x74, 0x04,
    0xb7, 0x02, 0x01, 0x00, 0x37, 0x83, 0x00, 0x00, 0xbb, 0x83, 0x62, 0x02, 0x23, 0x30, 0x74, 0x06,
    0x93, 0x02, 0xf0, 0xff, 0x13, 0x03, 0x20, 0x00, 0xb3, 0x93, 0x62, 0x02, 0x23, 0x34, 0x74, 0x06,
    0xb3, 0xa3, 0x62, 0x02, 0x23, 0x38, 0x74, 0x06, 0xb3, 0xb3, 0x62, 0x02, 0x23, 0x3c, 0x74, 0x06,
    0x93, 0x02, 0x10, 0x00, 0x93, 0x92, 0xf2, 0x03, 0xb3, 0x93, 0x52, 0x02, 0x23, 0x30, 0x74, 0x08,
    0x93, 0x02, 0x90, 0xff, 0x13, 0x03, 0x20, 0x00, 0xb3, 0xc3, 0x62, 0x02, 0x23, 0x34, 0x74, 0x08,
    0xb3, 0xe3, 0x62, 0x02, 0x23, 0x38, 0x74, 0x08, 0xb3, 0xd3, 0x02, 0x02, 0x23, 0x3c, 0x74, 0x08,
    0xb3, 0xf3, 0x02, 0x02, 0x23, 0x30, 0x74, 0x0a, 0x13, 0x0e, 0x10, 0x00, 0x13, 0x1e, 0xfe, 0x03,
    0x93, 0x0e, 0xf0, 0xff, 0xb3, 0x63, 0xde, 0x03, 0x23, 0x34, 0x74, 0x0a, 0x37, 0x0e, 0x00, 0x80,
    0xbb, 0x43, 0xde, 0x03, 0x23, 0x38, 0x74, 0x0a, 0xbb, 0x63, 0xde, 0x03, 0x23, 0x3c, 0x74, 0x0a,
    0xbb, 0x53, 0x0e, 0x02, 0x23, 0x30, 0x74, 0x0c, 0xbb, 0x73, 0x0e, 0x02, 0x23, 0x34, 0x74, 0x0c,
    0xbb, 0xc3, 0x02, 0x02, 0x23, 0x38, 0x74, 0x0c, 0xbb, 0xe3, 0x02, 0x02, 0x23, 0x3c, 0x74, 0x0c,
    0xbb, 0xc3, 0x62, 0x02, 0x23, 0x30, 0x74, 0x0e, 0xbb, 0xe3, 0x62, 0x02, 0x23, 0x34, 0x74, 0x0e,
    0xb7, 0x62, 0x70, 0x80, 0x9b, 0x82, 0x02, 0x05, 0x93, 0x92, 0x02, 0x02, 0x37, 0x83, 0x30, 0x40,
    0x1b, 0x03, 0x03, 0x0f, 0x13, 0x13, 0x03, 0x02, 0x13, 0x53, 0x03, 0x02, 0xb3, 0xe2, 0x62, 0x00,
    0x23, 0x30, 0x54, 0x20, 0x83, 0x03, 0x04, 0x20, 0x23, 0x38, 0x74, 0x0e, 0x83, 0x43, 0x04, 0x20,
    0x23, 0x3c, 0x74, 0x0e, 0x83, 0x13, 0x04, 0x20, 0x23, 0x30, 0x74, 0x10, 0x83, 0x53, 0x04, 0x20,
    0x23, 0x34, 0x74, 0x10, 0x83, 0x23, 0x44, 0x20, 0x23, 0x38, 0x74, 0x10, 0x83, 0x63, 0x44, 0x20,
    0x23, 0x3c, 0x74, 0x10, 0x83, 0x33, 0x04, 0x20, 0x23, 0x30, 0x74, 0x12, 0x93, 0x02, 0xf0, 0xff,
    0x23, 0x08, 0x54, 0x20, 0x23, 0x1c, 0x54, 0x20, 0x23, 0x20, 0x54, 0x22, 0x83, 0x43, 0x04, 0x21,
    0x23, 0x34, 0x74, 0x12, 0x83, 0x53, 0x84, 0x21, 0x23, 0x38, 0x74, 0x12, 0x83, 0x63, 0x04, 0x22,
    0x23, 0x3c, 0x74, 0x12, 0x93, 0x04, 0x00, 0x00, 0x93, 0x02, 0xf0, 0xff, 0x13, 0x03, 0x10, 0x00,
    0x63, 0x84, 0x62, 0x00, 0x6f, 0x00, 0x80, 0x00, 0x93, 0xe4, 0x14, 0x00, 0x63, 0x94, 0x62, 0x00,
    0x6f, 0x00, 0x80, 0x00, 0x93, 0xe4, 0x24, 0x00, 0x63, 0xc4, 0x62, 0x00, 0x6f, 0x00, 0x80, 0x00,
    0x93, 0xe4, 0x44, 0x00, 0x63, 0xd4, 0x62, 0x00, 0x6f, 0x00, 0x80, 0x00, 0x93, 0xe4, 0x84, 0x00,
    0x63, 0xe4, 0x62, 0x00, 0x6f, 0x00, 0x80, 0x00, 0x93, 0xe4, 0x04, 0x01, 0x63, 0xf4, 0x62, 0x00,
    0x6f, 0x00, 0x80, 0x00, 0x93, 0xe4, 0x04, 0x02, 0x23, 0x30, 0x94, 0x14, 0x93, 0x02, 0x00, 0x00,
    0x13, 0x03, 0x50, 0x00, 0x93, 0x82, 0x12, 0x00, 0xe3, 0xce, 0x62, 0xfe, 0x23, 0x34, 0x54, 0x14,
    0x13, 0x09, 0x00, 0x00, 0x97, 0x02, 0x00, 0x00, 0x93, 0x82, 0x12, 0x01, 0x67, 0x83, 0x02, 0x00,
    0x13, 0x09, 0x30, 0x06, 0x23, 0x38, 0x24, 0x15, 0x33, 0x03, 0x53, 0x40, 0x23, 0x3c, 0x64, 0x14,
    0x6f, 0x0e, 0x80, 0x00, 0x13, 0x09, 0x30, 0x06, 0x23, 0x30, 0x24, 0x17, 0x97, 0x02, 0x00, 0x00,
    0x33, 0x8e, 0xc2, 0x41, 0x23, 0x34, 0xc4, 0x17, 0x93, 0x02, 0xf0, 0xff, 0x13, 0xf3, 0x02, 0x7f,
    0x23, 0x38, 0x64, 0x16, 0x13, 0x63, 0x30, 0x12, 0x23, 0x3c, 0x64, 0x16, 0x13, 0xc3, 0x12, 0x00,
    0x23, 0x30, 0x64, 0x18, 0x13, 0xa3, 0x02, 0x00, 0x23, 0x34, 0x64, 0x18, 0x13, 0xb3, 0xf2, 0xff,
    0x23, 0x38, 0x64, 0x18, 0x93, 0x03, 0xc0, 0x00, 0x13, 0x0e, 0xa0, 0x00, 0x33, 0xf3, 0xc3, 0x01,
    0x23, 0x3c, 0x64, 0x18, 0x33, 0xe3, 0xc3, 0x01, 0x23, 0x30, 0x64, 0x1a, 0x33, 0xc3, 0xc3, 0x01,
    0x23, 0x34, 0x64, 0x1a, 0x33, 0x03, 0x7e, 0x40, 0x23, 0x38, 0x64, 0x1a, 0x13, 0x00, 0x50, 0x00,
    0x23, 0x3c, 0x04, 0x1a, 0x9b, 0x02, 0xf0, 0xff, 0x23, 0x30, 0x54, 0x1c, 0x9b, 0x92, 0xf2, 0x01,
    0x23, 0x34, 0x54, 0x1c, 0xb7, 0x02, 0x00, 0x80, 0x23, 0x38, 0x54, 0x1c, 0xb7, 0x52, 0x34, 0x12,
    0x23, 0x3c, 0x54, 0x1c, 0x73, 0x00, 0x10, 0x00,
};

/// Instructions that each fault, a jump to a two byte boundary, and a compressed instruction.
const singles = [_]u8{
    0x83, 0x22, 0x24, 0x00, 0x23, 0x32, 0x54, 0x00, 0x53, 0xf0, 0x20, 0x02, 0x73, 0x00, 0x00, 0x00,
    0xaf, 0x22, 0x04, 0x10, 0x73, 0x00, 0x50, 0x10, 0x13, 0x00, 0x50, 0x00, 0x6f, 0x00, 0x20, 0x00,
    0x67, 0x03, 0x14, 0x00, 0x7f, 0x00, 0x00, 0x00, 0x15, 0x45, 0x93, 0x05, 0x30, 0x00,
};

fn load(rig: *Rig, program: []const u8) void {
    @memcpy(rig.bytes[0..program.len], program);
}

fn result(rig: *Rig, results: u64, index: u64) u64 {
    return rig.bus.read(results + 8 * index, .double);
}

test "the arith program runs to its wfi and stores what the machine computes" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    load(&rig, &arith);
    // The program sets s0 to the start of RAM itself and writes its results over code it has
    // already run.
    const results = base;
    const wfi_at = base + 152;

    var steps: usize = 0;
    while (hart.pc != wfi_at) : (steps += 1) {
        try testing.expectEqual(@as(Stepped, .ran), step(hart));
        try std.testing.expect(steps < 1000);
    }

    try testing.expectEqual(@as(u64, 55), result(&rig, results, 0));
    try testing.expectEqual(@as(u64, 1_000_000), result(&rig, results, 1));
    try testing.expectEqual(@as(u64, 0xffff_ffff_8000_0000), result(&rig, results, 2));
    try testing.expectEqual(@as(u64, 0xffff_ffff_ffff_ffff), result(&rig, results, 3));
    try testing.expectEqual(@as(u64, 1234), result(&rig, results, 4));
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_0000), result(&rig, results, 5));
    try testing.expectEqual(@as(u64, 0x2000_0000), result(&rig, results, 6));
    try testing.expectEqual(@as(u64, 1), result(&rig, results, 7));
    try testing.expectEqual(@as(u64, 0), result(&rig, results, 8));
    try testing.expectEqual(@as(u64, steps), hart.instret);
}

test "the operations program gives each operation the value the specification gives" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    const results = base + 0x1000;
    load(&rig, &ops);
    hart.set(8, results);
    const end = base + ops.len - 4;

    var steps: usize = 0;
    while (hart.pc != end) : (steps += 1) {
        try testing.expectEqual(@as(Stepped, .ran), step(hart));
        try std.testing.expect(steps < 10_000);
    }

    const min32: u64 = 0xffff_ffff_8000_0000;
    const ones = std.math.maxInt(u64);
    const expected = [_]u64{
        // auipc adds to its own address, and at offset 8 with a zero immediate it is that address.
        base + 0x1000,
        base + 8,
        // A shift by 64 is a shift by 0, a word shift by 32 is a shift by 0, and one by 31
        // sets bit 31 and extends it.
        1,
        1,
        min32,
        // srl and sra by 64, srai and srli of the top bit.
        ones,
        ones,
        1,
        // sraiw, srlw and sraw of a negative word.
        0xffff_ffff_f800_0000,
        0x0800_0000,
        0xffff_ffff_f800_0000,
        // subw and mulw with a result whose bit 31 is set.
        min32,
        min32,
        // mulh, mulhsu and mulhu of minus one and two, then mulh of the smallest number with itself.
        ones,
        ones,
        1,
        0x4000_0000_0000_0000,
        // div and rem truncate toward zero, a zero divisor, the overflowing divide.
        @bitCast(@as(i64, -3)),
        ones,
        ones,
        @bitCast(@as(i64, -7)),
        0,
        // The word forms of the same: the overflowing divide, a zero divisor and truncation.
        min32,
        0,
        ones,
        min32,
        ones,
        @bitCast(@as(i64, -7)),
        @bitCast(@as(i64, -3)),
        ones,
        // lb, lbu, lh, lhu, lw, lwu and ld of one stored value.
        0xffff_ffff_ffff_fff0,
        0xf0,
        0xffff_ffff_ffff_80f0,
        0x80f0,
        0xffff_ffff_8070_6050,
        0x8070_6050,
        0x8070_6050_4030_80f0,
        // sb, sh and sw each write their own width.
        0xff,
        0xffff,
        0xffff_ffff,
        // Branches taken: bne, blt and bgeu, with minus one against one.
        2 | 4 | 32,
        5,
        // jalr jumped over the instruction after it, linked the next instruction, and the target
        // had bit 0 set. The link is five below the unmasked target.
        0,
        @bitCast(@as(i64, -5)),
        // jal jumped and linked the instruction after it.
        0,
        8,
        // The immediate forms.
        0x7f0,
        0x123,
        ones - 1,
        1,
        0,
        // The register forms.
        8,
        14,
        6,
        @bitCast(@as(i64, -2)),
        // A write to x0 is dropped, then addiw, slliw and lui.
        0,
        ones,
        min32,
        min32,
        0x1234_5000,
    };
    // The table holds the results in the order the program stores them.
    try testing.expectEqual(@as(usize, 60), expected.len);
    for (expected, 0..) |want, index| {
        testing.expectEqual(want, result(&rig, results, index)) catch |err| {
            std.debug.print("result {d}\n", .{index});
            return err;
        };
    }
}

fn stepOne(rig: *Rig, index: usize) Stepped {
    const hart = &rig.hart;
    hart.pc = platform.ram_base + 4 * index;
    return step(hart);
}

test "a fault is taken with the faulting pc and leaves the register and the count alone" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    load(&rig, &singles);
    hart.set(8, base + 0x1000);
    hart.set(5, 77);
    hart.mtvec = base + 0x800;

    try testing.expectEqual(Stepped{ .trapped = .load_address_misaligned }, stepOne(&rig, 0));
    try testing.expectEqual(@as(u64, base), hart.mepc);
    try testing.expectEqual(@as(u64, base + 0x1002), hart.mtval);
    try testing.expectEqual(@as(u64, base + 0x800), hart.pc);
    try testing.expectEqual(@as(u64, 77), hart.get(5));
    try testing.expectEqual(@as(u64, 0), hart.instret);

    try testing.expectEqual(Stepped{ .trapped = .store_address_misaligned }, stepOne(&rig, 1));
    try testing.expectEqual(@as(u64, base + 4), hart.mepc);
    try testing.expectEqual(@as(u64, base + 0x1004), hart.mtval);
    try testing.expectEqual(@as(u64, 0), rig.bus.read(base + 0x1000, .double));
}

test "a floating point operation and an unknown word trap with the word" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    load(&rig, &singles);
    hart.set(8, base + 0x1000);

    // fadd.d and a word the decoder does not know.
    const cases = [_]struct { index: usize, word: u32 }{
        .{ .index = 2, .word = 0x0220_f053 },
        .{ .index = 9, .word = 0x0000_007f },
    };
    for (cases) |case| {
        try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, case.index));
        try testing.expectEqual(@as(u64, case.word), hart.mtval);
        try testing.expectEqual(@as(u64, base + 4 * case.index), hart.mepc);
    }
    try testing.expectEqual(@as(u64, 0), hart.instret);
}

test "a write to x0 is dropped and a retired instruction counts" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    load(&rig, &singles);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, 6));
    try testing.expectEqual(@as(u64, 0), hart.get(0));
    try testing.expectEqual(@as(u64, platform.ram_base + 28), hart.pc);
    try testing.expectEqual(@as(u64, 1), hart.instret);
}

test "a jump to a two byte boundary does not trap and jalr clears bit 0 of its target" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    load(&rig, &singles);
    hart.set(8, base + 0x1000);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, 7));
    try testing.expectEqual(@as(u64, base + 28 + 2), hart.pc);

    // jalr t1, 1(s0) lands on s0 and links the next instruction.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, 8));
    try testing.expectEqual(@as(u64, base + 0x1000), hart.pc);
    try testing.expectEqual(@as(u64, base + 36), hart.get(6));
}

test "a compressed instruction moves pc by two" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    load(&rig, &singles);

    hart.pc = base + 40;
    try testing.expectEqual(@as(Stepped, .ran), step(hart));
    try testing.expectEqual(@as(u64, 5), hart.get(10));
    try testing.expectEqual(@as(u64, base + 42), hart.pc);
    try testing.expectEqual(@as(Stepped, .ran), step(hart));
    try testing.expectEqual(@as(u64, 3), hart.get(11));
    try testing.expectEqual(@as(u64, base + 46), hart.pc);
}

test "the divide helpers do not divide where the host would fault" {
    const min: u64 = 0x8000_0000_0000_0000;
    const ones = std.math.maxInt(u64);
    try testing.expectEqual(min, div(min, ones));
    try testing.expectEqual(@as(u64, 0), rem(min, ones));
    try testing.expectEqual(ones, div(5, 0));
    try testing.expectEqual(@as(u64, 5), rem(5, 0));
    try testing.expectEqual(ones, divu(5, 0));
    try testing.expectEqual(@as(u64, 5), remu(5, 0));
}

/// The system and atomic instructions, assembled from `sys.s`, one word each. `s0` is the data
/// address, `t0` the source and `t1` the destination in all of them.
const sys = [_]u32{
    0x1004232f, 0x185423af, 0x1004332f, 0x185433af, 0x00543023, 0x0054232f, 0x0054332f, 0x6054232f,
    0x6054332f, 0x4054232f, 0x4054332f, 0x2054232f, 0x2054332f, 0x0854232f, 0x0854332f, 0x8054232f,
    0x8054332f, 0xa054232f, 0xa054332f, 0xc054232f, 0xc054332f, 0xe054232f, 0xe054332f, 0x0ff0000f,
    0x0000100f, 0x12000073, 0x00000073, 0x00100073, 0x30200073, 0x10200073, 0x10500073, 0x34029373,
    0x3402a373, 0x3402b373, 0x340ad373, 0x34056373, 0x3401f373, 0x34002373, 0x34006373, 0x34029073,
    0x30046073, 0xf112a373, 0xf1102373, 0xc0102373, 0xb0002373, 0xb0029073, 0x02528333, 0x0252c333,
    0x00042303, 0x00128313, 0xb0229073, 0xf1106373, 0xf110e373,
};

const at = struct {
    const lr_w = 0;
    const sc_w = 1;
    const lr_d = 2;
    const sc_d = 3;
    const sd = 4;
    const amoadd_w = 5;
    const fence = 23;
    const fence_i = 24;
    const sfence_vma = 25;
    const ecall = 26;
    const ebreak = 27;
    const mret = 28;
    const sret = 29;
    const wfi = 30;
    const csrrw = 31;
    const csrrs = 32;
    const csrrc = 33;
    const csrrwi = 34;
    const csrrsi = 35;
    const csrrci = 36;
    const csrrs_pure = 37;
    const csrrsi_zero = 38;
    const csrrw_to_x0 = 39;
    const csrrsi_mie = 40;
    const csrrs_write_ro = 41;
    const csrrs_read_ro = 42;
    const read_time = 43;
    const read_mcycle = 44;
    const write_mcycle = 45;
    const write_minstret = 50;
    const csrrsi_zero_ro = 51;
    const csrrsi_one_ro = 52;
};

fn loadWords(rig: *Rig, words: []const u32) void {
    for (words, 0..) |word, index| rig.bus.write(platform.ram_base + 4 * index, .word, word);
}

const data = platform.ram_base + 0x1000;

fn rigWith(rig: *Rig) *Hart {
    rig.init();
    loadWords(rig, &sys);
    rig.hart.set(8, data);
    rig.hart.mtvec = platform.ram_base + 0x800;
    return &rig.hart;
}

test "a store conditional completes after its load reserved and a second one fails" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    rig.bus.write(data, .double, 0xcafe_f00d_8000_0001);
    hart.set(5, 0x55);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.lr_w));
    // A word load reserved sign extends what it read.
    try testing.expectEqual(@as(u64, 0xffff_ffff_8000_0001), hart.get(6));
    hart.set(7, 99);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sc_w));
    try testing.expectEqual(@as(u64, 0), hart.get(7));
    try testing.expectEqual(@as(u64, 0xcafe_f00d_0000_0055), rig.bus.read(data, .double));

    // The reservation is gone, so the same store conditional now fails and writes nothing.
    hart.set(5, 0x66);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sc_w));
    try testing.expectEqual(@as(u64, 1), hart.get(7));
    try testing.expectEqual(@as(u64, 0xcafe_f00d_0000_0055), rig.bus.read(data, .double));
}

test "a store conditional with no reservation, or for another address or width, fails" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.set(5, 0x77);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sc_d));
    try testing.expectEqual(@as(u64, 1), hart.get(7));
    try testing.expectEqual(@as(u64, 0), rig.bus.read(data, .double));

    // A reservation for the next doubleword does not cover this one.
    hart.set(8, data + 8);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.lr_d));
    hart.set(8, data);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sc_d));
    try testing.expectEqual(@as(u64, 1), hart.get(7));
    try testing.expectEqual(@as(u64, 0), rig.bus.read(data, .double));

    // A word reservation does not cover a doubleword store conditional.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.lr_w));
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sc_d));
    try testing.expectEqual(@as(u64, 1), hart.get(7));
    try testing.expectEqual(@as(u64, 0), rig.bus.read(data, .double));
}

test "a store from the same hart between the pair breaks the reservation" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.set(5, 0x1234);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.lr_d));
    // sd t0, 0(s0)
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sd));
    hart.set(5, 0x5678);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sc_d));

    try testing.expectEqual(@as(u64, 1), hart.get(7));
    try testing.expectEqual(@as(u64, 0x1234), rig.bus.read(data, .double));
}

test "an atomic memory operation returns the old value and writes the combined one" {
    const Case = struct { first: u32, value: u64, old: u64, word: u64, double: u64 };
    // The order of the operations in `sys`: add, and, or, xor, swap, min, max, minu and maxu. The
    // memory starts at minus one and the source is one, so signed and unsigned orders differ.
    const names = [_][]const u8{ "add", "and", "or", "xor", "swap", "min", "max", "minu", "maxu" };
    const ones = std.math.maxInt(u64);
    const cases = [_]Case{
        .{ .first = 5, .value = 1, .old = ones, .word = 0, .double = 0 },
        .{ .first = 7, .value = 1, .old = ones, .word = 1, .double = 1 },
        .{ .first = 9, .value = 1, .old = ones, .word = 0xffff_ffff, .double = ones },
        .{ .first = 11, .value = 1, .old = ones, .word = 0xffff_fffe, .double = ones - 1 },
        .{ .first = 13, .value = 1, .old = ones, .word = 1, .double = 1 },
        .{ .first = 15, .value = 1, .old = ones, .word = 0xffff_ffff, .double = ones },
        .{ .first = 17, .value = 1, .old = ones, .word = 1, .double = 1 },
        .{ .first = 19, .value = 1, .old = ones, .word = 1, .double = 1 },
        .{ .first = 21, .value = 1, .old = ones, .word = 0xffff_ffff, .double = ones },
    };
    try testing.expectEqual(names.len, cases.len);

    for (cases, names) |case, name| {
        var rig: Rig = .{};
        const hart = rigWith(&rig);

        // The word form sees only the low half of the source and leaves the upper half of the
        // doubleword it sits in alone.
        rig.bus.write(data, .double, 0xcafe_f00d_ffff_ffff);
        hart.set(5, 0xdead_beef_0000_0000 | case.value);
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, case.first));
        testing.expectEqual(case.old, hart.get(6)) catch |err| {
            std.debug.print("amo{s}.w old\n", .{name});
            return err;
        };
        testing.expectEqual(0xcafe_f00d_0000_0000 | case.word, rig.bus.read(data, .double)) catch |err| {
            std.debug.print("amo{s}.w\n", .{name});
            return err;
        };

        rig.bus.write(data, .double, ones);
        hart.set(5, case.value);
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, case.first + 1));
        testing.expectEqual(case.old, hart.get(6)) catch |err| {
            std.debug.print("amo{s}.d old\n", .{name});
            return err;
        };
        testing.expectEqual(case.double, rig.bus.read(data, .double)) catch |err| {
            std.debug.print("amo{s}.d\n", .{name});
            return err;
        };
    }
}

test "an atomic memory operation breaks the reservation of its address" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.lr_w));
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.amoadd_w));
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sc_w));
    try testing.expectEqual(@as(u64, 1), hart.get(7));
}

test "a misaligned lr faults as a load and a misaligned sc or amo as a store" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.set(8, data + 2);

    try testing.expectEqual(Stepped{ .trapped = .load_address_misaligned }, stepOne(&rig, at.lr_w));
    try testing.expectEqual(@as(u64, data + 2), hart.mtval);
    try testing.expectEqual(Stepped{ .trapped = .load_address_misaligned }, stepOne(&rig, at.lr_d));
    try testing.expectEqual(Stepped{ .trapped = .store_address_misaligned }, stepOne(&rig, at.sc_w));
    try testing.expectEqual(@as(u64, data + 2), hart.mtval);
    try testing.expectEqual(Stepped{ .trapped = .store_address_misaligned }, stepOne(&rig, at.amoadd_w));
    try testing.expectEqual(Stepped{ .trapped = .store_address_misaligned }, stepOne(&rig, at.amoadd_w + 1));
    // Nothing was written.
    try testing.expectEqual(@as(u64, 0), rig.bus.read(data, .double));
    try testing.expectEqual(@as(u64, 0), hart.instret);
}

test "fence, fence.i and sfence.vma retire and change nothing else" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.set(5, 42);
    const before = hart.x;

    for ([_]usize{ at.fence, at.fence_i, at.sfence_vma }, 1..) |index, count| {
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, index));
        try testing.expectEqual(@as(u64, platform.ram_base + 4 * index + 4), hart.pc);
        try testing.expectEqual(@as(u64, count), hart.instret);
    }
    try testing.expectEqualSlices(u64, &before, &hart.x);
}

test "ecall traps with the cause of the privilege it came from" {
    const cases = [_]struct { from: Hart.Privilege, cause: csr.Cause, number: u64 }{
        .{ .from = .machine, .cause = .ecall_from_m, .number = 11 },
        .{ .from = .supervisor, .cause = .ecall_from_s, .number = 9 },
        .{ .from = .user, .cause = .ecall_from_u, .number = 8 },
    };
    for (cases) |case| {
        var rig: Rig = .{};
        const hart = rigWith(&rig);
        hart.privilege = case.from;

        try testing.expectEqual(Stepped{ .trapped = case.cause }, stepOne(&rig, at.ecall));
        try testing.expectEqual(case.number, hart.mcause);
        try testing.expectEqual(@as(u64, platform.ram_base + 4 * at.ecall), hart.mepc);
        try testing.expectEqual(@as(u64, 0), hart.mtval);
    }
}

test "ebreak traps as a breakpoint at its own address" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);

    try testing.expectEqual(Stepped{ .trapped = .breakpoint }, stepOne(&rig, at.ebreak));
    try testing.expectEqual(@as(u64, 3), hart.mcause);
    try testing.expectEqual(@as(u64, platform.ram_base + 4 * at.ebreak), hart.mtval);
}

test "mret restores the privilege and the enable and jumps to mepc" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    const status = Hart.status;
    hart.mepc = platform.ram_base + 0x240;
    // The previous privilege is supervisor, the previous enable is clear and mprv is set.
    hart.mstatus = (1 << status.mpp_shift) | status.mprv;

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.mret));

    try testing.expectEqual(Hart.Privilege.supervisor, hart.privilege);
    try testing.expectEqual(@as(u64, platform.ram_base + 0x240), hart.pc);
    try std.testing.expect(hart.mstatus & status.mie == 0);
    try std.testing.expect(hart.mstatus & status.mpie != 0);
    try testing.expectEqual(@as(u64, 0), hart.mstatus & status.mpp);
    try std.testing.expect(hart.mstatus & status.mprv == 0);

    // With the previous enable set the enable comes back, and a return to machine mode keeps mprv.
    hart.privilege = .machine;
    hart.mstatus = status.mpie | status.mpp | status.mprv;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.mret));
    try testing.expectEqual(Hart.Privilege.machine, hart.privilege);
    try std.testing.expect(hart.mstatus & status.mie != 0);
    try std.testing.expect(hart.mstatus & status.mprv != 0);
}

test "sret restores the privilege and the enable and jumps to sepc" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    const status = Hart.status;
    hart.privilege = .supervisor;
    hart.sepc = platform.ram_base + 0x300;
    hart.mstatus = status.spie | status.spp;

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sret));
    try testing.expectEqual(Hart.Privilege.supervisor, hart.privilege);
    try testing.expectEqual(@as(u64, platform.ram_base + 0x300), hart.pc);
    try std.testing.expect(hart.mstatus & status.sie != 0);
    try std.testing.expect(hart.mstatus & status.spie != 0);
    try std.testing.expect(hart.mstatus & status.spp == 0);

    // A clear spp returns to user mode and a clear enable stays clear.
    hart.mstatus = 0;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sret));
    try testing.expectEqual(Hart.Privilege.user, hart.privilege);
    try std.testing.expect(hart.mstatus & status.sie == 0);
}

test "a return from a trap needs its privilege and sret needs tsr clear" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);

    hart.privilege = .supervisor;
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.mret));
    try testing.expectEqual(@as(u64, sys[at.mret]), hart.mtval);

    hart.privilege = .user;
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.sret));

    hart.privilege = .supervisor;
    hart.mstatus = Hart.status.tsr;
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.sret));
    try testing.expectEqual(@as(u64, sys[at.sret]), hart.mtval);
}

test "wfi returns idle with pc past it and counts as retired" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);

    try testing.expectEqual(@as(Stepped, .idle), stepOne(&rig, at.wfi));
    try testing.expectEqual(@as(u64, platform.ram_base + 4 * at.wfi + 4), hart.pc);
    try testing.expectEqual(@as(u64, 1), hart.instret);
}

test "wfi and sfence.vma trap from a privilege their mstatus bit forbids" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    const status = Hart.status;

    hart.privilege = .user;
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.wfi));
    try testing.expectEqual(@as(u64, sys[at.wfi]), hart.mtval);

    hart.privilege = .supervisor;
    try testing.expectEqual(@as(Stepped, .idle), stepOne(&rig, at.wfi));
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.sfence_vma));

    hart.mstatus = status.tw | status.tvm;
    hart.privilege = .supervisor;
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.wfi));
    hart.privilege = .supervisor;
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.sfence_vma));
    try testing.expectEqual(@as(u64, sys[at.sfence_vma]), hart.mtval);

    // Machine mode is never refused.
    hart.privilege = .machine;
    try testing.expectEqual(@as(Stepped, .idle), stepOne(&rig, at.wfi));
}

test "the register csr forms read the old value and write the combined one" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.mscratch = 0b1100;
    hart.set(5, 0b1010);

    // csrrw swaps.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrw));
    try testing.expectEqual(@as(u64, 0b1100), hart.get(6));
    try testing.expectEqual(@as(u64, 0b1010), hart.mscratch);

    hart.mscratch = 0b1100;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrs));
    try testing.expectEqual(@as(u64, 0b1100), hart.get(6));
    try testing.expectEqual(@as(u64, 0b1110), hart.mscratch);

    hart.mscratch = 0b1100;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrc));
    try testing.expectEqual(@as(u64, 0b1100), hart.get(6));
    try testing.expectEqual(@as(u64, 0b0100), hart.mscratch);
}

test "the immediate csr forms take their value from the instruction" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.mscratch = 0xf0;
    // A register that would change the result if the form read it.
    hart.set(5, 0xffff);

    // csrrwi 21, csrrsi 10 and csrrci 3.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrwi));
    try testing.expectEqual(@as(u64, 0xf0), hart.get(6));
    try testing.expectEqual(@as(u64, 21), hart.mscratch);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrsi));
    try testing.expectEqual(@as(u64, 21), hart.get(6));
    try testing.expectEqual(@as(u64, 21 | 10), hart.mscratch);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrci));
    try testing.expectEqual(@as(u64, 21 | 10), hart.get(6));
    try testing.expectEqual(@as(u64, (21 | 10) & ~@as(u64, 3)), hart.mscratch);
}

test "csrrsi with a nonzero value writes and one with zero only reads" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);

    // csrrsi x0, mstatus, 8 sets MIE.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrsi_mie));
    try std.testing.expect(hart.mstatus & Hart.status.mie != 0);

    // Writing the read only mvendorid faults, so only a zero value reads it safely.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrsi_zero_ro));
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.csrrsi_one_ro));
    try testing.expectEqual(@as(u64, sys[at.csrrsi_one_ro]), hart.mtval);

    hart.mscratch = 7;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrsi_zero));
    try testing.expectEqual(@as(u64, 7), hart.get(6));
    try testing.expectEqual(@as(u64, 7), hart.mscratch);
}

test "a set or clear with x0 does not write and a nonzero register does" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.set(5, 1);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrs_read_ro));
    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.csrrs_write_ro));
    try testing.expectEqual(@as(u64, sys[at.csrrs_write_ro]), hart.mtval);

    hart.mscratch = 9;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrs_pure));
    try testing.expectEqual(@as(u64, 9), hart.get(6));
    try testing.expectEqual(@as(u64, 9), hart.mscratch);

    // csrrw with rd = x0 still writes.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.csrrw_to_x0));
    try testing.expectEqual(@as(u64, 1), hart.mscratch);
}

test "a csr access from too low a privilege traps and leaves the register alone" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.privilege = .user;
    hart.set(5, 5);
    hart.set(6, 66);

    try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, at.csrrw));
    try testing.expectEqual(@as(u64, sys[at.csrrw]), hart.mtval);
    try testing.expectEqual(@as(u64, 66), hart.get(6));
    try testing.expectEqual(@as(u64, 0), hart.mscratch);
}

test "a write to minstret or mcycle keeps the value the instruction wrote" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    hart.set(5, 1000);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.write_minstret));
    try testing.expectEqual(@as(u64, 1000), hart.instret);
    // The cycles of that instruction were added, because it did not write them.
    try testing.expectEqual(@as(u64, Clock.cycles.simple), hart.cycles);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.write_mcycle));
    try testing.expectEqual(@as(u64, 1000), hart.cycles);
    try testing.expectEqual(@as(u64, 1001), hart.instret);
}

test "time and mcycle read the same count the cycle table builds" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);
    var clock: Clock = .{ .hart = hart };
    hart.ticks = clock.ticks();

    // A multiply, a divide and a load, then the two reads. A read sees the count before it runs.
    for ([_]usize{ 46, 47, 48 }) |index| _ = stepOne(&rig, index);
    const expected = Clock.cycles.multiply + Clock.cycles.divide + Clock.cycles.memory;

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.read_time));
    try testing.expectEqual(@as(u64, expected), hart.get(6));
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, at.read_mcycle));
    try testing.expectEqual(@as(u64, expected + Clock.cycles.simple), hart.get(6));
}

test "a trap costs the simple cycle count and retires nothing" {
    var rig: Rig = .{};
    const hart = rigWith(&rig);

    _ = stepOne(&rig, at.ecall);
    try testing.expectEqual(@as(u64, Clock.cycles.simple), hart.cycles);
    try testing.expectEqual(@as(u64, 0), hart.instret);
}

test "every float instruction traps as illegal with its word" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    // flw, fsd, fmadd.d, fmv.x.d, fcvt.d.w, fclass.s and fadd.s.
    const words = [_]u32{ 0x00042007, 0x00043027, 0x1a20f043, 0xe20002d3, 0xd2028053, 0xe00012d3, 0x0020f053 };
    loadWords(&rig, &words);

    for (words, 0..) |word, index| {
        try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, index));
        try testing.expectEqual(@as(u64, word), hart.mtval);
    }
    try testing.expectEqual(@as(u64, 0), hart.instret);
}
