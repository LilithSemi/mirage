//! Run one instruction of the RV64IMAFD set and the system instructions on a hart.
//!
//! A word the decoder does not know raises an illegal instruction trap that carries the word.
//! The switch in `run` has no `else` arm, so an operation that nobody has written does not compile.

const std = @import("std");
const testing = @import("mirage-testing");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const decode = @import("vulcan-target").riscv64.decode;

const Clock = @import("Clock.zig");
const float = @import("float.zig");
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
    if (interrupted(hart)) |taken| return taken;
    const fetched = hart.fetch() catch return take(hart);
    return apply(hart, fetched) catch take(hart);
}

/// Take a pending interrupt, where there is one.
pub fn interrupted(hart: *Hart) ?Stepped {
    const which = hart.interrupt() orelse return null;
    hart.cycles +%= Clock.cycles.simple;
    hart.trapInterrupt(which);
    return .{ .interrupted = which };
}

/// Run one fetched instruction. A fault is left in the hart for the caller to take.
pub fn apply(hart: *Hart, fetched: Hart.Fetched) Hart.Trapped!Stepped {
    const instret = hart.instret;
    const cycles = hart.cycles;
    const outcome = try run(hart, fetched);
    // An instruction that wrote a counter keeps what it wrote.
    if (hart.instret == instret) hart.instret +%= 1;
    if (hart.cycles == cycles) hart.cycles +%= Clock.cost(fetched.decoded.op);
    return outcome;
}

/// Take the trap for the hart's recorded fault, as a faulting instruction does.
pub fn take(hart: *Hart) Stepped {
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

        // A word the decoder does not know raises an illegal instruction. The switch has no `else`
        // arm, so an operation the decoder gains does not compile until it is placed here.
        .unknown => return illegal(hart, fetched.word),

        .flw,
        .fsw,
        .fld,
        .fsd,
        .fmadd_s,
        .fmsub_s,
        .fnmsub_s,
        .fnmadd_s,
        .fadd_s,
        .fsub_s,
        .fmul_s,
        .fdiv_s,
        .fsqrt_s,
        .fsgnj_s,
        .fsgnjn_s,
        .fsgnjx_s,
        .fmin_s,
        .fmax_s,
        .fcvt_w_s,
        .fcvt_wu_s,
        .fcvt_l_s,
        .fcvt_lu_s,
        .fmv_x_w,
        .feq_s,
        .flt_s,
        .fle_s,
        .fclass_s,
        .fcvt_s_w,
        .fcvt_s_wu,
        .fcvt_s_l,
        .fcvt_s_lu,
        .fmv_w_x,
        .fmadd_d,
        .fmsub_d,
        .fnmsub_d,
        .fnmadd_d,
        .fadd_d,
        .fsub_d,
        .fmul_d,
        .fdiv_d,
        .fsqrt_d,
        .fsgnj_d,
        .fsgnjn_d,
        .fsgnjx_d,
        .fmin_d,
        .fmax_d,
        .fcvt_s_d,
        .fcvt_d_s,
        .feq_d,
        .flt_d,
        .fle_d,
        .fclass_d,
        .fcvt_w_d,
        .fcvt_wu_d,
        .fcvt_l_d,
        .fcvt_lu_d,
        .fcvt_d_w,
        .fcvt_d_wu,
        .fcvt_d_l,
        .fcvt_d_lu,
        .fmv_x_d,
        .fmv_d_x,
        => try floating(hart, d, fetched.word),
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

const Single = float.Single;
const Double = float.Double;

fn readFloat(comptime F: type, hart: *const Hart, reg: u5) F.Word {
    return if (F == Single) float.unbox(hart.f[reg]) else hart.f[reg];
}

/// Any write to a float register leaves `FS` dirty, which is what tells an operating system that
/// it has registers to save.
fn writeFloat(comptime F: type, hart: *Hart, reg: u5, bits: F.Word) void {
    hart.f[reg] = if (F == Single) float.box(bits) else bits;
    hart.mstatus |= Hart.status.fs_dirty;
}

/// The mode an instruction rounds by. A mode of 7 reads `frm`, and a mode that no rounding
/// has, in the instruction or in `frm`, is an illegal instruction.
fn rounding(hart: *Hart, d: decode.Decoded, word: u32) Hart.Trapped!float.Round {
    const mode: u3 = if (d.rm == 7) @truncate(hart.fcsr >> 5) else d.rm;
    return std.enums.fromInt(float.Round, mode) orelse illegal(hart, word);
}

const Arith = enum { add, sub, mul, div, sqrt, madd, msub, nmsub, nmadd };

fn arithmetic(comptime F: type, hart: *Hart, d: decode.Decoded, word: u32, env: *float.Env, kind: Arith) Hart.Trapped!void {
    env.rm = try rounding(hart, d, word);
    const a = readFloat(F, hart, d.rs1);
    const b = readFloat(F, hart, d.rs2);
    const c = readFloat(F, hart, d.rs3);
    const answer = switch (kind) {
        .add => F.add(env, a, b),
        .sub => F.sub(env, a, b),
        .mul => F.mul(env, a, b),
        .div => F.div(env, a, b),
        .sqrt => F.sqrt(env, a),
        .madd => F.fma(env, a, b, c),
        .msub => F.fma(env, a, b, c ^ F.sign_bit),
        .nmsub => F.fma(env, a ^ F.sign_bit, b, c),
        .nmadd => F.fma(env, a ^ F.sign_bit, b, c ^ F.sign_bit),
    };
    writeFloat(F, hart, d.rd, answer);
}

const Compare = enum { eq, lt, le };

fn compare(comptime F: type, hart: *Hart, d: decode.Decoded, env: *float.Env, kind: Compare) void {
    const a = readFloat(F, hart, d.rs1);
    const b = readFloat(F, hart, d.rs2);
    hart.set(d.rd, bool64(switch (kind) {
        .eq => F.eq(env, a, b),
        .lt => F.lt(env, a, b),
        .le => F.le(env, a, b),
    }));
}

const Pick = enum { min, max, copy, flip, xor };

fn pick(comptime F: type, hart: *Hart, d: decode.Decoded, env: *float.Env, kind: Pick) void {
    const a = readFloat(F, hart, d.rs1);
    const b = readFloat(F, hart, d.rs2);
    writeFloat(F, hart, d.rd, switch (kind) {
        .min => F.min(env, a, b),
        .max => F.max(env, a, b),
        .copy => F.signInject(a, b, .copy),
        .flip => F.signInject(a, b, .flip),
        .xor => F.signInject(a, b, .xor),
    });
}

/// A float converted to an integer. A word result is sign extended, whether it is signed or not.
fn toInteger(comptime F: type, comptime Int: type, hart: *Hart, d: decode.Decoded, word: u32, env: *float.Env) Hart.Trapped!void {
    env.rm = try rounding(hart, d, word);
    const value = F.toInt(env, Int, readFloat(F, hart, d.rs1));
    const extended: u64 = switch (Int) {
        i32 => sext32(@bitCast(value)),
        u32 => sext32(value),
        i64 => @bitCast(value),
        else => value,
    };
    hart.set(d.rd, extended);
}

fn fromInteger(comptime F: type, comptime Int: type, hart: *Hart, d: decode.Decoded, word: u32, env: *float.Env) Hart.Trapped!void {
    env.rm = try rounding(hart, d, word);
    const source = hart.get(d.rs1);
    const value: Int = switch (Int) {
        i32 => @bitCast(low32(source)),
        u32 => low32(source),
        i64 => signed(source),
        else => source,
    };
    writeFloat(F, hart, d.rd, F.fromInt(env, Int, value));
}

/// The F and D instructions. Every one of them is illegal while `FS` is clear, and one that
/// raises a flag leaves `FS` dirty because it changed `fcsr`.
fn floating(hart: *Hart, d: decode.Decoded, word: u32) Hart.Trapped!void {
    if (!hart.floatOn()) return illegal(hart, word);
    const imm: u64 = @bitCast(d.imm);
    const address = hart.get(d.rs1) +% imm;
    var env: float.Env = .{};

    switch (d.op) {
        .flw => writeFloat(Single, hart, d.rd, low32(try hart.load(address, .word, false))),
        .fld => writeFloat(Double, hart, d.rd, try hart.load(address, .double, false)),
        .fsw => try hart.store(address, .word, hart.f[d.rs2]),
        .fsd => try hart.store(address, .double, hart.f[d.rs2]),

        .fadd_s => try arithmetic(Single, hart, d, word, &env, .add),
        .fsub_s => try arithmetic(Single, hart, d, word, &env, .sub),
        .fmul_s => try arithmetic(Single, hart, d, word, &env, .mul),
        .fdiv_s => try arithmetic(Single, hart, d, word, &env, .div),
        .fsqrt_s => try arithmetic(Single, hart, d, word, &env, .sqrt),
        .fmadd_s => try arithmetic(Single, hart, d, word, &env, .madd),
        .fmsub_s => try arithmetic(Single, hart, d, word, &env, .msub),
        .fnmsub_s => try arithmetic(Single, hart, d, word, &env, .nmsub),
        .fnmadd_s => try arithmetic(Single, hart, d, word, &env, .nmadd),
        .fadd_d => try arithmetic(Double, hart, d, word, &env, .add),
        .fsub_d => try arithmetic(Double, hart, d, word, &env, .sub),
        .fmul_d => try arithmetic(Double, hart, d, word, &env, .mul),
        .fdiv_d => try arithmetic(Double, hart, d, word, &env, .div),
        .fsqrt_d => try arithmetic(Double, hart, d, word, &env, .sqrt),
        .fmadd_d => try arithmetic(Double, hart, d, word, &env, .madd),
        .fmsub_d => try arithmetic(Double, hart, d, word, &env, .msub),
        .fnmsub_d => try arithmetic(Double, hart, d, word, &env, .nmsub),
        .fnmadd_d => try arithmetic(Double, hart, d, word, &env, .nmadd),

        .fsgnj_s => pick(Single, hart, d, &env, .copy),
        .fsgnjn_s => pick(Single, hart, d, &env, .flip),
        .fsgnjx_s => pick(Single, hart, d, &env, .xor),
        .fmin_s => pick(Single, hart, d, &env, .min),
        .fmax_s => pick(Single, hart, d, &env, .max),
        .fsgnj_d => pick(Double, hart, d, &env, .copy),
        .fsgnjn_d => pick(Double, hart, d, &env, .flip),
        .fsgnjx_d => pick(Double, hart, d, &env, .xor),
        .fmin_d => pick(Double, hart, d, &env, .min),
        .fmax_d => pick(Double, hart, d, &env, .max),

        .feq_s => compare(Single, hart, d, &env, .eq),
        .flt_s => compare(Single, hart, d, &env, .lt),
        .fle_s => compare(Single, hart, d, &env, .le),
        .feq_d => compare(Double, hart, d, &env, .eq),
        .flt_d => compare(Double, hart, d, &env, .lt),
        .fle_d => compare(Double, hart, d, &env, .le),

        .fclass_s => hart.set(d.rd, Single.classify(readFloat(Single, hart, d.rs1))),
        .fclass_d => hart.set(d.rd, Double.classify(hart.f[d.rs1])),

        .fcvt_w_s => try toInteger(Single, i32, hart, d, word, &env),
        .fcvt_wu_s => try toInteger(Single, u32, hart, d, word, &env),
        .fcvt_l_s => try toInteger(Single, i64, hart, d, word, &env),
        .fcvt_lu_s => try toInteger(Single, u64, hart, d, word, &env),
        .fcvt_w_d => try toInteger(Double, i32, hart, d, word, &env),
        .fcvt_wu_d => try toInteger(Double, u32, hart, d, word, &env),
        .fcvt_l_d => try toInteger(Double, i64, hart, d, word, &env),
        .fcvt_lu_d => try toInteger(Double, u64, hart, d, word, &env),

        .fcvt_s_w => try fromInteger(Single, i32, hart, d, word, &env),
        .fcvt_s_wu => try fromInteger(Single, u32, hart, d, word, &env),
        .fcvt_s_l => try fromInteger(Single, i64, hart, d, word, &env),
        .fcvt_s_lu => try fromInteger(Single, u64, hart, d, word, &env),
        .fcvt_d_w => try fromInteger(Double, i32, hart, d, word, &env),
        .fcvt_d_wu => try fromInteger(Double, u32, hart, d, word, &env),
        .fcvt_d_l => try fromInteger(Double, i64, hart, d, word, &env),
        .fcvt_d_lu => try fromInteger(Double, u64, hart, d, word, &env),

        .fcvt_s_d => {
            env.rm = try rounding(hart, d, word);
            writeFloat(Single, hart, d.rd, Single.from(&env, Double, hart.f[d.rs1]));
        },
        // A single is always exact in a double, so the mode is never used.
        .fcvt_d_s => writeFloat(Double, hart, d.rd, Double.from(&env, Single, readFloat(Single, hart, d.rs1))),

        // A move does not look at the boxing. The bits go as they are.
        .fmv_x_w => hart.set(d.rd, sext32(low32(hart.f[d.rs1]))),
        .fmv_x_d => hart.set(d.rd, hart.f[d.rs1]),
        .fmv_w_x => writeFloat(Single, hart, d.rd, low32(hart.get(d.rs1))),
        .fmv_d_x => writeFloat(Double, hart, d.rd, hart.get(d.rs1)),

        else => unreachable,
    }

    if (env.flags != 0) {
        hart.fcsr |= @intCast(env.flags);
        hart.mstatus |= Hart.status.fs_dirty;
    }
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

test "every float instruction traps as illegal with its word while FS is clear" {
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

/// One instruction for each F and D operation, written as a program from `asm/fpset.s`. It sets
/// `FS` to initial itself, stores ninety nine results from `0x80001000` and ends on a `wfi`.
const fpset = [_]u8{
    0x37, 0x04, 0x08, 0x00, 0x13, 0x04, 0x14, 0x00, 0x13, 0x14, 0xc4, 0x00, 0xb7, 0x14, 0x00, 0x40,
    0x93, 0x94, 0x14, 0x00, 0xb7, 0x22, 0x00, 0x00, 0x73, 0xa0, 0x02, 0x30, 0xb7, 0x0f, 0xc0, 0x3f,
    0x53, 0x80, 0x0f, 0xf0, 0xb7, 0x0f, 0x20, 0x40, 0xd3, 0x80, 0x0f, 0xf0, 0x53, 0x71, 0x10, 0x00,
    0x27, 0x30, 0x24, 0x00, 0x53, 0x71, 0x10, 0x08, 0x27, 0x34, 0x24, 0x00, 0x53, 0x71, 0x10, 0x10,
    0x27, 0x38, 0x24, 0x00, 0x53, 0xf1, 0x00, 0x18, 0x27, 0x3c, 0x24, 0x00, 0xb7, 0x0f, 0x80, 0x40,
    0xd3, 0x81, 0x0f, 0xf0, 0x53, 0xf1, 0x01, 0x58, 0x27, 0x30, 0x24, 0x02, 0x43, 0x71, 0x10, 0x00,
    0x27, 0x34, 0x24, 0x02, 0x47, 0x71, 0x10, 0x00, 0x27, 0x38, 0x24, 0x02, 0x4b, 0x71, 0x10, 0x00,
    0x27, 0x3c, 0x24, 0x02, 0x4f, 0x71, 0x10, 0x00, 0x27, 0x30, 0x24, 0x04, 0x53, 0x01, 0x10, 0x28,
    0x27, 0x34, 0x24, 0x04, 0x53, 0x11, 0x10, 0x28, 0x27, 0x38, 0x24, 0x04, 0x53, 0x92, 0x10, 0x20,
    0x53, 0x81, 0x40, 0x20, 0x27, 0x3c, 0x24, 0x04, 0x53, 0x11, 0x40, 0x20, 0x27, 0x30, 0x24, 0x06,
    0x53, 0x21, 0x42, 0x20, 0x27, 0x34, 0x24, 0x06, 0x53, 0x21, 0x40, 0x20, 0x27, 0x38, 0x24, 0x06,
    0x53, 0x23, 0x00, 0xa0, 0x23, 0x3c, 0x64, 0x06, 0x53, 0x13, 0x10, 0xa0, 0x23, 0x30, 0x64, 0x08,
    0x53, 0x83, 0x00, 0xa0, 0x23, 0x34, 0x64, 0x08, 0x53, 0x93, 0x00, 0xa0, 0x23, 0x38, 0x64, 0x08,
    0x53, 0x13, 0x00, 0xe0, 0x23, 0x3c, 0x64, 0x08, 0x93, 0x0f, 0x10, 0x00, 0x93, 0x9f, 0xff, 0x01,
    0xd3, 0x82, 0x0f, 0xf0, 0x53, 0x93, 0x02, 0xe0, 0x23, 0x30, 0x64, 0x0a, 0x93, 0x0f, 0xf0, 0x1f,
    0x93, 0x9f, 0x7f, 0x01, 0xd3, 0x82, 0x0f, 0xf0, 0x53, 0x93, 0x02, 0xe0, 0x23, 0x34, 0x64, 0x0a,
    0xb7, 0x0f, 0x80, 0x7f, 0x93, 0x8f, 0x1f, 0x00, 0xd3, 0x82, 0x0f, 0xf0, 0x53, 0x93, 0x02, 0xe0,
    0x23, 0x38, 0x64, 0x0a, 0xb7, 0x0f, 0xc0, 0x7f, 0xd3, 0x82, 0x0f, 0xf0, 0x53, 0x93, 0x02, 0xe0,
    0x23, 0x3c, 0x64, 0x0a, 0x93, 0x0f, 0x10, 0x00, 0xd3, 0x82, 0x0f, 0xf0, 0x53, 0x93, 0x02, 0xe0,
    0x23, 0x30, 0x64, 0x0c, 0x53, 0x13, 0x02, 0xc0, 0x23, 0x34, 0x64, 0x0c, 0x53, 0x03, 0x02, 0xc0,
    0x23, 0x38, 0x64, 0x0c, 0x53, 0x23, 0x02, 0xc0, 0x23, 0x3c, 0x64, 0x0c, 0x53, 0x33, 0x02, 0xc0,
    0x23, 0x30, 0x64, 0x0e, 0x53, 0x43, 0x02, 0xc0, 0x23, 0x34, 0x64, 0x0e, 0x53, 0x13, 0x12, 0xc0,
    0x23, 0x38, 0x64, 0x0e, 0xb7, 0x0f, 0x80, 0x62, 0x53, 0x8e, 0x0f, 0xf0, 0x53, 0x13, 0x2e, 0xc0,
    0x23, 0x3c, 0x64, 0x0e, 0x53, 0x13, 0x3e, 0xc0, 0x23, 0x30, 0x64, 0x10, 0x53, 0x13, 0x0e, 0xc0,
    0x23, 0x34, 0x64, 0x10, 0x53, 0x13, 0x1e, 0xc0, 0x23, 0x38, 0x64, 0x10, 0x93, 0x0f, 0xf0, 0x1f,
    0x93, 0x9f, 0x7f, 0x01, 0xd3, 0x8e, 0x0f, 0xf0, 0x53, 0x93, 0x2e, 0xc0, 0x23, 0x3c, 0x64, 0x10,
    0x53, 0x93, 0x0e, 0xc0, 0x23, 0x30, 0x64, 0x12, 0x73, 0x23, 0x10, 0x00, 0x23, 0x34, 0x64, 0x12,
    0x73, 0x10, 0x10, 0x00, 0x37, 0x03, 0x00, 0x80, 0x1b, 0x03, 0xf3, 0xff, 0x53, 0x71, 0x03, 0xd0,
    0x27, 0x38, 0x24, 0x12, 0x13, 0x03, 0xb0, 0xff, 0x53, 0x01, 0x03, 0xd2, 0x27, 0x3c, 0x24, 0x12,
    0x13, 0x03, 0xf0, 0xff, 0x53, 0x01, 0x13, 0xd2, 0x27, 0x30, 0x24, 0x14, 0x53, 0x71, 0x13, 0xd0,
    0x27, 0x34, 0x24, 0x14, 0x53, 0x71, 0x33, 0xd0, 0x27, 0x38, 0x24, 0x14, 0x53, 0x71, 0x23, 0xd2,
    0x27, 0x3c, 0x24, 0x14, 0x53, 0x71, 0x33, 0xd2, 0x27, 0x30, 0x24, 0x16, 0x73, 0x23, 0x10, 0x00,
    0x23, 0x34, 0x64, 0x16, 0x73, 0x10, 0x10, 0x00, 0x53, 0x03, 0x02, 0xe0, 0x23, 0x38, 0x64, 0x16,
    0x37, 0x03, 0x80, 0x3f, 0x53, 0x01, 0x03, 0xf0, 0x27, 0x3c, 0x24, 0x16, 0x37, 0x93, 0x44, 0x00,
    0x13, 0x03, 0xd3, 0x8c, 0x13, 0x13, 0xe3, 0x00, 0x13, 0x03, 0x53, 0x45, 0x13, 0x13, 0xc3, 0x00,
    0x13, 0x03, 0x73, 0x66, 0x13, 0x13, 0xc3, 0x00, 0x13, 0x03, 0x83, 0x78, 0x53, 0x01, 0x03, 0xf2,
    0xd3, 0x03, 0x01, 0xe2, 0x23, 0x30, 0x74, 0x18, 0xd3, 0x03, 0x01, 0xe0, 0x23, 0x34, 0x74, 0x18,
    0x37, 0x03, 0x80, 0x3f, 0x53, 0x01, 0x03, 0xf2, 0xd3, 0x71, 0x21, 0x00, 0x27, 0x38, 0x34, 0x18,
    0xd3, 0x13, 0x01, 0xe0, 0x23, 0x3c, 0x74, 0x18, 0x73, 0x23, 0x10, 0x00, 0x23, 0x30, 0x64, 0x1a,
    0x73, 0x10, 0x10, 0x00, 0xd3, 0x01, 0x21, 0x20, 0x27, 0x34, 0x34, 0x1a, 0xb7, 0x0f, 0x80, 0x3f,
    0x53, 0x81, 0x0f, 0xf0, 0xb7, 0x0f, 0x80, 0x30, 0xd3, 0x81, 0x0f, 0xf0, 0xd3, 0x72, 0x31, 0x00,
    0x27, 0x38, 0x54, 0x1a, 0x73, 0x23, 0x10, 0x00, 0x23, 0x3c, 0x64, 0x1a, 0x73, 0x10, 0x10, 0x00,
    0x73, 0xd0, 0x21, 0x00, 0xd3, 0x72, 0x31, 0x00, 0x27, 0x30, 0x54, 0x1c, 0x73, 0x23, 0x20, 0x00,
    0x23, 0x34, 0x64, 0x1c, 0x73, 0x23, 0x30, 0x00, 0x23, 0x38, 0x64, 0x1c, 0xd3, 0x12, 0x31, 0x00,
    0x27, 0x3c, 0x54, 0x1c, 0x73, 0x50, 0x21, 0x00, 0xd3, 0x72, 0x31, 0x08, 0x27, 0x30, 0x54, 0x1e,
    0x73, 0x10, 0x30, 0x00, 0xb7, 0x0f, 0x80, 0x7f, 0x93, 0x8f, 0xff, 0xff, 0x53, 0x81, 0x0f, 0xf0,
    0xd3, 0x72, 0x21, 0x00, 0x27, 0x34, 0x54, 0x1e, 0x73, 0x23, 0x10, 0x00, 0x23, 0x38, 0x64, 0x1e,
    0x73, 0x10, 0x10, 0x00, 0xb7, 0x0f, 0x80, 0x3f, 0xd3, 0x81, 0x0f, 0xf0, 0x53, 0x03, 0x00, 0xf0,
    0xd3, 0xf2, 0x61, 0x18, 0x27, 0x3c, 0x54, 0x1e, 0x73, 0x23, 0x10, 0x00, 0x23, 0x30, 0x64, 0x20,
    0x73, 0x10, 0x10, 0x00, 0xd3, 0x72, 0x63, 0x18, 0x27, 0x34, 0x54, 0x20, 0x73, 0x23, 0x10, 0x00,
    0x23, 0x38, 0x64, 0x20, 0x73, 0x10, 0x10, 0x00, 0x93, 0x0f, 0x10, 0x00, 0x53, 0x81, 0x0f, 0xf0,
    0xb7, 0x0f, 0x00, 0x3f, 0xd3, 0x81, 0x0f, 0xf0, 0xd3, 0x72, 0x31, 0x10, 0x27, 0x3c, 0x54, 0x20,
    0x73, 0x23, 0x10, 0x00, 0x23, 0x30, 0x64, 0x22, 0x73, 0x10, 0x10, 0x00, 0xd3, 0x32, 0x31, 0x10,
    0x27, 0x34, 0x54, 0x22, 0x73, 0x10, 0x10, 0x00, 0xb7, 0x0f, 0x80, 0x7f, 0x93, 0x8f, 0x1f, 0x00,
    0x53, 0x81, 0x0f, 0xf0, 0xb7, 0x0f, 0x80, 0x3f, 0xd3, 0x81, 0x0f, 0xf0, 0xd3, 0x02, 0x31, 0x28,
    0x27, 0x38, 0x54, 0x22, 0x73, 0x23, 0x10, 0x00, 0x23, 0x3c, 0x64, 0x22, 0x73, 0x10, 0x10, 0x00,
    0xb7, 0x0f, 0xc0, 0x7f, 0x53, 0x81, 0x0f, 0xf0, 0x53, 0x23, 0x21, 0xa0, 0x23, 0x30, 0x64, 0x24,
    0x73, 0x23, 0x10, 0x00, 0x23, 0x34, 0x64, 0x24, 0x73, 0x10, 0x10, 0x00, 0x53, 0x13, 0x31, 0xa0,
    0x23, 0x38, 0x64, 0x24, 0x73, 0x23, 0x10, 0x00, 0x23, 0x3c, 0x64, 0x24, 0x73, 0x10, 0x10, 0x00,
    0xd3, 0x02, 0x31, 0x28, 0x27, 0x38, 0x54, 0x26, 0x93, 0x0f, 0x10, 0x00, 0x93, 0x9f, 0xff, 0x01,
    0x53, 0x81, 0x0f, 0xf0, 0x53, 0x03, 0x00, 0xf0, 0xd3, 0x02, 0x23, 0x28, 0x27, 0x30, 0x54, 0x26,
    0xd3, 0x12, 0x61, 0x28, 0x27, 0x34, 0x54, 0x26, 0x93, 0x0f, 0xf0, 0x7f, 0x93, 0x9f, 0x3f, 0x03,
    0x53, 0x80, 0x0f, 0xf2, 0xb7, 0x1f, 0x00, 0x01, 0x93, 0x9f, 0x6f, 0x02, 0xd3, 0x80, 0x0f, 0xf2,
    0x53, 0x71, 0x10, 0x02, 0x27, 0x3c, 0x24, 0x26, 0x53, 0x71, 0x10, 0x12, 0x27, 0x30, 0x24, 0x28,
    0x93, 0x0f, 0xf0, 0x3f, 0x93, 0x9f, 0x4f, 0x03, 0x53, 0x81, 0x0f, 0xf2, 0xb7, 0x1f, 0x80, 0x00,
    0x93, 0x9f, 0x7f, 0x02, 0xd3, 0x81, 0x0f, 0xf2, 0x53, 0x72, 0x31, 0x1a, 0x27, 0x34, 0x44, 0x28,
    0x93, 0x0f, 0x10, 0x00, 0x93, 0x9f, 0xef, 0x03, 0xd3, 0x82, 0x0f, 0xf2, 0xd3, 0xf2, 0x02, 0x5a,
    0x27, 0x38, 0x54, 0x28, 0xc3, 0x72, 0x10, 0x02, 0x27, 0x3c, 0x54, 0x28, 0xd3, 0x72, 0x12, 0x40,
    0x27, 0x30, 0x54, 0x2a, 0xb7, 0x0f, 0xc0, 0x3f, 0xd3, 0x83, 0x0f, 0xf0, 0x53, 0x83, 0x03, 0x42,
    0x27, 0x34, 0x64, 0x2a, 0x53, 0x83, 0x00, 0xc2, 0x23, 0x38, 0x64, 0x2a, 0x53, 0xb3, 0x20, 0xc2,
    0x23, 0x3c, 0x64, 0x2a, 0x53, 0x13, 0x10, 0xa2, 0x23, 0x30, 0x64, 0x2c, 0x53, 0x83, 0x00, 0xa2,
    0x23, 0x34, 0x64, 0x2c, 0x53, 0x13, 0x00, 0xe2, 0x23, 0x38, 0x64, 0x2c, 0xd3, 0x02, 0x10, 0x2a,
    0x27, 0x3c, 0x54, 0x2c, 0xd3, 0x12, 0x10, 0x2a, 0x27, 0x30, 0x54, 0x2e, 0x13, 0x03, 0xf0, 0x7f,
    0x13, 0x13, 0x33, 0x03, 0x23, 0xb0, 0x64, 0x00, 0x07, 0xb1, 0x04, 0x00, 0x27, 0x34, 0x24, 0x2e,
    0x07, 0xa1, 0x44, 0x00, 0x27, 0x38, 0x24, 0x2e, 0x07, 0xa1, 0x04, 0x00, 0x27, 0x3c, 0x24, 0x2e,
    0xb7, 0x13, 0x11, 0x01, 0x93, 0x83, 0x13, 0x11, 0x93, 0x93, 0xc3, 0x00, 0x93, 0x83, 0x13, 0x11,
    0x93, 0x93, 0xc3, 0x00, 0x93, 0x83, 0x13, 0x11, 0x93, 0x93, 0xc3, 0x00, 0x93, 0x83, 0x13, 0x11,
    0x23, 0xb4, 0x74, 0x00, 0x27, 0xa4, 0x74, 0x00, 0x03, 0xb3, 0x84, 0x00, 0x23, 0x30, 0x64, 0x30,
    0x27, 0xb8, 0x04, 0x00, 0x03, 0xb3, 0x04, 0x01, 0x23, 0x34, 0x64, 0x30, 0x73, 0x23, 0x00, 0x30,
    0x23, 0x38, 0x64, 0x30, 0x73, 0x00, 0x50, 0x10,
};

/// The words of `asm/fpunit.s`, one instruction each, in the order of the file. `s0` is the data
/// address and `ft0` and `ft1` hold the operands.
const fp_word = struct {
    const flw = 0;
    const fsw = 1;
    const fld = 2;
    const fsd = 3;
    const fadd_s_dynamic = 4;
    const fclass_s = 5;
    const fclass_d = 6;
    const read_fflags = 7;
    const read_frm = 8;
    const read_fcsr = 9;
    const write_fcsr = 10;
    const write_frm = 11;
    const write_fflags = 12;
    const fmv_x_d = 13;
    const feq_s = 14;
    const flw_misaligned = 15;
    const fsd_misaligned = 16;
    const fadd_s_rtz = 17;
    const fmv_d_x = 18;
    const read_fcsr_only = 19;
    const fsgnj_d = 20;
};

const fp_words = [_]u32{
    0x00042087, 0x00142027, 0x00043087, 0x00143027, 0x00107153, 0xe00092d3, 0xe20092d3, 0x00102373,
    0x00202373, 0x00302373, 0x00329073, 0x00229073, 0x00129073, 0xe2008353, 0xa0102353, 0x00242087,
    0x00143227, 0x00101153, 0xf20280d3, 0x00302373, 0x22100153,
};

fn fpRig(rig: *Rig) *Hart {
    rig.init();
    loadWords(rig, &fp_words);
    rig.hart.set(8, data);
    rig.hart.mtvec = platform.ram_base + 0x800;
    return &rig.hart;
}

const fs_initial: u64 = 1 << 13;
const fs_clean: u64 = 2 << 13;

test "the float program gives each operation the value the specification gives" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    const results = base + 0x1000;
    load(&rig, &fpset);
    const wfi_at = base + fpset.len - 4;

    // FS starts clear, and the program sets it itself.
    try testing.expectEqual(@as(u64, 0), hart.mstatus & Hart.status.fs);
    var steps: usize = 0;
    while (hart.pc != wfi_at) : (steps += 1) {
        try testing.expectEqual(@as(Stepped, .ran), step(hart));
        try std.testing.expect(steps < 2000);
    }

    // Each entry is a result number and the value it holds. A single in a float register has
    // ones in its upper half, so every single result starts with 0xffffffff.
    const expected = [_]struct { index: u64, want: u64 }{
        // 1.5 and 2.5: the sum, the difference, the product, 2.5 / 1.5 rounded to a single
        // (the quotient 1.6666... is 0x3fd55555 plus a third of a unit, which rounds down), the
        // root of four, and the four fused forms with 1.5 as the addend: 5.25, 2.25, -2.25, -5.25.
        .{ .index = 0, .want = 0xffff_ffff_4080_0000 },
        .{ .index = 1, .want = 0xffff_ffff_bf80_0000 },
        .{ .index = 2, .want = 0xffff_ffff_4070_0000 },
        .{ .index = 3, .want = 0xffff_ffff_3fd5_5555 },
        .{ .index = 4, .want = 0xffff_ffff_4000_0000 },
        .{ .index = 5, .want = 0xffff_ffff_40a8_0000 },
        .{ .index = 6, .want = 0xffff_ffff_4010_0000 },
        .{ .index = 7, .want = 0xffff_ffff_c010_0000 },
        .{ .index = 8, .want = 0xffff_ffff_c0a8_0000 },
        // The minimum and maximum, then the three sign injections and the absolute value.
        .{ .index = 9, .want = 0xffff_ffff_3fc0_0000 },
        .{ .index = 10, .want = 0xffff_ffff_4020_0000 },
        .{ .index = 11, .want = 0xffff_ffff_c020_0000 },
        .{ .index = 12, .want = 0xffff_ffff_3fc0_0000 },
        .{ .index = 13, .want = 0xffff_ffff_4020_0000 },
        .{ .index = 14, .want = 0xffff_ffff_bfc0_0000 },
        // feq, flt, fle and flt again.
        .{ .index = 15, .want = 1 },
        .{ .index = 16, .want = 1 },
        .{ .index = 17, .want = 0 },
        .{ .index = 18, .want = 0 },
        // fclass of 1.5, minus zero, minus infinity, a signaling NaN, a quiet NaN and the
        // smallest subnormal: bits 6, 3, 0, 8, 9 and 5.
        .{ .index = 19, .want = 1 << 6 },
        .{ .index = 20, .want = 1 << 3 },
        .{ .index = 21, .want = 1 << 0 },
        .{ .index = 22, .want = 1 << 8 },
        .{ .index = 23, .want = 1 << 9 },
        .{ .index = 24, .want = 1 << 5 },
        // minus 2.5 to a word by toward zero, to nearest even, down, up and to nearest away. A
        // tie goes to the even number, so -2, then -2 and -3 and -2 and -3.
        .{ .index = 25, .want = 0xffff_ffff_ffff_fffe },
        .{ .index = 26, .want = 0xffff_ffff_ffff_fffe },
        .{ .index = 27, .want = 0xffff_ffff_ffff_fffd },
        .{ .index = 28, .want = 0xffff_ffff_ffff_fffe },
        .{ .index = 29, .want = 0xffff_ffff_ffff_fffd },
        // A negative number as an unsigned word gives zero. Two to the seventy saturates each of
        // the four integer forms, and a word result is sign extended even when it is unsigned.
        // Minus infinity saturates low.
        .{ .index = 30, .want = 0 },
        .{ .index = 31, .want = 0x7fff_ffff_ffff_ffff },
        .{ .index = 32, .want = 0xffff_ffff_ffff_ffff },
        .{ .index = 33, .want = 0x0000_0000_7fff_ffff },
        .{ .index = 34, .want = 0xffff_ffff_ffff_ffff },
        .{ .index = 35, .want = 0x8000_0000_0000_0000 },
        .{ .index = 36, .want = 0xffff_ffff_8000_0000 },
        // The flags so far: inexact from the quotient and the ties, invalid from the saturations.
        .{ .index = 37, .want = 0x11 },
        // 2^31 - 1 as a single rounds up to 2^31. Minus five and 2^32 - 1 as doubles are exact in
        // a double, which is wider than both. 2^32 - 1 and 2^64 - 1 as singles round up to 2^32
        // and 2^64, minus one and 2^64 - 1 as doubles are minus one and 2^64.
        .{ .index = 38, .want = 0xffff_ffff_4f00_0000 },
        .{ .index = 39, .want = 0xc014_0000_0000_0000 },
        .{ .index = 40, .want = 0x41ef_ffff_ffe0_0000 },
        .{ .index = 41, .want = 0xffff_ffff_4f80_0000 },
        .{ .index = 42, .want = 0xffff_ffff_5f80_0000 },
        .{ .index = 43, .want = 0xbff0_0000_0000_0000 },
        .{ .index = 44, .want = 0x43f0_0000_0000_0000 },
        .{ .index = 45, .want = 0x01 },
        // fmv.x.w sign extends the low half. fmv.w.x boxes. fmv.x.d, and fmv.x.w of a register
        // that holds no box, move the bits.
        .{ .index = 46, .want = 0xffff_ffff_c020_0000 },
        .{ .index = 47, .want = 0xffff_ffff_3f80_0000 },
        .{ .index = 48, .want = 0x1122_3344_5566_7788 },
        .{ .index = 49, .want = 0x0000_0000_5566_7788 },
        // A single with no box is a quiet NaN to an arithmetic operation, to fclass and to a sign
        // injection, and reading it raises no flag.
        .{ .index = 50, .want = 0xffff_ffff_7fc0_0000 },
        .{ .index = 51, .want = 1 << 9 },
        .{ .index = 52, .want = 0 },
        .{ .index = 53, .want = 0xffff_ffff_7fc0_0000 },
        // One plus 2^-30 rounds to one by default and sets inexact. With frm up it is the next
        // single, and frm and fcsr read back. An explicit toward zero beats frm.
        .{ .index = 54, .want = 0xffff_ffff_3f80_0000 },
        .{ .index = 55, .want = 0x01 },
        .{ .index = 56, .want = 0xffff_ffff_3f80_0001 },
        .{ .index = 57, .want = 3 },
        .{ .index = 58, .want = (3 << 5) | 1 },
        .{ .index = 59, .want = 0xffff_ffff_3f80_0000 },
        // One minus 2^-30 with frm down is the single below one.
        .{ .index = 60, .want = 0xffff_ffff_3f7f_ffff },
        // The largest single twice is infinity with overflow and inexact. One over zero is
        // infinity with divide by zero. Zero over zero is the canonical NaN with invalid.
        .{ .index = 61, .want = 0xffff_ffff_7f80_0000 },
        .{ .index = 62, .want = 0x05 },
        .{ .index = 63, .want = 0xffff_ffff_7f80_0000 },
        .{ .index = 64, .want = 0x08 },
        .{ .index = 65, .want = 0xffff_ffff_7fc0_0000 },
        .{ .index = 66, .want = 0x10 },
        // The smallest subnormal times a half is a tie that goes to zero, with underflow and
        // inexact. Rounded up it is the smallest subnormal again.
        .{ .index = 67, .want = 0xffff_ffff_0000_0000 },
        .{ .index = 68, .want = 0x03 },
        .{ .index = 69, .want = 0xffff_ffff_0000_0001 },
        // A signaling NaN beside one loses to the number and raises invalid.
        .{ .index = 70, .want = 0xffff_ffff_3f80_0000 },
        .{ .index = 71, .want = 0x10 },
        // A quiet NaN is equal to nothing and raises nothing for feq, and flt raises invalid.
        .{ .index = 72, .want = 0 },
        .{ .index = 73, .want = 0 },
        .{ .index = 74, .want = 0 },
        .{ .index = 75, .want = 0x10 },
        // The minimum of the two zeros is minus zero, the maximum is plus zero.
        .{ .index = 76, .want = 0xffff_ffff_8000_0000 },
        .{ .index = 77, .want = 0xffff_ffff_0000_0000 },
        .{ .index = 78, .want = 0xffff_ffff_3f80_0000 },
        // Doubles: 4, 3.75, a third, the root of two, 5.25, a third as a single, 1.5 widened.
        .{ .index = 79, .want = 0x4010_0000_0000_0000 },
        .{ .index = 80, .want = 0x400e_0000_0000_0000 },
        .{ .index = 81, .want = 0x3fd5_5555_5555_5555 },
        .{ .index = 82, .want = 0x3ff6_a09e_667f_3bcd },
        .{ .index = 83, .want = 0x4015_0000_0000_0000 },
        .{ .index = 84, .want = 0xffff_ffff_3eaa_aaab },
        .{ .index = 85, .want = 0x3ff8_0000_0000_0000 },
        // 2.5 to nearest even is 2 and rounded up is 3. Then flt, fle, fclass, min and max.
        .{ .index = 86, .want = 2 },
        .{ .index = 87, .want = 3 },
        .{ .index = 88, .want = 1 },
        .{ .index = 89, .want = 0 },
        .{ .index = 90, .want = 1 << 6 },
        .{ .index = 91, .want = 0x3ff8_0000_0000_0000 },
        .{ .index = 92, .want = 0x4004_0000_0000_0000 },
        // fld reads eight bytes. flw of the upper word and of the lower word of 1.5 as a double.
        // fsw writes four bytes and leaves the other four. fsd writes eight.
        .{ .index = 93, .want = 0x3ff8_0000_0000_0000 },
        .{ .index = 94, .want = 0xffff_ffff_3ff8_0000 },
        .{ .index = 95, .want = 0xffff_ffff_0000_0000 },
        .{ .index = 96, .want = 0x1111_1111_3fc0_0000 },
        .{ .index = 97, .want = 0x3ff8_0000_0000_0000 },
    };
    for (expected) |entry| {
        testing.expectEqual(entry.want, result(&rig, results, entry.index)) catch |err| {
            std.debug.print("result {d}\n", .{entry.index});
            return err;
        };
    }

    // The last result is mstatus: FS is dirty, and SD at the top says so.
    const status = result(&rig, results, 98);
    try testing.expectEqual(Hart.status.fs_dirty, status & Hart.status.fs);
    try testing.expectEqual(Hart.status.sd, status & Hart.status.sd);
}

test "every float instruction is illegal while FS is clear, and a CSR access to fcsr is too" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);

    for (0..fp_words.len) |index| {
        // A word that faults for another reason, and one that is a CSR write, would also stop.
        hart.mstatus = 0;
        try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, index));
        try testing.expectEqual(@as(u64, fp_words[index]), hart.mtval);
        try testing.expectEqual(@as(u64, platform.ram_base + 4 * index), hart.mepc);
    }
    try testing.expectEqual(@as(u64, 0), hart.instret);
    try testing.expectEqual(@as(u8, 0), hart.fcsr);
    try testing.expectEqual(@as(u64, 0), rig.bus.read(data, .double));
}

test "a float register write leaves FS dirty from initial and from clean, and a read leaves it alone" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);

    for ([_]u64{ fs_initial, fs_clean }) |before| {
        hart.mstatus = before;
        hart.f[0] = float.box(0x3f80_0000);
        // fsw only reads a float register, and fclass.s only writes an integer one.
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fsw));
        try testing.expectEqual(before, hart.mstatus & Hart.status.fs);
        hart.f[1] = float.box(0x3f80_0000);
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fclass_s));
        try testing.expectEqual(before, hart.mstatus & Hart.status.fs);
        try testing.expectEqual(@as(u64, 0), hart.mstatus & Hart.status.sd);

        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.flw));
        try testing.expectEqual(Hart.status.fs_dirty, hart.mstatus & Hart.status.fs);
        try testing.expectEqual(Hart.status.sd, (try hart.csrRead(csr.number.mstatus)) & Hart.status.sd);
        // The supervisor sees the same summary.
        try testing.expectEqual(Hart.status.sd, (try hart.csrRead(csr.number.sstatus)) & Hart.status.sd);
    }
}

test "a write to fcsr, frm or fflags leaves FS dirty and a read does not" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.set(5, 0xff);

    hart.mstatus = fs_clean;
    for ([_]usize{ fp_word.read_fflags, fp_word.read_frm, fp_word.read_fcsr, fp_word.read_fcsr_only }) |index| {
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, index));
        try testing.expectEqual(fs_clean, hart.mstatus & Hart.status.fs);
    }
    for ([_]usize{ fp_word.write_fcsr, fp_word.write_frm, fp_word.write_fflags }) |index| {
        hart.mstatus = fs_clean;
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, index));
        try testing.expectEqual(Hart.status.fs_dirty, hart.mstatus & Hart.status.fs);
    }
}

test "fflags and frm are the low five and the next three bits of fcsr" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.mstatus = fs_initial;

    // csrw fcsr, 0xff takes eight bits, and each view reads its own part.
    hart.set(5, 0xffff_ffff);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.write_fcsr));
    try testing.expectEqual(@as(u8, 0xff), hart.fcsr);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.read_fflags));
    try testing.expectEqual(@as(u64, 0x1f), hart.get(6));
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.read_frm));
    try testing.expectEqual(@as(u64, 7), hart.get(6));
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.read_fcsr));
    try testing.expectEqual(@as(u64, 0xff), hart.get(6));

    // A write to frm leaves the flags, and a write to fflags leaves the mode.
    hart.set(5, 0xfffe_f012);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.write_frm));
    try testing.expectEqual(@as(u8, 0x1f | (2 << 5)), hart.fcsr);
    hart.set(5, 0xffff_ffe1);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.write_fflags));
    try testing.expectEqual(@as(u8, 1 | (2 << 5)), hart.fcsr);
}

test "a single in a register is boxed when loaded and a read of one that is not boxed gives the canonical NaN" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.mstatus = fs_initial;
    rig.bus.write(data, .double, 0x1234_5678_3f80_0000);

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.flw));
    try testing.expectEqual(@as(u64, 0xffff_ffff_3f80_0000), hart.f[1]);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fclass_s));
    try testing.expectEqual(@as(u64, 1 << 6), hart.get(5));

    // The same bits with the upper half one short of all ones are not a single.
    hart.f[1] = 0xffff_fffe_3f80_0000;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fclass_s));
    try testing.expectEqual(@as(u64, 1 << 9), hart.get(5));
    // fclass.d does not look at the box and reads the register as a double, here a negative NaN.
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fclass_d));
    try testing.expectEqual(@as(u64, 1 << 9), hart.get(5));
}

test "fclass names each of the ten classes for a single and for a double" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.mstatus = fs_initial;

    const single_cases = [_]u32{
        0xff80_0000, 0xbf80_0000, 0x8000_0001, 0x8000_0000, 0x0000_0000,
        0x0000_0001, 0x3f80_0000, 0x7f80_0000, 0x7f80_0001, 0x7fc0_0000,
    };
    const double_cases = [_]u64{
        0xfff0_0000_0000_0000, 0xbff0_0000_0000_0000, 0x8000_0000_0000_0001, 0x8000_0000_0000_0000,
        0x0000_0000_0000_0000, 0x0000_0000_0000_0001, 0x3ff0_0000_0000_0000, 0x7ff0_0000_0000_0000,
        0x7ff0_0000_0000_0001, 0x7ff8_0000_0000_0000,
    };
    for (single_cases, double_cases, 0..) |single, double, bit| {
        hart.f[1] = float.box(single);
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fclass_s));
        try testing.expectEqual(@as(u64, 1) << @intCast(bit), hart.get(5));
        hart.f[1] = double;
        try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fclass_d));
        try testing.expectEqual(@as(u64, 1) << @intCast(bit), hart.get(5));
    }
}

test "the dynamic rounding mode reads frm and a mode that does not exist is illegal" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.mstatus = fs_initial;
    hart.f[0] = float.box(0x3f80_0000);
    // 2^-30 in ft1, which is below half a unit of one.
    hart.f[1] = float.box(0x3080_0000);

    // frm of 3 rounds up, so the sum is the single above one.
    hart.fcsr = 3 << 5;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fadd_s_dynamic));
    try testing.expectEqual(@as(u64, 0xffff_ffff_3f80_0001), hart.f[2]);

    // frm of 5, 6 and 7 do not name a mode. The word traps and the result stays.
    for ([_]u8{ 5, 6, 7 }) |mode| {
        hart.fcsr = mode << 5;
        hart.f[2] = 0;
        try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, fp_word.fadd_s_dynamic));
        try testing.expectEqual(@as(u64, fp_words[fp_word.fadd_s_dynamic]), hart.mtval);
        try testing.expectEqual(@as(u64, 0), hart.f[2]);
    }

    // A named mode does not read frm, so it works with a bad one.
    hart.fcsr = 7 << 5;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fadd_s_rtz));
    try testing.expectEqual(@as(u64, 0xffff_ffff_3f80_0000), hart.f[2]);
}

test "a rounding mode field of 5 or 6 does not decode and traps as illegal" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.mstatus = fs_initial;
    // fadd.s with the rm field of 0x00107153 changed to 5 and to 6.
    const words = [_]u32{ 0x0010_5153, 0x0010_6153 };
    loadWords(&rig, &words);
    for (words, 0..) |word, index| {
        try testing.expectEqual(Stepped{ .trapped = .illegal_instruction }, stepOne(&rig, index));
        try testing.expectEqual(@as(u64, word), hart.mtval);
    }
}

test "a float load and store trap when misaligned as the integer ones do, and leave the register" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.mstatus = fs_initial;
    hart.f[1] = 0x1111;

    try testing.expectEqual(Stepped{ .trapped = .load_address_misaligned }, stepOne(&rig, fp_word.flw_misaligned));
    try testing.expectEqual(@as(u64, data + 2), hart.mtval);
    try testing.expectEqual(@as(u64, 0x1111), hart.f[1]);
    try testing.expectEqual(Stepped{ .trapped = .store_address_misaligned }, stepOne(&rig, fp_word.fsd_misaligned));
    try testing.expectEqual(@as(u64, data + 4), hart.mtval);
    try testing.expectEqual(@as(u64, 0), rig.bus.read(data, .double));
    // FS did not change either, because the trap came before the write.
    try testing.expectEqual(fs_initial, hart.mstatus & Hart.status.fs);
}

test "fsgnj.d, fmv.d.x and a flag that an operation raises each leave FS dirty" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);

    hart.mstatus = fs_initial;
    hart.set(5, 0x8000_0000_0000_0000);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fmv_d_x));
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_0000), hart.f[1]);
    try testing.expectEqual(Hart.status.fs_dirty, hart.mstatus & Hart.status.fs);

    hart.mstatus = fs_clean;
    hart.f[0] = 0x3ff0_0000_0000_0000;
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fsgnj_d));
    try testing.expectEqual(@as(u64, 0xbff0_0000_0000_0000), hart.f[2]);
    try testing.expectEqual(@as(u8, 0), hart.fcsr);
    try testing.expectEqual(Hart.status.fs_dirty, hart.mstatus & Hart.status.fs);

    // feq.s of a signaling NaN writes no float register and still raises invalid in fcsr.
    hart.mstatus = fs_clean;
    hart.f[0] = float.box(0x7f80_0001);
    hart.f[1] = float.box(0x3f80_0000);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.feq_s));
    try testing.expectEqual(@as(u8, float.flag.invalid), hart.fcsr);
    try testing.expectEqual(Hart.status.fs_dirty, hart.mstatus & Hart.status.fs);
}

test "run executes every float operation the decoder names and writes the file the decoder names" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const x_mark: u64 = 0x5a5a_5a5a_5a5a_5a5a;
    const f_mark: u64 = 0xa5a5_a5a5_a5a5_a5a5;

    var count: usize = 0;
    inline for (std.enums.values(decode.Op)) |op| {
        const name = @tagName(op);
        const float_op = comptime name[0] == 'f' and !std.mem.startsWith(u8, name, "fence");
        if (float_op) {
            // The sources are registers one to three. Register one holds an address that a load
            // or a store may use, and every float register holds a double of one.
            const d: decode.Decoded = .{ .op = op, .len = 4, .rd = 5, .rs1 = 1, .rs2 = 2, .rs3 = 3, .rm = 7 };
            hart.mstatus = fs_initial;
            hart.fcsr = 0;
            hart.pc = platform.ram_base;
            hart.f = @splat(0x3ff0_0000_0000_0000);
            hart.f[5] = f_mark;
            hart.x[1] = data;
            hart.x[5] = x_mark;
            _ = try run(hart, .{ .decoded = d, .word = 0 });

            // An operation that writes a register of one file leaves the other file alone.
            const files = decode.files(op);
            switch (files.rd) {
                .float => try testing.expectEqual(x_mark, hart.x[5]),
                .integer => try testing.expectEqual(f_mark, hart.f[5]),
            }
            count += 1;
        }
    }
    // Twenty eight single operations, thirty double ones and the four loads and stores.
    try testing.expectEqual(@as(usize, 62), count);
}

test "a float operation that is not illegal retires and costs by its class" {
    var rig: Rig = .{};
    const hart = fpRig(&rig);
    hart.mstatus = fs_initial;

    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.flw));
    try testing.expectEqual(@as(u64, Clock.cycles.memory), hart.cycles);
    try testing.expectEqual(@as(Stepped, .ran), stepOne(&rig, fp_word.fadd_s_rtz));
    try testing.expectEqual(@as(u64, Clock.cycles.memory + Clock.cycles.simple), hart.cycles);
    try testing.expectEqual(@as(u64, 2), hart.instret);
}
