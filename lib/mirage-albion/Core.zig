//! The processor of the Albion enclave: RV32IMC with Zba, Zbb, Zicsr and Zifencei, in machine and user mode.
//!
//! The bus of `step` has `fetch(address) ?u16`, `load(address, len) ?u32` and
//! `store(address, len, value) bool`. Null or false is an access fault.

const std = @import("std");
const Pmp = @import("Pmp.zig");

const Core = @This();

pc: u32,
x: [32]u32 = @splat(0),
mstatus_mie: bool = false,
mstatus_mpie: bool = false,
/// The mode of the processor, and the one that `mret` goes back to.
machine: bool = true,
previous_machine: bool = true,
/// A load or a store of machine mode has the rights of the previous mode.
mprv: bool = false,
/// `wfi` is illegal in user mode.
tw: bool = false,
mie: u32 = 0,
mtvec: u32 = 0,
mscratch: u32 = 0,
mepc: u32 = 0,
mcause: u32 = 0,
mtval: u32 = 0,
impid: u32,
instret: u64 = 0,
cycle: u64 = 0,
waiting: bool = false,
/// The pending interrupts, as `mip` shows them.
mip: u32 = 0,
/// The tier has user mode.
user: bool,
pmp: Pmp,

pub const Cause = enum(u32) {
    fetch_fault = 1,
    illegal = 2,
    breakpoint = 3,
    load_misaligned = 4,
    load_fault = 5,
    store_misaligned = 6,
    store_fault = 7,
    user_call = 8,
    ecall = 11,
    external = 0x8000_000B,
};

const meie: u32 = 1 << 11;
const mie_mask: u32 = meie | 1 << 7 | 1 << 3;

pub const Profile = struct { impid: u32, user: bool, pmp_entries: u5 };

pub fn init(entry: u32, profile: Profile) Core {
    return .{ .pc = entry, .impid = profile.impid, .user = profile.user, .pmp = .{ .count = profile.pmp_entries } };
}

/// Runs one instruction. `external` is the line of the interrupt. Returns false
/// when the processor waits in `wfi`.
pub fn step(self: *Core, bus: anytype, external: bool) bool {
    self.cycle +%= 1;
    self.mip = if (external) meie else 0;
    if (self.waiting) {
        if (!external or self.mie & meie == 0) return false;
        self.waiting = false;
    }
    if (external and self.mie & meie != 0 and (self.mstatus_mie or !self.machine)) {
        self.trap(.external, 0);
        return true;
    }
    const low = self.fetch(bus, self.pc) orelse {
        self.trap(.fetch_fault, self.pc);
        return true;
    };
    if (low & 3 != 3) {
        const full = expand(low) orelse {
            self.trap(.illegal, low);
            return true;
        };
        self.execute(bus, full, 2, low);
        return true;
    }
    const high = self.fetch(bus, self.pc +% 2) orelse {
        self.trap(.fetch_fault, self.pc +% 2);
        return true;
    };
    const word = @as(u32, high) << 16 | low;
    self.execute(bus, word, 4, word);
    return true;
}

fn fetch(self: *const Core, bus: anytype, address: u32) ?u16 {
    if (!self.pmp.allows(address, .execute, self.machine)) return null;
    return bus.fetch(address);
}

/// The mode that applies to a load or a store.
fn dataMachine(self: *const Core) bool {
    return if (self.mprv) self.previous_machine else self.machine;
}

fn trap(self: *Core, cause: Cause, value: u32) void {
    self.mepc = self.pc;
    self.mcause = @backingInt(cause);
    self.mtval = value;
    self.mstatus_mpie = self.mstatus_mie;
    self.mstatus_mie = false;
    self.previous_machine = self.machine;
    self.machine = true;
    self.pc = self.mtvec;
}

/// `raw` is the instruction as the memory has it, for `mtval`.
fn execute(self: *Core, bus: anytype, word: u32, len: u32, raw: u32) void {
    const opcode: u7 = @truncate(word);
    const rd: u5 = @truncate(word >> 7);
    const funct3: u3 = @truncate(word >> 12);
    const rs1: u5 = @truncate(word >> 15);
    const rs2: u5 = @truncate(word >> 20);
    const funct7: u7 = @truncate(word >> 25);
    const a = self.x[rs1];
    const b = self.x[rs2];
    const imm_i: u32 = @bitCast(@as(i32, @bitCast(word)) >> 20);
    var next = self.pc +% len;

    const value: ?u32 = switch (opcode) {
        0x37 => word & 0xffff_f000,
        0x17 => self.pc +% (word & 0xffff_f000),
        0x6f => blk: {
            next = self.pc +% jumpOffset(word);
            break :blk self.pc +% len;
        },
        0x67 => blk: {
            if (funct3 != 0) return self.trap(.illegal, raw);
            next = (a +% imm_i) & ~@as(u32, 1);
            break :blk self.pc +% len;
        },
        0x63 => blk: {
            const taken = switch (funct3) {
                0 => a == b,
                1 => a != b,
                4 => signed(a) < signed(b),
                5 => signed(a) >= signed(b),
                6 => a < b,
                7 => a >= b,
                else => return self.trap(.illegal, raw),
            };
            if (taken) next = self.pc +% branchOffset(word);
            break :blk null;
        },
        0x03 => blk: {
            const address = a +% imm_i;
            const size: u3 = switch (funct3) {
                0, 4 => 1,
                1, 5 => 2,
                2 => 4,
                else => return self.trap(.illegal, raw),
            };
            if (address % size != 0) return self.trap(.load_misaligned, address);
            if (!self.pmp.allows(address, .read, self.dataMachine())) return self.trap(.load_fault, address);
            const got = bus.load(address, size) orelse return self.trap(.load_fault, address);
            break :blk switch (funct3) {
                0 => @bitCast(@as(i32, @as(i8, @bitCast(@as(u8, @truncate(got)))))),
                1 => @bitCast(@as(i32, @as(i16, @bitCast(@as(u16, @truncate(got)))))),
                2 => got,
                4 => got & 0xff,
                else => got & 0xffff,
            };
        },
        0x23 => blk: {
            const offset: u32 = (imm_i & ~@as(u32, 0x1f)) | rd;
            const address = a +% offset;
            const size: u3 = switch (funct3) {
                0 => 1,
                1 => 2,
                2 => 4,
                else => return self.trap(.illegal, raw),
            };
            if (address % size != 0) return self.trap(.store_misaligned, address);
            if (!self.pmp.allows(address, .write, self.dataMachine())) return self.trap(.store_fault, address);
            if (!bus.store(address, size, b)) return self.trap(.store_fault, address);
            break :blk null;
        },
        0x13 => immediate(funct3, funct7, rs2, a, imm_i) orelse return self.trap(.illegal, raw),
        0x33 => register(funct3, funct7, rs2, a, b) orelse return self.trap(.illegal, raw),
        // The processor has no cache and one access at a time.
        0x0f => blk: {
            if (funct3 > 1) return self.trap(.illegal, raw);
            break :blk null;
        },
        0x73 => blk: {
            if (funct3 != 0) break :blk self.csr(word) orelse return self.trap(.illegal, raw);
            switch (word) {
                0x0000_0073 => return self.trap(if (self.machine) .ecall else .user_call, 0),
                0x0010_0073 => return self.trap(.breakpoint, self.pc),
                0x3020_0073 => {
                    if (!self.machine) return self.trap(.illegal, raw);
                    next = self.mepc;
                    self.mstatus_mie = self.mstatus_mpie;
                    self.mstatus_mpie = true;
                    self.machine = self.previous_machine;
                    self.mprv = self.mprv and self.previous_machine;
                    self.previous_machine = !self.user;
                },
                0x1050_0073 => {
                    if (self.tw and !self.machine) return self.trap(.illegal, raw);
                    self.waiting = true;
                },
                else => return self.trap(.illegal, raw),
            }
            break :blk null;
        },
        else => return self.trap(.illegal, raw),
    };

    if (value) |v| self.x[rd] = v;
    self.x[0] = 0;
    self.pc = next;
    self.instret += 1;
}

fn signed(value: u32) i32 {
    return @bitCast(value);
}

fn jumpOffset(word: u32) u32 {
    const high: u32 = @bitCast(@as(i32, @bitCast(word & 0x8000_0000)) >> 11);
    return high | (word & 0x000f_f000) | (word >> 9 & 0x800) | (word >> 20 & 0x7fe);
}

fn branchOffset(word: u32) u32 {
    const high: u32 = @bitCast(@as(i32, @bitCast(word & 0x8000_0000)) >> 19);
    return high | (word << 4 & 0x800) | (word >> 20 & 0x7e0) | (word >> 7 & 0x1e);
}

fn immediate(funct3: u3, funct7: u7, rs2: u5, a: u32, imm: u32) ?u32 {
    return switch (funct3) {
        0 => a +% imm,
        2 => @intFromBool(signed(a) < signed(imm)),
        3 => @intFromBool(a < imm),
        4 => a ^ imm,
        6 => a | imm,
        7 => a & imm,
        1 => switch (funct7) {
            0x00 => a << rs2,
            0x30 => switch (rs2) {
                0 => @clz(a),
                1 => @ctz(a),
                2 => @popCount(a),
                4 => @bitCast(@as(i32, @as(i8, @bitCast(@as(u8, @truncate(a)))))),
                5 => @bitCast(@as(i32, @as(i16, @bitCast(@as(u16, @truncate(a)))))),
                else => null,
            },
            else => null,
        },
        5 => switch (funct7) {
            0x00 => a >> rs2,
            0x20 => @bitCast(signed(a) >> rs2),
            0x30 => std.math.rotr(u32, a, @as(u32, rs2)),
            0x14 => if (rs2 == 7) orBytes(a) else null,
            0x34 => if (rs2 == 24) @byteSwap(a) else null,
            else => null,
        },
    };
}

fn orBytes(a: u32) u32 {
    var out: u32 = 0;
    inline for (0..4) |i| {
        const mask = @as(u32, 0xff) << (8 * i);
        if (a & mask != 0) out |= mask;
    }
    return out;
}

fn register(funct3: u3, funct7: u7, rs2: u5, a: u32, b: u32) ?u32 {
    const shift: u5 = @truncate(b);
    return switch (funct7) {
        0x00 => switch (funct3) {
            0 => a +% b,
            1 => a << shift,
            2 => @intFromBool(signed(a) < signed(b)),
            3 => @intFromBool(a < b),
            4 => a ^ b,
            5 => a >> shift,
            6 => a | b,
            7 => a & b,
        },
        0x20 => switch (funct3) {
            0 => a -% b,
            4 => ~(a ^ b),
            5 => @bitCast(signed(a) >> shift),
            6 => a | ~b,
            7 => a & ~b,
            else => null,
        },
        0x01 => multiply(funct3, a, b),
        0x10 => switch (funct3) {
            2 => (a << 1) +% b,
            4 => (a << 2) +% b,
            6 => (a << 3) +% b,
            else => null,
        },
        0x05 => switch (funct3) {
            4 => @bitCast(@min(signed(a), signed(b))),
            5 => @min(a, b),
            6 => @bitCast(@max(signed(a), signed(b))),
            7 => @max(a, b),
            else => null,
        },
        0x30 => switch (funct3) {
            1 => std.math.rotl(u32, a, @as(u32, shift)),
            5 => std.math.rotr(u32, a, @as(u32, shift)),
            else => null,
        },
        0x04 => if (funct3 == 4 and rs2 == 0) a & 0xffff else null,
        else => null,
    };
}

fn multiply(funct3: u3, a: u32, b: u32) u32 {
    const sa: i64 = signed(a);
    const sb: i64 = signed(b);
    const overflows = signed(a) == std.math.minInt(i32) and signed(b) == -1;
    return switch (funct3) {
        0 => a *% b,
        1 => @truncate(@as(u64, @bitCast(sa * sb)) >> 32),
        2 => @truncate(@as(u64, @bitCast(sa * @as(i64, b))) >> 32),
        3 => @truncate(@as(u64, a) * b >> 32),
        4 => if (b == 0) ~@as(u32, 0) else if (overflows) a else @bitCast(@divTrunc(signed(a), signed(b))),
        5 => if (b == 0) ~@as(u32, 0) else a / b,
        6 => if (b == 0) a else if (overflows) 0 else @bitCast(@rem(signed(a), signed(b))),
        7 => if (b == 0) a else a % b,
    };
}

/// Runs a CSR instruction. Null is an illegal one.
fn csr(self: *Core, word: u32) ?u32 {
    const number: u12 = @truncate(word >> 20);
    const funct3: u3 = @truncate(word >> 12);
    const source: u5 = @truncate(word >> 15);
    const operand: u32 = if (funct3 & 4 != 0) source else self.x[source];
    const writes = funct3 & 3 == 1 or source != 0;
    if (funct3 & 3 == 0 or !self.machine or (writes and number >> 10 == 3)) return null;

    const old = self.read(number) orelse return null;
    if (writes) self.write(number, switch (funct3 & 3) {
        1 => operand,
        2 => old | operand,
        else => old & ~operand,
    });
    return old;
}

fn read(self: *const Core, number: u12) ?u32 {
    return switch (number) {
        0x300 => status: {
            const previous: u32 = if (self.previous_machine) 3 else 0;
            break :status previous << 11 | @as(u32, @intFromBool(self.mstatus_mpie)) << 7 |
                @as(u32, @intFromBool(self.mstatus_mie)) << 3 | @as(u32, @intFromBool(self.mprv)) << 17 |
                @as(u32, @intFromBool(self.tw)) << 21;
        },
        0x301 => 1 << 30 | 1 << 12 | 1 << 8 | 1 << 2 | @as(u32, @intFromBool(self.user)) << 20,
        0x304 => self.mie,
        0x305 => self.mtvec,
        0x306, 0x30A, 0x31A => if (self.user) 0 else null,
        // `step` puts the external line here.
        0x344 => self.mip,
        0x310, 0x320...0x33F => 0,
        0x340 => self.mscratch,
        0x341 => self.mepc,
        0x342 => self.mcause,
        0x343 => self.mtval,
        0x3A0...0x3AF => if (self.pmp.count == 0) null else self.pmp.configRegister(@intCast(number - 0x3A0)),
        0x3B0...0x3EF => if (self.pmp.count == 0) null else self.pmp.addressRegister(@intCast(number - 0x3B0)),
        0xB00 => @truncate(self.cycle),
        0xB80 => @truncate(self.cycle >> 32),
        0xB02 => @truncate(self.instret),
        0xB82 => @truncate(self.instret >> 32),
        0xB03...0xB1F, 0xB83...0xB9F => 0,
        0xF11, 0xF12, 0xF14, 0xF15 => 0,
        0xF13 => self.impid,
        else => null,
    };
}

fn write(self: *Core, number: u12, value: u32) void {
    switch (number) {
        0x300 => {
            self.mstatus_mie = value & 1 << 3 != 0;
            self.mstatus_mpie = value & 1 << 7 != 0;
            if (self.user) {
                // The two modes that do not exist become user mode.
                self.previous_machine = value >> 11 & 3 == 3;
                self.mprv = value & 1 << 17 != 0;
                self.tw = value & 1 << 21 != 0;
            }
        },
        0x304 => self.mie = value & mie_mask,
        0x305 => self.mtvec = value & ~@as(u32, 3),
        0x340 => self.mscratch = value,
        0x341 => self.mepc = value & ~@as(u32, 1),
        0x342 => self.mcause = value,
        0x343 => self.mtval = value,
        0x3A0...0x3AF => self.pmp.setConfig(@intCast(number - 0x3A0), value),
        0x3B0...0x3EF => self.pmp.setAddress(@intCast(number - 0x3B0), value),
        0xB00 => self.cycle = self.cycle & ~@as(u64, 0xffff_ffff) | value,
        0xB80 => self.cycle = self.cycle & 0xffff_ffff | @as(u64, value) << 32,
        0xB02 => self.instret = self.instret & ~@as(u64, 0xffff_ffff) | value,
        0xB82 => self.instret = self.instret & 0xffff_ffff | @as(u64, value) << 32,
        else => {},
    }
}

fn rType(funct7: u7, rs2: u5, rs1: u5, funct3: u3, rd: u5) u32 {
    return @as(u32, funct7) << 25 | @as(u32, rs2) << 20 | @as(u32, rs1) << 15 |
        @as(u32, funct3) << 12 | @as(u32, rd) << 7 | 0x33;
}

fn iType(imm: u32, rs1: u5, funct3: u3, rd: u5, opcode: u7) u32 {
    return imm << 20 | @as(u32, rs1) << 15 | @as(u32, funct3) << 12 | @as(u32, rd) << 7 | opcode;
}

fn sType(imm: u32, rs2: u5, rs1: u5) u32 {
    return (imm >> 5 & 0x7f) << 25 | @as(u32, rs2) << 20 | @as(u32, rs1) << 15 | 2 << 12 |
        (imm & 0x1f) << 7 | 0x23;
}

fn bType(imm: u32, rs1: u5, funct3: u3) u32 {
    return (imm >> 12 & 1) << 31 | (imm >> 5 & 0x3f) << 25 | @as(u32, rs1) << 15 |
        @as(u32, funct3) << 12 | (imm >> 1 & 0xf) << 8 | (imm >> 11 & 1) << 7 | 0x63;
}

fn jType(imm: u32, rd: u5) u32 {
    return (imm >> 20 & 1) << 31 | (imm >> 1 & 0x3ff) << 21 | (imm >> 11 & 1) << 20 |
        (imm >> 12 & 0xff) << 12 | @as(u32, rd) << 7 | 0x6f;
}

/// Bit `from` of `half`, moved to bit `to`.
fn bit(half: u16, from: u4, to: u5) u32 {
    return @as(u32, half >> from & 1) << to;
}

fn signExtend(value: u32, sign: u5) u32 {
    const shift: u5 = 31 - sign;
    return @bitCast(@as(i32, @bitCast(value << shift)) >> shift);
}

/// The full instruction of a compressed one, or null for an illegal one.
fn expand(half: u16) ?u32 {
    const funct3: u3 = @truncate(half >> 13);
    const rd: u5 = @truncate(half >> 7);
    const rs2: u5 = @truncate(half >> 2);
    const short1: u5 = @as(u5, @as(u3, @truncate(half >> 7))) + 8;
    const short2: u5 = @as(u5, @as(u3, @truncate(half >> 2))) + 8;
    const imm6 = signExtend(bit(half, 12, 5) | rs2, 5);
    const jump = signExtend(bit(half, 12, 11) | bit(half, 11, 4) | bit(half, 10, 9) | bit(half, 9, 8) |
        bit(half, 8, 10) | bit(half, 7, 6) | bit(half, 6, 7) | bit(half, 5, 3) | bit(half, 4, 2) |
        bit(half, 3, 1) | bit(half, 2, 5), 11);
    const branch = signExtend(bit(half, 12, 8) | bit(half, 11, 4) | bit(half, 10, 3) | bit(half, 6, 7) |
        bit(half, 5, 6) | bit(half, 4, 2) | bit(half, 3, 1) | bit(half, 2, 5), 8);
    const word_offset = bit(half, 12, 5) | bit(half, 11, 4) | bit(half, 10, 3) | bit(half, 6, 2) | bit(half, 5, 6);

    switch (@as(u2, @truncate(half))) {
        0 => switch (funct3) {
            0 => {
                const imm = bit(half, 12, 5) | bit(half, 11, 4) | bit(half, 10, 9) | bit(half, 9, 8) |
                    bit(half, 8, 7) | bit(half, 7, 6) | bit(half, 6, 2) | bit(half, 5, 3);
                if (imm == 0) return null;
                return iType(imm, 2, 0, short2, 0x13);
            },
            2 => return iType(word_offset, short1, 2, short2, 0x03),
            6 => return sType(word_offset, short2, short1),
            else => return null,
        },
        1 => switch (funct3) {
            0 => return iType(imm6, rd, 0, rd, 0x13),
            1 => return jType(jump, 1),
            2 => return iType(imm6, 0, 0, rd, 0x13),
            3 => {
                if (rd == 2) {
                    const imm = signExtend(bit(half, 12, 9) | bit(half, 6, 4) | bit(half, 5, 6) |
                        bit(half, 4, 8) | bit(half, 3, 7) | bit(half, 2, 5), 9);
                    if (imm == 0) return null;
                    return iType(imm, 2, 0, 2, 0x13);
                }
                if (imm6 == 0) return null;
                return (imm6 << 12) | @as(u32, rd) << 7 | 0x37;
            },
            4 => switch (@as(u2, @truncate(half >> 10))) {
                0 => return if (half & 1 << 12 != 0) null else iType(rs2, short1, 5, short1, 0x13),
                1 => return if (half & 1 << 12 != 0) null else iType(0x400 | @as(u32, rs2), short1, 5, short1, 0x13),
                2 => return iType(imm6, short1, 7, short1, 0x13),
                3 => {
                    if (half & 1 << 12 != 0) return null;
                    return switch (@as(u2, @truncate(half >> 5))) {
                        0 => rType(0x20, short2, short1, 0, short1),
                        1 => rType(0, short2, short1, 4, short1),
                        2 => rType(0, short2, short1, 6, short1),
                        3 => rType(0, short2, short1, 7, short1),
                    };
                },
            },
            5 => return jType(jump, 0),
            6 => return bType(branch, short1, 0),
            7 => return bType(branch, short1, 1),
        },
        2 => switch (funct3) {
            0 => return if (half & 1 << 12 != 0) null else iType(rs2, rd, 1, rd, 0x13),
            2 => {
                if (rd == 0) return null;
                const imm = bit(half, 12, 5) | bit(half, 6, 4) | bit(half, 5, 3) | bit(half, 4, 2) |
                    bit(half, 3, 7) | bit(half, 2, 6);
                return iType(imm, 2, 2, rd, 0x03);
            },
            4 => {
                if (half & 1 << 12 == 0) {
                    if (rs2 != 0) return rType(0, rs2, 0, 0, rd);
                    return if (rd == 0) null else iType(0, rd, 0, 0, 0x67);
                }
                if (rs2 != 0) return rType(0, rs2, rd, 0, rd);
                return if (rd == 0) 0x0010_0073 else iType(0, rd, 0, 1, 0x67);
            },
            6 => {
                const imm = bit(half, 12, 5) | bit(half, 11, 4) | bit(half, 10, 3) | bit(half, 9, 2) |
                    bit(half, 8, 7) | bit(half, 7, 6);
                return sType(imm, rs2, 2);
            },
            else => return null,
        },
        3 => unreachable,
    }
}

const testing = @import("mirage-testing");

const Flat = struct {
    bytes: [256]u8 = @splat(0),

    fn fetch(self: *Flat, address: u32) ?u16 {
        return if (self.load(address, 2)) |value| @truncate(value) else null;
    }

    fn load(self: *Flat, address: u32, len: u3) ?u32 {
        if (address >= self.bytes.len or self.bytes.len - address < len) return null;
        var value: u32 = 0;
        for (0..len) |i| value |= @as(u32, self.bytes[address + i]) << @intCast(8 * i);
        return value;
    }

    fn store(self: *Flat, address: u32, len: u3, value: u32) bool {
        if (address >= self.bytes.len or self.bytes.len - address < len) return false;
        for (0..len) |i| self.bytes[address + i] = @truncate(value >> @intCast(8 * i));
        return true;
    }

    fn put(self: *Flat, address: u32, words: []const u32) void {
        for (words, 0..) |word, i| _ = self.store(address + @as(u32, @intCast(4 * i)), 4, word);
    }
};

const test_profile: Profile = .{ .impid = 0x10300, .user = true, .pmp_entries = 8 };

test "user mode has only the memory that machine mode gives it" {
    var memory: Flat = .{};
    // mret to 64. There: lw a0, 128(zero); csrr a1, mstatus
    memory.put(0, &.{0x3020_0073});
    memory.put(64, &.{ 0x0800_2503, 0x3000_25f3 });
    var core: Core = .init(0, test_profile);
    core.mtvec = 32;
    core.previous_machine = false;
    core.mepc = 64;
    // With no entry the first fetch in user mode traps.
    for (0..2) |_| _ = core.step(&memory, false);
    try testing.expectEqual(@as(u32, 1), core.mcause);
    try std.testing.expect(core.machine);

    // Let user mode run the first 128 bytes and no more.
    core.pmp.setAddress(0, 128 >> 2);
    core.pmp.setConfig(0, 0x0f);
    core.previous_machine = false;
    core.mepc = 64;
    core.pc = 0;
    for (0..2) |_| _ = core.step(&memory, false);
    try testing.expectEqual(@as(u32, 5), core.mcause);
    try testing.expectEqual(@as(u32, 128), core.mtval);

    core.previous_machine = false;
    core.mepc = 68;
    core.pc = 0;
    for (0..2) |_| _ = core.step(&memory, false);
    try testing.expectEqual(@as(u32, 2), core.mcause);
}

test "an ecall of user mode has its own cause" {
    var memory: Flat = .{};
    memory.put(0, &.{0x0000_0073});
    var core: Core = .init(0, test_profile);
    core.machine = false;
    core.pmp.setAddress(0, 0xffff_ffff);
    core.pmp.setConfig(0, 0x1f);
    _ = core.step(&memory, false);
    try testing.expectEqual(@as(u32, 8), core.mcause);
    try std.testing.expect(!core.previous_machine);
}

test "a trap saves the cause and mret goes back" {
    var memory: Flat = .{};
    // ecall, then at the vector: csrr a0, mepc; addi a0, a0, 4; csrw mepc, a0; mret
    memory.put(0, &.{0x0000_0073});
    memory.put(64, &.{ 0x3410_2573, 0x0045_0513, 0x3415_1073, 0x3020_0073 });
    var core: Core = .init(0, test_profile);
    core.mtvec = 64;
    for (0..5) |_| _ = core.step(&memory, false);
    try testing.expectEqual(@as(u32, 11), core.mcause);
    try testing.expectEqual(@as(u32, 4), core.pc);
}

test "wfi ends on the external interrupt with no trap" {
    var memory: Flat = .{};
    memory.put(0, &.{ 0x1050_0073, 0x0010_0513 });
    var core: Core = .init(0, test_profile);
    core.mie = meie;
    _ = core.step(&memory, false);
    try std.testing.expect(!core.step(&memory, false));
    try std.testing.expect(core.step(&memory, true));
    try testing.expectEqual(@as(u32, 1), core.x[10]);
    try testing.expectEqual(@as(u32, 0), core.mcause);
}

test "a misaligned load and an access with no memory trap" {
    var memory: Flat = .{};
    // lw a0, 2(zero); then at the vector: lw a0, 1024(zero)
    memory.put(0, &.{0x0020_2503});
    memory.put(64, &.{0x4000_2503});
    var core: Core = .init(0, test_profile);
    core.mtvec = 64;
    _ = core.step(&memory, false);
    try testing.expectEqual(@as(u32, 4), core.mcause);
    try testing.expectEqual(@as(u32, 2), core.mtval);
    _ = core.step(&memory, false);
    try testing.expectEqual(@as(u32, 5), core.mcause);
    try testing.expectEqual(@as(u32, 1024), core.mtval);
}
