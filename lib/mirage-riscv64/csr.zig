//! The control and status registers and the trap causes of a River hart.
//!
//! The numbers come from the RISC-V privileged specification.

const std = @import("std");
const testing = @import("mirage-testing");

/// The registers River rc1-f implements, by number.
pub const number = struct {
    pub const sstatus = 0x100;
    pub const sie = 0x104;
    pub const stvec = 0x105;
    pub const senvcfg = 0x10a;
    pub const sscratch = 0x140;
    pub const sepc = 0x141;
    pub const scause = 0x142;
    pub const stval = 0x143;
    pub const sip = 0x144;
    pub const stimecmp = 0x14d;
    pub const satp = 0x180;
    pub const mstatus = 0x300;
    pub const misa = 0x301;
    pub const medeleg = 0x302;
    pub const mideleg = 0x303;
    pub const mie = 0x304;
    pub const mtvec = 0x305;
    pub const mcounteren = 0x306;
    pub const menvcfg = 0x30a;
    pub const mscratch = 0x340;
    pub const mepc = 0x341;
    pub const mcause = 0x342;
    pub const mtval = 0x343;
    pub const mip = 0x344;
    pub const mcycle = 0xb00;
    pub const minstret = 0xb02;
    pub const cycle = 0xc00;
    pub const time = 0xc01;
    pub const instret = 0xc02;
    pub const mvendorid = 0xf11;
    pub const marchid = 0xf12;
    pub const mimpid = 0xf13;
    pub const mhartid = 0xf14;
};

/// Why a trap was taken. The interrupt causes carry the high bit, which `interrupt` sets.
pub const Cause = enum(u63) {
    instruction_address_misaligned = 0,
    instruction_access_fault = 1,
    illegal_instruction = 2,
    breakpoint = 3,
    load_address_misaligned = 4,
    load_access_fault = 5,
    store_address_misaligned = 6,
    store_access_fault = 7,
    ecall_from_u = 8,
    ecall_from_s = 9,
    ecall_from_m = 11,
    instruction_page_fault = 12,
    load_page_fault = 13,
    store_page_fault = 15,
};

/// An interrupt's cause number, which is the bit it holds in `mip` and `mie`.
pub const Interrupt = enum(u63) {
    supervisor_software = 1,
    machine_software = 3,
    supervisor_timer = 5,
    machine_timer = 7,
    supervisor_external = 9,
    machine_external = 11,
};

/// The value a trap on this exception writes to `mcause` or `scause`.
pub fn exception(cause: Cause) u64 {
    return @backingInt(cause);
}

/// The value a trap on this interrupt writes to `mcause` or `scause`.
pub fn interrupt(which: Interrupt) u64 {
    return (1 << 63) | @as(u64, @backingInt(which));
}

/// The bit this interrupt holds in `mip`, `mie` and `sip`.
pub fn bit(which: Interrupt) u64 {
    return @as(u64, 1) << @intCast(@backingInt(which));
}

test "an interrupt cause sets the high bit and an exception does not" {
    try testing.expectEqual(@as(u64, 2), exception(.illegal_instruction));
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_000b), interrupt(.machine_external));
    try testing.expectEqual(@as(u64, 0x800), bit(.machine_external));
}

test "the external interrupt numbers agree with the board's device tree" {
    const platform = @import("platform.zig");
    try testing.expectEqual(platform.machine_external, @backingInt(Interrupt.machine_external));
    try testing.expectEqual(platform.supervisor_external, @backingInt(Interrupt.supervisor_external));
}
