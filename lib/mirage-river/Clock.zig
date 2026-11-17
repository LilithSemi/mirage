//! What a guest reads as time. The count comes from instructions retired, so a guest's sense of
//! time follows what it ran. A guest that read the host's clock would see a machine as fast as
//! the host, and a firmware timeout that only appears near 1 MIPS would never appear.
//!
//! The hart counts cycles at the board's `platform.timebaseHz`, the same rate `mtime` advances
//! at. So one number serves both the `mcycle` register and the clock the CLINT answers from. The
//! count is never scaled, so the clock holds no board and the board only matters to whoever turns
//! cycles into seconds.

const std = @import("std");
const testing = @import("mirage-testing");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const decode = @import("vulcan-target").riscv64.decode;

const Hart = @import("Hart.zig");

const platform = riscv64.platform;

const Clock = @This();

hart: *const Hart,

/// Cycles per instruction by class. River reports 14 to 60 and close to 1 MIPS, so this table
/// puts the guest's sense of time in the right order of magnitude. It does not make the model
/// cycle accurate and must not be read as if it does.
pub const cycles = struct {
    pub const simple = 14;
    pub const memory = 30;
    pub const multiply = 40;
    pub const divide = 60;
    pub const fence = 60;
};

/// The cycles one instruction costs.
pub fn cost(op: decode.Op) u64 {
    return switch (op) {
        .lb, .lh, .lw, .ld, .lbu, .lhu, .lwu, .sb, .sh, .sw, .sd => cycles.memory,
        .flw, .fld, .fsw, .fsd => cycles.memory,
        .lr_w, .sc_w, .amoswap_w, .amoadd_w, .amoxor_w, .amoand_w, .amoor_w => cycles.memory,
        .amomin_w, .amomax_w, .amominu_w, .amomaxu_w => cycles.memory,
        .lr_d, .sc_d, .amoswap_d, .amoadd_d, .amoxor_d, .amoand_d, .amoor_d => cycles.memory,
        .amomin_d, .amomax_d, .amominu_d, .amomaxu_d => cycles.memory,
        .mul, .mulh, .mulhsu, .mulhu, .mulw => cycles.multiply,
        .fmul_s, .fmul_d, .fmadd_s, .fmsub_s, .fnmsub_s, .fnmadd_s => cycles.multiply,
        .fmadd_d, .fmsub_d, .fnmsub_d, .fnmadd_d => cycles.multiply,
        .div, .divu, .rem, .remu, .divw, .divuw, .remw, .remuw => cycles.divide,
        .fdiv_s, .fdiv_d, .fsqrt_s, .fsqrt_d => cycles.divide,
        .fence, .fence_i, .sfence_vma => cycles.fence,
        else => cycles.simple,
    };
}

pub fn ticks(self: *const Clock) device.Clint.Ticks {
    return .{ .ctx = @constCast(self), .now = now };
}

fn now(ctx: *anyopaque) u64 {
    const self: *const Clock = @ptrCast(@alignCast(ctx));
    return self.hart.cycles;
}

test "mtime is the cycles of the instructions the hart retired, at the timebase" {
    var rig: Hart.Rig = .{};
    rig.init();
    const hart = &rig.hart;
    var clock: Clock = .{ .hart = hart };
    hart.ticks = clock.ticks();

    // addi, lw, mul, div, fence and sd, one of each class and the memory class twice.
    const words = [_]u32{ 0x0012_8313, 0x0004_2303, 0x0252_8333, 0x0252_c333, 0x0ff0_000f, 0x0054_3023 };
    for (words, 0..) |word, index| rig.bus.write(platform.ram_base + 4 * index, .word, word);
    hart.set(8, platform.ram_base + 0x1000);

    for (words) |_| _ = hart.step();

    const expected = 1 * cycles.simple + 2 * cycles.memory + 1 * cycles.multiply +
        1 * cycles.divide + 1 * cycles.fence;
    try testing.expectEqual(@as(u64, expected), clock.ticks().now(clock.ticks().ctx));
    try testing.expectEqual(@as(u64, expected), hart.cycles);
    try testing.expectEqual(@as(u64, words.len), hart.instret);
    // The same count is what the guest reads in `time`, and one second is the timebase.
    try testing.expectEqual(@as(u64, expected), try hart.csrRead(riscv64.csr.number.time));
    try testing.expectEqual(@as(u64, expected), try hart.csrRead(riscv64.csr.number.mcycle));
}
