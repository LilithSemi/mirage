//! One River hart: its registers, its control and status registers, and the way it takes a trap.
//!
//! A hart reaches memory through a bus it holds. Returning every access to a caller would cost
//! one exit for each, so the caller runs the hart and the hart calls the bus.
//!
//! A misaligned access traps. River does not serve one, and the firmware emulates it in
//! machine mode. A model that served it would hide the path the real machine depends on.
//!
//! An address no device owns raises an access fault. Weir reaches for the SD controller and
//! expects the trap when the board has none, so a bus that answered zero would carry the
//! firmware past the device it was looking for in silence.

const std = @import("std");
const testing = @import("mirage-testing");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const decode = @import("vulcan-target").riscv64.decode;
const execute = @import("execute.zig");

const Bus = device.Bus;
const csr = riscv64.csr;
const platform = riscv64.platform;

const Hart = @This();

pub const Privilege = enum(u2) { user = 0, supervisor = 1, machine = 3 };

pub const Fault = struct { cause: csr.Cause, tval: u64 };

/// What an access that faulted returns. The fault itself is in `Hart.fault`.
pub const Trapped = error{Trapped};

pub const Stepped = execute.Stepped;

pub const Fetched = struct { decoded: decode.Decoded, word: u32 };

pub const status = struct {
    pub const sie: u64 = 1 << 1;
    pub const mie: u64 = 1 << 3;
    pub const spie: u64 = 1 << 5;
    pub const mpie: u64 = 1 << 7;
    pub const spp: u64 = 1 << 8;
    pub const mpp_shift: u64 = 11;
    pub const mpp: u64 = 3 << mpp_shift;
    pub const fs: u64 = 3 << 13;
    pub const mprv: u64 = 1 << 17;
    pub const sum: u64 = 1 << 18;
    pub const mxr: u64 = 1 << 19;
    pub const tvm: u64 = 1 << 20;
    pub const tw: u64 = 1 << 21;
    pub const tsr: u64 = 1 << 22;
    pub const uxl: u64 = 2 << 32;
    pub const sxl: u64 = 2 << 34;
    pub const sd: u64 = 1 << 63;

    pub const writable = sie | mie | spie | mpie | spp | mpp | fs | mprv | sum | mxr | tvm | tw | tsr;
    pub const supervisor_view = sie | spie | spp | fs | sum | mxr | uxl | sd;
};

const supervisor_interrupts = bits(.{ .supervisor_software, .supervisor_timer, .supervisor_external });
const machine_interrupts = bits(.{ .machine_software, .machine_timer, .machine_external });
const software_mip = supervisor_interrupts;

/// Every exception except the call from machine mode, which cannot be delegated.
const delegable = 0xb3ff;

const satp_bare = 0;
const satp_sv39 = 8;

/// Bits 63 and 62 of `misa` say the register is sixty four bits wide.
const misa_mxl = 2 << 62;
const misa_extensions = letters("acdfimsu");

bus: *Bus,
x: [32]u64 = @splat(0),
pc: u64 = 0,
privilege: Privilege = .machine,
/// Instructions retired.
instret: u64 = 0,
/// The clock a guest reads comes from this, see `Clock`.
cycles: u64 = 0,
/// The address and width of the load reserved that a store conditional may still complete.
reservation: ?struct { addr: u64, size: Bus.Size } = null,
/// Where `time` comes from. A hart with none reads its cycle count.
ticks: ?device.Clint.Ticks = null,
/// The fault of the last operation that returned `error.Trapped`.
fault: Fault = .{ .cause = .illegal_instruction, .tval = 0 },
/// The interrupt lines the machine drives: the machine software, timer and external bits. A
/// device sets them here and the guest cannot write them.
lines: u64 = 0,

mstatus: u64 = 0,
medeleg: u64 = 0,
mideleg: u64 = 0,
mie: u64 = 0,
mip: u64 = 0,
mtvec: u64 = 0,
mcounteren: u64 = 0,
mscratch: u64 = 0,
mepc: u64 = 0,
mcause: u64 = 0,
mtval: u64 = 0,
stvec: u64 = 0,
sscratch: u64 = 0,
sepc: u64 = 0,
scause: u64 = 0,
stval: u64 = 0,
stimecmp: u64 = std.math.maxInt(u64),
satp: u64 = 0,

fn bits(comptime which: anytype) u64 {
    var all: u64 = 0;
    for (which) |one| all |= csr.bit(one);
    return all;
}

fn letters(comptime names: []const u8) u64 {
    var all: u64 = 0;
    for (names) |name| all |= @as(u64, 1) << (name - 'a');
    return all;
}

pub fn set(self: *Hart, reg: u5, value: u64) void {
    if (reg == 0) return;
    self.x[reg] = value;
}

pub fn get(self: *const Hart, reg: u5) u64 {
    return self.x[reg];
}

/// Take a trap for an exception. The cause says whether the trap stays in machine mode.
pub fn trap(self: *Hart, fault: Fault) void {
    self.enter(csr.exception(fault.cause), fault.tval);
}

/// Take a trap for an interrupt.
pub fn trapInterrupt(self: *Hart, which: csr.Interrupt) void {
    self.enter(csr.interrupt(which), 0);
}

fn enter(self: *Hart, cause: u64, tval: u64) void {
    const is_interrupt = cause >> 63 != 0;
    const number: u6 = @truncate(cause);
    const deleg = if (is_interrupt) self.mideleg else self.medeleg;
    // A trap never moves to a mode with less privilege than the one it came from, so machine
    // mode keeps every trap it takes.
    const to_supervisor = self.privilege != .machine and (deleg >> number) & 1 != 0;

    const tvec = if (to_supervisor) self.stvec else self.mtvec;
    const vectored = tvec & 3 == 1 and is_interrupt;
    const target = (tvec & ~@as(u64, 3)) + if (vectored) 4 * @as(u64, number) else 0;

    if (to_supervisor) {
        self.sepc = self.pc;
        self.scause = cause;
        self.stval = tval;
        var value = self.mstatus & ~(status.spie | status.sie | status.spp);
        if (self.mstatus & status.sie != 0) value |= status.spie;
        if (self.privilege == .supervisor) value |= status.spp;
        self.mstatus = value;
        self.privilege = .supervisor;
    } else {
        self.mepc = self.pc;
        self.mcause = cause;
        self.mtval = tval;
        var value = self.mstatus & ~(status.mpie | status.mie | status.mpp);
        if (self.mstatus & status.mie != 0) value |= status.mpie;
        value |= @as(u64, @backingInt(self.privilege)) << status.mpp_shift;
        self.mstatus = value;
        self.privilege = .machine;
    }
    self.pc = target;
}

fn denied(self: *Hart) Trapped {
    return self.raise(.illegal_instruction, 0);
}

/// Record why an operation faulted and give the caller the error to return. An error carries no
/// payload, so the cause and the value wait in `fault` for the caller to hand to `trap`.
pub fn raise(self: *Hart, cause: csr.Cause, tval: u64) Trapped {
    self.fault = .{ .cause = cause, .tval = tval };
    return error.Trapped;
}

fn mipValue(self: *const Hart) u64 {
    var value = (self.mip & software_mip) | (self.lines & machine_interrupts);
    // Sstc: the supervisor timer is pending for as long as the time has reached `stimecmp`.
    if (self.now() >= self.stimecmp) value |= csr.bit(.supervisor_timer);
    return value;
}

const priority = [_]csr.Interrupt{
    .machine_external,
    .machine_software,
    .machine_timer,
    .supervisor_external,
    .supervisor_software,
    .supervisor_timer,
};

/// The interrupt the hart takes before its next instruction, or none. A machine interrupt waits
/// while the hart is in machine mode with `MIE` clear. A delegated one waits while the hart is in
/// supervisor mode with `SIE` clear, and never reaches a hart in machine mode.
pub fn interrupt(self: *const Hart) ?csr.Interrupt {
    const ready = self.mipValue() & self.mie;
    if (ready == 0) return null;

    const machine_on = self.privilege != .machine or self.mstatus & status.mie != 0;
    const supervisor_on = switch (self.privilege) {
        .machine => false,
        .supervisor => self.mstatus & status.sie != 0,
        .user => true,
    };

    var taken: u64 = 0;
    if (machine_on) taken |= ready & ~self.mideleg;
    if (supervisor_on) taken |= ready & self.mideleg;

    for (priority) |which| {
        if (taken & csr.bit(which) != 0) return which;
    }
    return null;
}

fn mstatusValue(self: *const Hart) u64 {
    var value = (self.mstatus & status.writable) | status.uxl | status.sxl;
    if (self.mstatus & status.fs == status.fs) value |= status.sd;
    return value;
}

fn counterAllowed(self: *const Hart, which: u12) bool {
    if (self.privilege == .machine) return true;
    return (self.mcounteren >> @intCast(which - csr.number.cycle)) & 1 != 0;
}

pub fn csrRead(self: *Hart, which: u12) Trapped!u64 {
    const level: u2 = @truncate(which >> 8);
    if (level > @backingInt(self.privilege)) return self.denied();

    return switch (which) {
        csr.number.sstatus => self.mstatusValue() & status.supervisor_view,
        csr.number.sie => self.mie & (self.mideleg & supervisor_interrupts),
        csr.number.stvec => self.stvec,
        csr.number.senvcfg => 0,
        csr.number.sscratch => self.sscratch,
        csr.number.sepc => self.sepc,
        csr.number.scause => self.scause,
        csr.number.stval => self.stval,
        csr.number.sip => self.mipValue() & (self.mideleg & supervisor_interrupts),
        csr.number.stimecmp => self.stimecmp,
        csr.number.satp => blk: {
            if (self.privilege == .supervisor and self.mstatus & status.tvm != 0) return self.denied();
            break :blk self.satp;
        },
        csr.number.mstatus => self.mstatusValue(),
        csr.number.misa => misa_mxl | misa_extensions,
        csr.number.medeleg => self.medeleg,
        csr.number.mideleg => self.mideleg,
        csr.number.mie => self.mie,
        csr.number.mtvec => self.mtvec,
        csr.number.mcounteren => self.mcounteren,
        csr.number.menvcfg => 0,
        csr.number.mscratch => self.mscratch,
        csr.number.mepc => self.mepc,
        csr.number.mcause => self.mcause,
        csr.number.mtval => self.mtval,
        csr.number.mip => self.mipValue(),
        csr.number.mcycle => self.cycles,
        csr.number.minstret => self.instret,
        csr.number.cycle => if (self.counterAllowed(which)) self.cycles else return self.denied(),
        csr.number.time => if (self.counterAllowed(which)) self.now() else return self.denied(),
        csr.number.instret => if (self.counterAllowed(which)) self.instret else return self.denied(),
        csr.number.mvendorid, csr.number.marchid, csr.number.mimpid, csr.number.mhartid => 0,
        else => self.denied(),
    };
}

pub fn now(self: *const Hart) u64 {
    if (self.ticks) |ticks| return ticks.now(ticks.ctx);
    return self.cycles;
}

/// Replace the bits of `old` that `mask` names.
fn merge(old: u64, value: u64, mask: u64) u64 {
    return (old & ~mask) | (value & mask);
}

/// A trap vector holds a mode in its low two bits, and only modes zero and one exist.
fn vector(old: u64, value: u64) u64 {
    return if (value & 3 > 1) old else value;
}

pub fn csrWrite(self: *Hart, which: u12, value: u64) Trapped!void {
    const level: u2 = @truncate(which >> 8);
    if (level > @backingInt(self.privilege)) return self.denied();
    // Bits 11 and 10 both set mark a register the hart only reads.
    if (which >> 10 == 3) return self.denied();

    switch (which) {
        csr.number.sstatus => self.mstatus = merge(self.mstatus, value, status.supervisor_view & status.writable),
        csr.number.sie => {
            const mask = self.mideleg & supervisor_interrupts;
            self.mie = merge(self.mie, value, mask);
        },
        csr.number.stvec => self.stvec = vector(self.stvec, value),
        csr.number.senvcfg => {},
        csr.number.sscratch => self.sscratch = value,
        csr.number.sepc => self.sepc = value & ~@as(u64, 1),
        csr.number.scause => self.scause = value,
        csr.number.stval => self.stval = value,
        csr.number.sip => {
            const mask = self.mideleg & csr.bit(.supervisor_software);
            self.mip = merge(self.mip, value, mask);
        },
        csr.number.stimecmp => self.stimecmp = value,
        csr.number.satp => {
            if (self.privilege == .supervisor and self.mstatus & status.tvm != 0) return self.denied();
            const mode = value >> 60;
            if (mode == satp_bare or mode == satp_sv39) self.satp = value;
        },
        csr.number.mstatus => {
            var next = merge(self.mstatus, value, status.writable);
            // Privilege two does not exist, so a write of it leaves the old one.
            if ((next & status.mpp) >> status.mpp_shift == 2) next = merge(next, self.mstatus, status.mpp);
            self.mstatus = next;
        },
        csr.number.misa => {},
        csr.number.medeleg => self.medeleg = value & delegable,
        csr.number.mideleg => self.mideleg = value & supervisor_interrupts,
        csr.number.mie => self.mie = value & (supervisor_interrupts | machine_interrupts),
        csr.number.mtvec => self.mtvec = vector(self.mtvec, value),
        csr.number.mcounteren => self.mcounteren = value & 7,
        csr.number.menvcfg => {},
        csr.number.mscratch => self.mscratch = value,
        csr.number.mepc => self.mepc = value & ~@as(u64, 1),
        csr.number.mcause => self.mcause = value,
        csr.number.mtval => self.mtval = value,
        csr.number.mip => self.mip = merge(self.mip, value, software_mip),
        csr.number.mcycle => self.cycles = value,
        csr.number.minstret => self.instret = value,
        else => return self.denied(),
    }
}

/// The address of an access is misaligned when the size does not divide it.
fn misaligned(addr: u64, size: Bus.Size) bool {
    return addr % @backingInt(size) != 0;
}

/// An atomic operation follows the rule a store does, and its fault is a store fault. A load
/// reserved faults as a load, so it goes through `load`.
pub fn amoCheck(self: *Hart, addr: u64, size: Bus.Size) Trapped!void {
    if (misaligned(addr, size)) return self.raise(.store_address_misaligned, addr);
}

pub fn load(self: *Hart, addr: u64, size: Bus.Size, signed: bool) Trapped!u64 {
    if (misaligned(addr, size)) return self.raise(.load_address_misaligned, addr);
    const raw = self.bus.tryRead(addr, size) orelse return self.raise(.load_access_fault, addr);
    if (!signed) return raw;

    const shift: u6 = @intCast(64 - 8 * @as(u7, @backingInt(size)));
    return @bitCast(@as(i64, @bitCast(raw << shift)) >> shift);
}

pub fn store(self: *Hart, addr: u64, size: Bus.Size, value: u64) Trapped!void {
    if (misaligned(addr, size)) return self.raise(.store_address_misaligned, addr);
    if (self.reservation) |held| {
        const end = addr +% @backingInt(size);
        const held_end = held.addr +% @backingInt(held.size);
        if (addr < held_end and held.addr < end) self.reservation = null;
    }
    if (!self.bus.tryWrite(addr, size, value)) return self.raise(.store_access_fault, addr);
}

pub fn fetch(self: *Hart) Trapped!Fetched {
    if (self.pc & 1 != 0) return self.raise(.instruction_address_misaligned, self.pc);

    const first = self.bus.tryRead(self.pc, .half) orelse
        return self.raise(.instruction_access_fault, self.pc);
    var word: u32 = @intCast(first);
    if (decode.length(@truncate(word)) == 4) {
        const rest = self.bus.tryRead(self.pc + 2, .half) orelse
            return self.raise(.instruction_access_fault, self.pc + 2);
        word |= @as(u32, @intCast(rest)) << 16;
    }

    const bytes: [4]u8 = @bitCast(word);
    const decoded = decode.decode(&bytes) catch return self.raise(.illegal_instruction, word);
    return .{ .decoded = decoded, .word = word };
}

/// Run one instruction. A fault is taken inside, see `execute.step`.
pub fn step(self: *Hart) Stepped {
    return execute.step(self);
}

pub const Rig = struct {
    bytes: [0x1_0000]u8 = @splat(0),
    store: device.Store = undefined,
    devices: [1]Bus.Device = undefined,
    bus: Bus = undefined,
    hart: Hart = undefined,

    pub fn init(self: *Rig) void {
        self.store = .{ .bytes = &self.bytes, .writable = true };
        self.devices = .{self.store.device(platform.ram_base)};
        self.bus = .{ .devices = &self.devices };
        self.hart = .{ .bus = &self.bus, .pc = platform.ram_base };
    }
};

test "x0 reads zero and a write to it is dropped" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    hart.set(0, 0xdead_beef);
    hart.set(5, 7);

    try testing.expectEqual(@as(u64, 0), hart.get(0));
    try testing.expectEqual(@as(u64, 7), hart.get(5));
}

test "a misaligned load and store trap with the address and an aligned one does not" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;

    try testing.expectError(error.Trapped, hart.load(base + 2, .word, false));
    try testing.expectEqual(csr.Cause.load_address_misaligned, hart.fault.cause);
    try testing.expectEqual(@as(u64, base + 2), hart.fault.tval);

    try testing.expectError(error.Trapped, hart.store(base + 4, .double, 1));
    try testing.expectEqual(csr.Cause.store_address_misaligned, hart.fault.cause);
    try testing.expectEqual(@as(u64, base + 4), hart.fault.tval);

    try testing.expectError(error.Trapped, hart.amoCheck(base + 1, .half));
    try testing.expectEqual(csr.Cause.store_address_misaligned, hart.fault.cause);
    try testing.expectEqual(@as(u64, base + 1), hart.fault.tval);

    try hart.amoCheck(base + 8, .double);
    // A byte divides every address.
    _ = try hart.load(base + 3, .byte, false);
    // The refused store reached nothing.
    try testing.expectEqual(@as(u64, 0), rig.bus.read(base + 4, .double));
}

test "a load and a store reach memory and a signed load extends the sign" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;

    try hart.store(base + 8, .double, 0x8070_6050_4030_20f0);
    try testing.expectEqual(@as(u64, 0xf0), try hart.load(base + 8, .byte, false));
    try testing.expectEqual(@as(u64, 0xffff_ffff_ffff_fff0), try hart.load(base + 8, .byte, true));
    try testing.expectEqual(@as(u64, 0x20f0), try hart.load(base + 8, .half, false));
    try testing.expectEqual(@as(u64, 0x4030_20f0), try hart.load(base + 8, .word, true));
    try testing.expectEqual(@as(u64, 0xffff_ffff_a030_20f0), blk: {
        try hart.store(base + 16, .word, 0xa030_20f0);
        break :blk try hart.load(base + 16, .word, true);
    });
    try testing.expectEqual(@as(u64, 0x8070_6050_4030_20f0), try hart.load(base + 8, .double, true));
}

test "a trap writes mepc with the faulting pc" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.pc = platform.ram_base + 0x40;
    hart.mtvec = platform.ram_base + 0x100;

    hart.trap(.{ .cause = .illegal_instruction, .tval = 0x1234 });

    try testing.expectEqual(@as(u64, platform.ram_base + 0x40), hart.mepc);
    try testing.expectEqual(@as(u64, 2), hart.mcause);
    try testing.expectEqual(@as(u64, 0x1234), hart.mtval);
    try testing.expectEqual(@as(u64, platform.ram_base + 0x100), hart.pc);
}

test "a trap into machine mode saves the privilege and the interrupt enable" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.privilege = .supervisor;
    hart.mstatus = status.mie;

    hart.trap(.{ .cause = .ecall_from_s, .tval = 0 });

    try testing.expectEqual(Privilege.machine, hart.privilege);
    const mstatus = try hart.csrRead(csr.number.mstatus);
    try testing.expectEqual(@as(u64, 1), (mstatus & status.mpp) >> status.mpp_shift);
    try std.testing.expect(mstatus & status.mpie != 0);
    try std.testing.expect(mstatus & status.mie == 0);

    // Taken again from user mode with the enable already clear, the saved enable is clear too.
    hart.privilege = .user;
    hart.trap(.{ .cause = .ecall_from_u, .tval = 0 });
    const again = try hart.csrRead(csr.number.mstatus);
    try testing.expectEqual(@as(u64, 0), (again & status.mpp) >> status.mpp_shift);
    try std.testing.expect(again & status.mpie == 0);
}

test "mtvec mode zero sends every cause to the base and mode one vectors an interrupt" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base: u64 = platform.ram_base + 0x200;

    hart.mtvec = base;
    hart.trapInterrupt(.machine_timer);
    try testing.expectEqual(base, hart.pc);

    hart.mtvec = base | 1;
    hart.trapInterrupt(.machine_timer);
    try testing.expectEqual(base + 4 * 7, hart.pc);

    // An exception ignores the vector table, whatever the mode.
    hart.trap(.{ .cause = .breakpoint, .tval = 0 });
    try testing.expectEqual(base, hart.pc);
}

test "a delegated trap goes to supervisor mode and a machine trap stays in machine mode" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.medeleg = 1 << @backingInt(csr.Cause.ecall_from_u);
    hart.stvec = platform.ram_base + 0x300;
    hart.mtvec = platform.ram_base + 0x400;
    hart.pc = platform.ram_base + 0x10;
    hart.privilege = .user;
    hart.mstatus = status.sie;

    hart.trap(.{ .cause = .ecall_from_u, .tval = 0 });

    try testing.expectEqual(Privilege.supervisor, hart.privilege);
    try testing.expectEqual(@as(u64, platform.ram_base + 0x300), hart.pc);
    try testing.expectEqual(@as(u64, platform.ram_base + 0x10), hart.sepc);
    try testing.expectEqual(@as(u64, 8), hart.scause);
    try std.testing.expect(hart.mstatus & status.spie != 0);
    try std.testing.expect(hart.mstatus & status.sie == 0);
    try std.testing.expect(hart.mstatus & status.spp == 0);

    // The same cause taken in machine mode is not delegated down.
    hart.privilege = .machine;
    hart.trap(.{ .cause = .ecall_from_u, .tval = 0 });
    try testing.expectEqual(Privilege.machine, hart.privilege);
    try testing.expectEqual(@as(u64, platform.ram_base + 0x400), hart.pc);
}

test "a register of a higher privilege faults and a lower one does not" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    hart.privilege = .user;
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.satp));
    try testing.expectEqual(csr.Cause.illegal_instruction, hart.fault.cause);
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.mstatus));
    try testing.expectError(error.Trapped, hart.csrWrite(csr.number.sscratch, 1));

    hart.privilege = .supervisor;
    _ = try hart.csrRead(csr.number.satp);
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.mstatus));

    hart.privilege = .machine;
    _ = try hart.csrRead(csr.number.satp);
    _ = try hart.csrRead(csr.number.mstatus);
}

test "a write to a read only register faults and leaves the value" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    try testing.expectError(error.Trapped, hart.csrWrite(csr.number.mvendorid, 5));
    try testing.expectEqual(csr.Cause.illegal_instruction, hart.fault.cause);
    try testing.expectError(error.Trapped, hart.csrWrite(csr.number.cycle, 5));
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.mvendorid));
    // An unknown register faults on a read as well.
    try testing.expectError(error.Trapped, hart.csrRead(0x7c0));
}

test "misa reports rv64imafdc with supervisor and user and the ids read zero" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    const misa = try hart.csrRead(csr.number.misa);
    try testing.expectEqual(@as(u64, 2), misa >> 62);
    for ("imafdc") |letter| {
        try std.testing.expect(misa & (@as(u64, 1) << @intCast(letter - 'a')) != 0);
    }
    // A write changes nothing.
    try hart.csrWrite(csr.number.misa, 0);
    try testing.expectEqual(misa, try hart.csrRead(csr.number.misa));

    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.mvendorid));
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.marchid));
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.mimpid));
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.mhartid));
}

test "menvcfg and senvcfg take a write and read zero" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    try hart.csrWrite(csr.number.menvcfg, std.math.maxInt(u64));
    try hart.csrWrite(csr.number.senvcfg, std.math.maxInt(u64));

    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.menvcfg));
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.senvcfg));
}

test "sstatus is a view of mstatus and a write through it leaves machine fields alone" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    try hart.csrWrite(csr.number.mstatus, status.mie | status.mpie);
    try hart.csrWrite(csr.number.sstatus, status.sie | status.spp);

    const mstatus = try hart.csrRead(csr.number.mstatus);
    try std.testing.expect(mstatus & (status.mie | status.mpie | status.sie | status.spp) == status.mie | status.mpie | status.sie | status.spp);
    const sstatus = try hart.csrRead(csr.number.sstatus);
    try std.testing.expect(sstatus & status.mie == 0);
    try std.testing.expect(sstatus & status.spp != 0);
}

test "a write of the reserved privilege to mpp leaves the old one" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    try hart.csrWrite(csr.number.mstatus, 1 << status.mpp_shift);
    try hart.csrWrite(csr.number.mstatus, 2 << status.mpp_shift);

    const mstatus = try hart.csrRead(csr.number.mstatus);
    try testing.expectEqual(@as(u64, 1), (mstatus & status.mpp) >> status.mpp_shift);
}

test "a counter read from a lower privilege needs mcounteren" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.instret = 42;
    hart.privilege = .supervisor;

    try testing.expectError(error.Trapped, hart.csrRead(csr.number.instret));
    hart.privilege = .machine;
    try hart.csrWrite(csr.number.mcounteren, 4);
    hart.privilege = .supervisor;
    try testing.expectEqual(@as(u64, 42), try hart.csrRead(csr.number.instret));
}

test "fetch reads a compressed and a full width instruction" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;

    // addi x1, x0, 1 as a full word, then c.li x1, 1 right after it.
    rig.bus.write(base, .word, 0x0010_0093);
    rig.bus.write(base + 4, .half, 0x4085);

    const wide = try hart.fetch();
    try testing.expectEqual(@as(u3, 4), wide.decoded.len);
    try testing.expectEqual(@as(u32, 0x0010_0093), wide.word);
    try testing.expectEqual(@as(u5, 1), wide.decoded.rd);

    hart.pc = base + 4;
    const narrow = try hart.fetch();
    try testing.expectEqual(@as(u3, 2), narrow.decoded.len);
    try testing.expectEqual(@as(i64, 1), narrow.decoded.imm);

    // A full word may start on a halfword boundary.
    rig.bus.write(base + 10, .word, 0x0010_0093);
    hart.pc = base + 10;
    try testing.expectEqual(@as(u32, 0x0010_0093), (try hart.fetch()).word);

    hart.pc = base + 1;
    try testing.expectError(error.Trapped, hart.fetch());
    try testing.expectEqual(csr.Cause.instruction_address_misaligned, hart.fault.cause);
    try testing.expectEqual(@as(u64, base + 1), hart.fault.tval);
}

test "an address no device owns raises an access fault by the kind of access" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    // One page below the store, which the rig puts at the start of RAM.
    const nowhere = platform.ram_base - 0x1000;

    try testing.expectError(error.Trapped, hart.load(nowhere, .double, false));
    try testing.expectEqual(csr.Cause.load_access_fault, hart.fault.cause);
    try testing.expectEqual(nowhere, hart.fault.tval);

    try testing.expectError(error.Trapped, hart.store(nowhere, .word, 1));
    try testing.expectEqual(csr.Cause.store_access_fault, hart.fault.cause);
    try testing.expectEqual(nowhere, hart.fault.tval);

    hart.pc = nowhere;
    try testing.expectError(error.Trapped, hart.fetch());
    try testing.expectEqual(csr.Cause.instruction_access_fault, hart.fault.cause);
    try testing.expectEqual(nowhere, hart.fault.tval);

    // The count the bus keeps of what nobody claimed holds every one of them.
    try testing.expectEqual(@as(u64, 3), rig.bus.unmapped);
}

const all_interrupts = bits(.{
    .machine_external,    .machine_software,    .machine_timer,
    .supervisor_external, .supervisor_software, .supervisor_timer,
});

test "a pending machine interrupt is held by MIE in machine mode and taken below it" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.lines = csr.bit(.machine_timer);
    hart.mie = csr.bit(.machine_timer);

    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());
    hart.mstatus |= status.mie;
    try testing.expectEqual(@as(?csr.Interrupt, .machine_timer), hart.interrupt());

    // Privileged specification: a machine interrupt is always enabled below machine mode.
    hart.mstatus &= ~status.mie;
    hart.privilege = .supervisor;
    try testing.expectEqual(@as(?csr.Interrupt, .machine_timer), hart.interrupt());
    hart.privilege = .user;
    try testing.expectEqual(@as(?csr.Interrupt, .machine_timer), hart.interrupt());

    // A pending interrupt that mie does not enable is not taken.
    hart.mie = 0;
    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());
}

test "a delegated interrupt is held by SIE in supervisor mode, taken in user mode and never in machine mode" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.mip = csr.bit(.supervisor_software);
    hart.mie = csr.bit(.supervisor_software);
    hart.mideleg = csr.bit(.supervisor_software);
    hart.mstatus |= status.mie | status.sie;

    hart.privilege = .machine;
    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());

    hart.privilege = .supervisor;
    hart.mstatus &= ~status.sie;
    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());
    hart.mstatus |= status.sie;
    try testing.expectEqual(@as(?csr.Interrupt, .supervisor_software), hart.interrupt());

    hart.privilege = .user;
    hart.mstatus &= ~status.sie;
    try testing.expectEqual(@as(?csr.Interrupt, .supervisor_software), hart.interrupt());

    // The same bit undelegated is a machine interrupt, and the machine mode gate is MIE.
    hart.mideleg = 0;
    hart.privilege = .machine;
    hart.mstatus &= ~status.mie;
    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());
    hart.mstatus |= status.mie;
    try testing.expectEqual(@as(?csr.Interrupt, .supervisor_software), hart.interrupt());
}

test "with several pending the highest of the specification's order is taken first" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.privilege = .user;
    hart.mie = all_interrupts;
    hart.mideleg = supervisor_interrupts;
    hart.mip = supervisor_interrupts & software_mip;
    hart.lines = machine_interrupts;

    // Privileged specification 3.1.9: external, software, then timer, machine before supervisor.
    const order = [_]csr.Interrupt{
        .machine_external,
        .machine_software,
        .machine_timer,
        .supervisor_external,
        .supervisor_software,
        .supervisor_timer,
    };
    // Supervisor external is not writable through mip here, so it joins from the machine side.
    hart.mip |= csr.bit(.supervisor_external);
    for (order) |expected| {
        try testing.expectEqual(@as(?csr.Interrupt, expected), hart.interrupt());
        hart.lines &= ~csr.bit(expected);
        hart.mip &= ~csr.bit(expected);
        hart.mie &= ~csr.bit(expected);
    }
    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());
}

test "the supervisor timer is pending once time reaches stimecmp" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.mideleg = csr.bit(.supervisor_timer);
    hart.mie = csr.bit(.supervisor_timer);
    hart.mstatus |= status.sie;
    hart.privilege = .supervisor;
    hart.stimecmp = 100;

    hart.cycles = 99;
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.sip));
    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());

    hart.cycles = 100;
    try testing.expectEqual(csr.bit(.supervisor_timer), try hart.csrRead(csr.number.sip));
    try testing.expectEqual(@as(?csr.Interrupt, .supervisor_timer), hart.interrupt());

    // Writing a later deadline clears it, which is how a guest acknowledges the interrupt.
    try hart.csrWrite(csr.number.stimecmp, 200);
    try testing.expectEqual(@as(?csr.Interrupt, null), hart.interrupt());
}

test "step takes the interrupt in place of the instruction and a handler runs next" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    const base = platform.ram_base;
    rig.bus.write(base, .word, 0x0010_0093); // addi x1, x0, 1, which must not run first.
    rig.bus.write(base + 0x40, .word, 0x0020_0113); // addi x2, x0, 2, the handler.
    hart.mtvec = base + 0x40;
    hart.mie = csr.bit(.machine_external);
    hart.mstatus |= status.mie;
    hart.lines = csr.bit(.machine_external);

    try testing.expectEqual(Stepped{ .interrupted = .machine_external }, hart.step());
    try testing.expectEqual(@as(u64, 0), hart.get(1));
    try testing.expectEqual(@as(u64, base), hart.mepc);
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_000b), hart.mcause);
    // MIE moved to MPIE, so the handler is not interrupted again.
    try testing.expectEqual(status.mpie, hart.mstatus & (status.mpie | status.mie));

    try testing.expectEqual(@as(Stepped, .ran), hart.step());
    try testing.expectEqual(@as(u64, 2), hart.get(2));
}
