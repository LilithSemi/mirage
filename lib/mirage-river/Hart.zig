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
    pub const fs_dirty: u64 = 3 << 13;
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
/// The bits of `mip` that `mvip` shows. The timer bit belongs to `stimecmp`.
const mvip_mask = bits(.{ .supervisor_software, .supervisor_external });

/// The lines the machine drives into the hart. The controller has a context for each privilege,
/// so the supervisor external line is one of them: a guest in supervisor mode hears a device
/// through that line and cannot be given a machine one, because a machine interrupt is never
/// delegated downwards.
const driven = machine_interrupts | csr.bit(.supervisor_external);

/// Every exception except the call from machine mode, which cannot be delegated.
const delegable = 0xb3ff;

const satp_bare = 0;
const satp_sv39 = 8;

pub const Access = enum { fetch, load, store };

/// The bits of a page table entry, and the fields of an Sv39 address.
pub const pte = struct {
    pub const v: u64 = 1 << 0;
    pub const r: u64 = 1 << 1;
    pub const w: u64 = 1 << 2;
    pub const x: u64 = 1 << 3;
    pub const u: u64 = 1 << 4;
    pub const g: u64 = 1 << 5;
    pub const a: u64 = 1 << 6;
    pub const d: u64 = 1 << 7;

    pub const ppn_shift = 10;
    pub const ppn_bits = 44;
    /// Bits 63 to 54 are reserved, and River has no extension that gives them a meaning.
    pub const reserved_shift = 54;
    pub const page_shift = 12;
    pub const index_bits = 9;
    pub const levels = 3;
};

/// Bits 63 and 62 of `misa` say the register is sixty four bits wide.
const misa_mxl = 2 << 62;
const misa_extensions = letters("acdfimsu");

bus: *Bus,
x: [32]u64 = @splat(0),
/// The float registers. A single sits in the low half with the upper half all ones.
f: [32]u64 = @splat(0),
/// `fflags` in bits 4 to 0 and `frm` in bits 7 to 5.
fcsr: u8 = 0,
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
scounteren: u64 = 0,
hpm: [csr.hpm_counters]u64 = @splat(0),
hpm_event: [csr.hpm_counters]u64 = @splat(0),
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
/// Whether the hart has the Ssaia CSRs.
ssaia: bool = false,
/// The interrupt files behind `*ireg` and `*topei`. Without them those accesses trap.
imsic: ?*device.Imsic = null,
siselect: u8 = 0,
miselect: u8 = 0,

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
    var value = (self.mip & software_mip) | (self.lines & driven);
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

const mtopi_order = [_]u6{ 11, 3, 7, 9, 1, 5 };
const stopi_order = [_]u6{ 9, 1, 5 };

/// `*topi`: the interrupt that comes first, with a priority of one. The priority arrays are zero,
/// which leaves the fixed order.
fn topi(pending: u64, order: []const u6) u64 {
    for (order) |number| {
        if (pending >> number & 1 != 0) return @as(u64, number) << 16 | 1;
    }
    return 0;
}

/// The major priority registers are the even ones from 0x30 to 0x3f, and they read zero.
fn isPriority(isel: u8) bool {
    return isel & 0xf0 == 0x30 and isel & 1 == 0;
}

fn interruptFile(self: *Hart, level: device.Imsic.Level) Trapped!*device.Imsic.File {
    const imsic = self.imsic orelse return self.denied();
    return imsic.file(level);
}

fn aiaRead(self: *Hart, which: u12) Trapped!u64 {
    if (!self.ssaia) return self.denied();
    const enabled = self.mipValue() & self.mie;
    return switch (which) {
        csr.number.siselect => self.siselect,
        csr.number.miselect => self.miselect,
        csr.number.sireg => try self.indirectRead(.supervisor, self.siselect),
        csr.number.mireg => try self.indirectRead(.machine, self.miselect),
        csr.number.stopei => (try self.interruptFile(.supervisor)).topei(),
        csr.number.mtopei => (try self.interruptFile(.machine)).topei(),
        csr.number.stopi => topi(enabled & self.mideleg & supervisor_interrupts, &stopi_order),
        csr.number.mtopi => topi(enabled & ~self.mideleg, &mtopi_order),
        csr.number.mvien => 0,
        csr.number.mvip => self.mip & mvip_mask,
        else => self.denied(),
    };
}

fn indirectRead(self: *Hart, level: device.Imsic.Level, isel: u8) Trapped!u64 {
    if (isPriority(isel)) return 0;
    const file = try self.interruptFile(level);
    return file.read(isel) orelse self.denied();
}

fn indirectWrite(self: *Hart, level: device.Imsic.Level, isel: u8, value: u64) Trapped!void {
    if (isPriority(isel)) return;
    const file = try self.interruptFile(level);
    if (!file.write(isel, value)) return self.denied();
}

fn aiaWrite(self: *Hart, which: u12, value: u64) Trapped!void {
    if (!self.ssaia) return self.denied();
    switch (which) {
        csr.number.siselect => self.siselect = @truncate(value),
        csr.number.miselect => self.miselect = @truncate(value),
        csr.number.sireg => try self.indirectWrite(.supervisor, self.siselect, value),
        csr.number.mireg => try self.indirectWrite(.machine, self.miselect, value),
        // The value written has no effect. The write claims.
        csr.number.stopei => (try self.interruptFile(.supervisor)).claim(),
        csr.number.mtopei => (try self.interruptFile(.machine)).claim(),
        csr.number.mvien => {},
        csr.number.mvip => self.mip = merge(self.mip, value, mvip_mask),
        else => return self.denied(),
    }
}

/// A float instruction or a float register is illegal while `FS` is clear.
pub fn floatOn(self: *const Hart) bool {
    return self.mstatus & status.fs != 0;
}

fn mstatusValue(self: *const Hart) u64 {
    var value = (self.mstatus & status.writable) | status.uxl | status.sxl;
    if (self.mstatus & status.fs == status.fs) value |= status.sd;
    return value;
}

fn counterAllowed(self: *const Hart, which: u12) bool {
    if (self.privilege == .machine) return true;
    const bit: u6 = @intCast(which - csr.number.cycle);
    if ((self.mcounteren >> bit) & 1 == 0) return false;
    // User mode needs the supervisor's leave as well as the machine's, and an operating system
    // that opens a counter to its own users writes this register to say so.
    if (self.privilege == .user and (self.scounteren >> bit) & 1 == 0) return false;
    return true;
}

pub fn csrRead(self: *Hart, which: u12) Trapped!u64 {
    const level: u2 = @truncate(which >> 8);
    if (level > @backingInt(self.privilege)) return self.denied();

    return switch (which) {
        csr.number.fflags, csr.number.frm, csr.number.fcsr => blk: {
            if (!self.floatOn()) return self.denied();
            break :blk switch (which) {
                csr.number.fflags => self.fcsr & 0x1f,
                csr.number.frm => self.fcsr >> 5,
                else => self.fcsr,
            };
        },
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
        csr.number.scounteren => self.scounteren,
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
        // The performance counters count nothing, because this model is not cycle accurate and a
        // number it invented would be read as one. They exist so that a guest asking for one is
        // answered rather than trapped.
        csr.number.mhpmcounter3...csr.number.mhpmcounter6 => self.hpm[which - csr.number.mhpmcounter3],
        csr.number.mhpmevent3...csr.number.mhpmevent6 => self.hpm_event[which - csr.number.mhpmevent3],
        csr.number.hpmcounter3...csr.number.hpmcounter6 => if (self.counterAllowed(which))
            self.hpm[which - csr.number.hpmcounter3]
        else
            return self.denied(),
        csr.number.mvendorid, csr.number.marchid, csr.number.mimpid, csr.number.mhartid => 0,
        csr.number.siselect,
        csr.number.sireg,
        csr.number.stopei,
        csr.number.stopi,
        csr.number.miselect,
        csr.number.mireg,
        csr.number.mtopei,
        csr.number.mtopi,
        csr.number.mvien,
        csr.number.mvip,
        => try self.aiaRead(which),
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
        csr.number.fflags, csr.number.frm, csr.number.fcsr => {
            if (!self.floatOn()) return self.denied();
            const old: u64 = self.fcsr;
            const next = switch (which) {
                csr.number.fflags => merge(old, value, 0x1f),
                csr.number.frm => merge(old, value << 5, 0xe0),
                else => value & 0xff,
            };
            self.fcsr = @intCast(next);
            self.mstatus |= status.fs_dirty;
        },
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
        csr.number.scounteren => self.scounteren = value & csr.counteren_mask,
        csr.number.mcounteren => self.mcounteren = value & csr.counteren_mask,
        csr.number.menvcfg => {},
        csr.number.mscratch => self.mscratch = value,
        csr.number.mepc => self.mepc = value & ~@as(u64, 1),
        csr.number.mcause => self.mcause = value,
        csr.number.mtval => self.mtval = value,
        csr.number.mip => self.mip = merge(self.mip, value, software_mip),
        csr.number.mcycle => self.cycles = value,
        csr.number.minstret => self.instret = value,
        csr.number.mhpmcounter3...csr.number.mhpmcounter6 => self.hpm[which - csr.number.mhpmcounter3] = value,
        csr.number.mhpmevent3...csr.number.mhpmevent6 => self.hpm_event[which - csr.number.mhpmevent3] = value,
        csr.number.siselect,
        csr.number.sireg,
        csr.number.stopei,
        csr.number.miselect,
        csr.number.mireg,
        csr.number.mtopei,
        csr.number.mvien,
        csr.number.mvip,
        => try self.aiaWrite(which, value),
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
    _ = try self.translate(addr, .store);
}

fn pageFault(self: *Hart, access: Access, addr: u64) Trapped {
    return self.raise(switch (access) {
        .fetch => .instruction_page_fault,
        .load => .load_page_fault,
        .store => .store_page_fault,
    }, addr);
}

fn accessFault(self: *Hart, access: Access, addr: u64) Trapped {
    return self.raise(switch (access) {
        .fetch => .instruction_access_fault,
        .load => .load_access_fault,
        .store => .store_access_fault,
    }, addr);
}

/// The privilege an access runs at. A fetch uses the hart's own. With `MPRV` set, a load or a
/// store in machine mode uses the privilege in `MPP`.
fn effective(self: *const Hart, access: Access) Privilege {
    if (access != .fetch and self.privilege == .machine and self.mstatus & status.mprv != 0) {
        const raw: u2 = @truncate((self.mstatus & status.mpp) >> status.mpp_shift);
        return @fromBackingInt(@intCast(raw));
    }
    return self.privilege;
}

/// Turn a virtual address into a physical one with the Sv39 walk. River sets the accessed and
/// dirty bits in hardware, so the walk writes an entry back when it changes one.
pub fn translate(self: *Hart, addr: u64, access: Access) Trapped!u64 {
    const level = self.effective(access);
    if (level == .machine or self.satp >> 60 != satp_sv39) return addr;

    // Bits 63 to 39 must all equal bit 38.
    const high = @as(i64, @bitCast(addr)) >> 38;
    if (high != 0 and high != -1) return self.pageFault(access, addr);

    const ppn_mask: u64 = (1 << pte.ppn_bits) - 1;
    var table: u64 = (self.satp & ppn_mask) << pte.page_shift;
    var depth: u6 = pte.levels - 1;
    while (true) : (depth -= 1) {
        const shift: u6 = @intCast(pte.page_shift + pte.index_bits * @as(u7, depth));
        const index = (addr >> shift) & ((1 << pte.index_bits) - 1);
        const entry_addr = table + index * 8;
        const entry = self.bus.tryRead(entry_addr, .double) orelse return self.accessFault(access, addr);

        if (entry & pte.v == 0) return self.pageFault(access, addr);
        if (entry & pte.r == 0 and entry & pte.w != 0) return self.pageFault(access, addr);
        if (entry >> pte.reserved_shift != 0) return self.pageFault(access, addr);

        const ppn = (entry >> pte.ppn_shift) & ppn_mask;
        if (entry & (pte.r | pte.w | pte.x) == 0) {
            // A pointer to the next table may not carry the bits only a leaf uses.
            if (entry & (pte.a | pte.d | pte.u) != 0) return self.pageFault(access, addr);
            if (depth == 0) return self.pageFault(access, addr);
            table = ppn << pte.page_shift;
            continue;
        }

        const user_page = entry & pte.u != 0;
        switch (level) {
            .user => if (!user_page) return self.pageFault(access, addr),
            .supervisor => if (user_page and (access == .fetch or self.mstatus & status.sum == 0))
                return self.pageFault(access, addr),
            .machine => unreachable,
        }
        const allowed = switch (access) {
            .fetch => entry & pte.x != 0,
            .load => entry & pte.r != 0 or (self.mstatus & status.mxr != 0 and entry & pte.x != 0),
            .store => entry & pte.w != 0,
        };
        if (!allowed) return self.pageFault(access, addr);

        // A superpage must sit on a boundary of its own size.
        const low_bits: u6 = @intCast(pte.index_bits * @as(u7, depth));
        if (ppn & ((@as(u64, 1) << low_bits) - 1) != 0) return self.pageFault(access, addr);

        var wanted = entry | pte.a;
        if (access == .store) wanted |= pte.d;
        if (wanted != entry and !self.bus.tryWrite(entry_addr, .double, wanted))
            return self.accessFault(access, addr);

        const offset_mask = (@as(u64, 1) << shift) - 1;
        return (ppn << pte.page_shift) | (addr & offset_mask);
    }
}

pub fn load(self: *Hart, addr: u64, size: Bus.Size, signed: bool) Trapped!u64 {
    if (misaligned(addr, size)) return self.raise(.load_address_misaligned, addr);
    const phys = try self.translate(addr, .load);
    const raw = self.bus.tryRead(phys, size) orelse return self.raise(.load_access_fault, addr);
    if (!signed) return raw;

    const shift: u6 = @intCast(64 - 8 * @as(u7, @backingInt(size)));
    return @bitCast(@as(i64, @bitCast(raw << shift)) >> shift);
}

pub fn store(self: *Hart, addr: u64, size: Bus.Size, value: u64) Trapped!void {
    if (misaligned(addr, size)) return self.raise(.store_address_misaligned, addr);
    const phys = try self.translate(addr, .store);
    if (self.reservation) |held| {
        const end = addr +% @backingInt(size);
        const held_end = held.addr +% @backingInt(held.size);
        if (addr < held_end and held.addr < end) self.reservation = null;
    }
    if (!self.bus.tryWrite(phys, size, value)) return self.raise(.store_access_fault, addr);
}

pub fn fetch(self: *Hart) Trapped!Fetched {
    if (self.pc & 1 != 0) return self.raise(.instruction_address_misaligned, self.pc);

    const first_phys = try self.translate(self.pc, .fetch);
    const first = self.bus.tryRead(first_phys, .half) orelse
        return self.raise(.instruction_access_fault, self.pc);
    var word: u32 = @intCast(first);
    if (decode.length(@truncate(word)) == 4) {
        const next = self.pc +% 2;
        const rest_phys = try self.translate(next, .fetch);
        const rest = self.bus.tryRead(rest_phys, .half) orelse
            return self.raise(.instruction_access_fault, next);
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
    pub const base = 0x8000_0000;

    bytes: [0x1_0000]u8 = @splat(0),
    store: device.Store = undefined,
    devices: [1]Bus.Device = undefined,
    bus: Bus = undefined,
    hart: Hart = undefined,

    pub fn init(self: *Rig) void {
        self.store = .{ .bytes = &self.bytes, .writable = true };
        self.devices = .{self.store.device(base)};
        self.bus = .{ .devices = &self.devices };
        self.hart = .{ .bus = &self.bus, .pc = base };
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
    const base = Rig.base;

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
    const base = Rig.base;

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
    hart.pc = Rig.base + 0x40;
    hart.mtvec = Rig.base + 0x100;

    hart.trap(.{ .cause = .illegal_instruction, .tval = 0x1234 });

    try testing.expectEqual(@as(u64, Rig.base + 0x40), hart.mepc);
    try testing.expectEqual(@as(u64, 2), hart.mcause);
    try testing.expectEqual(@as(u64, 0x1234), hart.mtval);
    try testing.expectEqual(@as(u64, Rig.base + 0x100), hart.pc);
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
    const base: u64 = Rig.base + 0x200;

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
    hart.stvec = Rig.base + 0x300;
    hart.mtvec = Rig.base + 0x400;
    hart.pc = Rig.base + 0x10;
    hart.privilege = .user;
    hart.mstatus = status.sie;

    hart.trap(.{ .cause = .ecall_from_u, .tval = 0 });

    try testing.expectEqual(Privilege.supervisor, hart.privilege);
    try testing.expectEqual(@as(u64, Rig.base + 0x300), hart.pc);
    try testing.expectEqual(@as(u64, Rig.base + 0x10), hart.sepc);
    try testing.expectEqual(@as(u64, 8), hart.scause);
    try std.testing.expect(hart.mstatus & status.spie != 0);
    try std.testing.expect(hart.mstatus & status.sie == 0);
    try std.testing.expect(hart.mstatus & status.spp == 0);

    // The same cause taken in machine mode is not delegated down.
    hart.privilege = .machine;
    hart.trap(.{ .cause = .ecall_from_u, .tval = 0 });
    try testing.expectEqual(Privilege.machine, hart.privilege);
    try testing.expectEqual(@as(u64, Rig.base + 0x400), hart.pc);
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
    const base = Rig.base;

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
    const nowhere = Rig.base - 0x1000;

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
    const base = Rig.base;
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

const paged = struct {
    const root_at = Rig.base + 0x1000;
    const mid_at = Rig.base + 0x2000;
    const leaf_at = Rig.base + 0x3000;
    const page_at = Rig.base + 0x4000;
    /// Its three indexes are 1, 0 and 1, so no level of the walk reads index zero by luck.
    const va: u64 = (1 << 30) | (1 << pte.page_shift);
    const word: u32 = 0x0010_0093;

    fn start(rig: *Rig) void {
        rig.init();
        rig.bus.write(page_at, .word, word);
    }

    fn index(addr: u64, depth: u6) u64 {
        const shift: u6 = @intCast(pte.page_shift + pte.index_bits * @as(u7, depth));
        return (addr >> shift) & ((1 << pte.index_bits) - 1);
    }

    fn entry(pa: u64, flags: u64) u64 {
        return (pa >> pte.page_shift) << pte.ppn_shift | flags;
    }

    fn put(rig: *Rig, table: u64, slot: u64, value: u64) void {
        rig.bus.write(table + slot * 8, .double, value);
    }

    /// Map one 4 KiB page and give back the address of its leaf entry.
    fn map(rig: *Rig, addr: u64, pa: u64, flags: u64) u64 {
        put(rig, root_at, index(addr, 2), entry(mid_at, pte.v));
        put(rig, mid_at, index(addr, 1), entry(leaf_at, pte.v));
        put(rig, leaf_at, index(addr, 0), entry(pa, flags));
        return leaf_at + index(addr, 0) * 8;
    }

    fn on(rig: *Rig, privilege: Privilege) void {
        rig.hart.satp = @as(u64, satp_sv39) << 60 | root_at >> pte.page_shift;
        rig.hart.privilege = privilege;
    }

    fn touch(hart: *Hart, access: Access, addr: u64) Trapped!void {
        switch (access) {
            .fetch => {
                hart.pc = addr;
                _ = try hart.fetch();
            },
            .load => _ = try hart.load(addr, .byte, false),
            .store => try hart.store(addr, .byte, 0),
        }
    }

    fn cause(access: Access) csr.Cause {
        return switch (access) {
            .fetch => .instruction_page_fault,
            .load => .load_page_fault,
            .store => .store_page_fault,
        };
    }

    fn expectPageFault(hart: *Hart, access: Access, addr: u64) !void {
        try testing.expectError(error.Trapped, touch(hart, access, addr));
        try testing.expectEqual(cause(access), hart.fault.cause);
        try testing.expectEqual(addr, hart.fault.tval);
    }
};

test "a 4 KiB mapping translates a load and a store" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    _ = paged.map(&rig, paged.va, paged.page_at, pte.v | pte.r | pte.w | pte.a | pte.d);
    paged.on(&rig, .supervisor);

    rig.bus.write(paged.page_at + 0x10, .double, 0x1122_3344_5566_7788);
    try testing.expectEqual(@as(u64, 0x1122_3344_5566_7788), try hart.load(paged.va + 0x10, .double, false));

    try hart.store(paged.va + 0x18, .word, 0xcafe_f00d);
    try testing.expectEqual(@as(u64, 0xcafe_f00d), rig.bus.read(paged.page_at + 0x18, .word));
    // The virtual address is not a physical one, so nothing landed there.
    try testing.expectEqual(@as(?u64, null), rig.bus.tryRead(paged.va + 0x18, .word));
}

test "a 2 MiB and a 1 GiB superpage translate and an unaligned one faults" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    const base = Rig.base;
    const flags = pte.v | pte.r | pte.w | pte.a | pte.d;
    const offset = 0x8000;
    rig.bus.write(base + offset, .double, 0x0123_4567_89ab_cdef);
    paged.on(&rig, .supervisor);

    // A 2 MiB leaf sits at level one. RAM starts on a 2 MiB boundary, so the leaf may point at it.
    const mega = paged.va;
    paged.put(&rig, paged.root_at, paged.index(mega, 2), paged.entry(paged.mid_at, pte.v));
    paged.put(&rig, paged.mid_at, paged.index(mega, 1), paged.entry(base, flags));
    try testing.expectEqual(@as(u64, 0x0123_4567_89ab_cdef), try hart.load((mega & ~@as(u64, 0x1f_ffff)) + offset, .double, false));

    // A leaf whose level zero page number is not zero is not a 2 MiB page.
    paged.put(&rig, paged.mid_at, paged.index(mega, 1), paged.entry(base + 0x1000, flags));
    try paged.expectPageFault(hart, .load, mega);

    // A 1 GiB leaf sits at level two. RAM starts on a 1 GiB boundary as well.
    const giga: u64 = 1 << 30;
    paged.put(&rig, paged.root_at, paged.index(giga, 2), paged.entry(base, flags));
    try testing.expectEqual(@as(u64, 0x0123_4567_89ab_cdef), try hart.load(giga + offset, .double, false));

    // Its level one page number is not zero here.
    paged.put(&rig, paged.root_at, paged.index(giga, 2), paged.entry(base + (2 << 20), flags));
    try paged.expectPageFault(hart, .load, giga + offset);
}

test "an invalid entry, a reserved encoding and a walk without a leaf fault by the kind of access" {
    inline for (.{ Access.fetch, Access.load, Access.store }) |access| {
        var rig: Rig = .{};
        paged.start(&rig);
        const hart = &rig.hart;
        paged.on(&rig, .supervisor);

        // V clear.
        _ = paged.map(&rig, paged.va, paged.page_at, pte.r | pte.w | pte.x | pte.a | pte.d);
        try paged.expectPageFault(hart, access, paged.va);

        // W without R is reserved.
        _ = paged.map(&rig, paged.va, paged.page_at, pte.v | pte.w | pte.a | pte.d);
        try paged.expectPageFault(hart, access, paged.va);

        // A level zero entry that is a pointer has no level left to go to.
        _ = paged.map(&rig, paged.va, paged.page_at, pte.v);
        try paged.expectPageFault(hart, access, paged.va);

        // A reserved high bit.
        _ = paged.map(&rig, paged.va, paged.page_at, pte.v | pte.r | pte.w | pte.x | pte.a | pte.d | (1 << pte.reserved_shift));
        try paged.expectPageFault(hart, access, paged.va);
    }
}

test "a table entry the bus does not own is an access fault carrying the virtual address" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    paged.on(&rig, .supervisor);
    // One page below RAM, where no device answers.
    hart.satp = @as(u64, satp_sv39) << 60 | (Rig.base - 0x1000) >> pte.page_shift;

    try testing.expectError(error.Trapped, hart.load(paged.va, .byte, false));
    try testing.expectEqual(csr.Cause.load_access_fault, hart.fault.cause);
    try testing.expectEqual(paged.va, hart.fault.tval);
}

test "a user page is closed to supervisor mode until SUM and a supervisor page is closed to user mode" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    const rw = pte.v | pte.r | pte.w | pte.x | pte.a | pte.d;

    _ = paged.map(&rig, paged.va, paged.page_at, rw | pte.u);
    paged.on(&rig, .supervisor);
    try paged.expectPageFault(hart, .load, paged.va);
    try paged.expectPageFault(hart, .store, paged.va);
    hart.mstatus |= status.sum;
    try paged.touch(hart, .load, paged.va);
    try paged.touch(hart, .store, paged.va);
    // SUM never lets supervisor mode run code from a user page.
    try paged.expectPageFault(hart, .fetch, paged.va);

    paged.on(&rig, .user);
    try paged.touch(hart, .load, paged.va);
    try paged.touch(hart, .fetch, paged.va);

    _ = paged.map(&rig, paged.va, paged.page_at, rw);
    try paged.expectPageFault(hart, .load, paged.va);
    try paged.expectPageFault(hart, .store, paged.va);
    try paged.expectPageFault(hart, .fetch, paged.va);
    paged.on(&rig, .supervisor);
    try paged.touch(hart, .load, paged.va);
}

test "MXR lets a load read an execute only page" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    _ = paged.map(&rig, paged.va, paged.page_at, pte.v | pte.x | pte.a);
    paged.on(&rig, .supervisor);

    try paged.expectPageFault(hart, .load, paged.va);
    hart.mstatus |= status.mxr;
    try testing.expectEqual(@as(u64, paged.word), try hart.load(paged.va, .word, false));
    // MXR opens no door to a store.
    try paged.expectPageFault(hart, .store, paged.va);
}

test "machine mode ignores paging and MPRV makes a load but not a fetch translate" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    const base = Rig.base;
    _ = paged.map(&rig, paged.va, paged.page_at, pte.v | pte.r | pte.x | pte.a);
    paged.on(&rig, .machine);
    rig.bus.write(base + 0x40, .word, paged.word);
    rig.bus.write(paged.page_at + 8, .double, 0x55aa);

    // Nothing maps the physical addresses, so a translated access would fault.
    _ = try hart.load(base + 0x40, .word, false);
    try paged.touch(hart, .load, paged.page_at);

    hart.mstatus |= status.mprv | (@as(u64, @backingInt(Privilege.supervisor)) << status.mpp_shift);
    try testing.expectEqual(@as(u64, 0x55aa), try hart.load(paged.va + 8, .double, false));
    try paged.expectPageFault(hart, .load, base + 0x40);
    // A fetch keeps the privilege of the hart, so it reads the physical address.
    hart.pc = base + 0x40;
    try testing.expectEqual(paged.word, (try hart.fetch()).word);

    // With MPP at machine mode a load is untranslated again.
    hart.mstatus &= ~status.mpp;
    hart.mstatus |= @as(u64, @backingInt(Privilege.machine)) << status.mpp_shift;
    _ = try hart.load(base + 0x40, .word, false);
}

test "a walk sets A on any access and D on a store only, and writes the entry back" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    const flags = pte.v | pte.r | pte.w | pte.x;
    paged.on(&rig, .supervisor);

    const slot = paged.map(&rig, paged.va, paged.page_at, flags);
    _ = try hart.load(paged.va, .byte, false);
    try testing.expectEqual(paged.entry(paged.page_at, flags | pte.a), rig.bus.read(slot, .double));

    try hart.store(paged.va, .byte, 1);
    try testing.expectEqual(paged.entry(paged.page_at, flags | pte.a | pte.d), rig.bus.read(slot, .double));

    // A fetch sets A and leaves D clear.
    _ = paged.map(&rig, paged.va, paged.page_at, flags);
    try paged.touch(hart, .fetch, paged.va);
    try testing.expectEqual(paged.entry(paged.page_at, flags | pte.a), rig.bus.read(slot, .double));
}

test "an atomic operation checks the page for a store" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    const slot = paged.map(&rig, paged.va, paged.page_at, pte.v | pte.r | pte.a);
    paged.on(&rig, .supervisor);

    try testing.expectError(error.Trapped, hart.amoCheck(paged.va, .word));
    try testing.expectEqual(csr.Cause.store_page_fault, hart.fault.cause);
    try testing.expectEqual(paged.va, hart.fault.tval);

    rig.bus.write(slot, .double, paged.entry(paged.page_at, pte.v | pte.r | pte.w | pte.a));
    try hart.amoCheck(paged.va, .word);
    try testing.expectEqual(paged.entry(paged.page_at, pte.v | pte.r | pte.w | pte.a | pte.d), rig.bus.read(slot, .double));
}

test "an instruction across two pages needs both and the fault names the second" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    const first_page = paged.page_at;
    const second_page = paged.page_at + 0x1000;
    const flags = pte.v | pte.x | pte.a;
    paged.on(&rig, .supervisor);

    // Two virtual pages in a row, and a word that begins two bytes before the end of the first.
    const second_va = paged.va + 0x1000;
    _ = paged.map(&rig, paged.va, first_page, flags);
    const second_slot = paged.map(&rig, second_va, second_page, flags);
    rig.bus.write(first_page + 0xffe, .half, paged.word & 0xffff);
    rig.bus.write(second_page, .half, paged.word >> 16);

    hart.pc = second_va - 2;
    try testing.expectEqual(paged.word, (try hart.fetch()).word);

    rig.bus.write(second_slot, .double, 0);
    try paged.expectPageFault(hart, .fetch, second_va);
    // The first page alone carries a compressed instruction, which needs no second page.
    rig.bus.write(first_page + 0xffe, .half, 0x4085);
    hart.pc = second_va - 2;
    try testing.expectEqual(@as(u3, 2), (try hart.fetch()).decoded.len);
}

test "an address that is not a sign extension of bit 38 faults before any walk" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    paged.on(&rig, .supervisor);
    // A walk from this root would be an access fault, so a page fault proves there was none.
    hart.satp = @as(u64, satp_sv39) << 60 | (Rig.base - 0x1000) >> pte.page_shift;

    const bad = [_]u64{
        1 << 39,
        1 << 63,
        0x0000_0040_0000_0000,
        0xffff_ff80_0000_0000,
    };
    for (bad) |addr| {
        inline for (.{ Access.fetch, Access.load, Access.store }) |access| {
            const before = rig.bus.unmapped;
            try paged.expectPageFault(hart, access, addr);
            try testing.expectEqual(before, rig.bus.unmapped);
        }
    }

    // A true sign extension does walk, so it reaches the walk fault.
    try testing.expectError(error.Trapped, hart.load(0xffff_ffc0_0000_0000, .byte, false));
    try testing.expectEqual(csr.Cause.load_access_fault, hart.fault.cause);
}

test "an address in the upper half translates" {
    var rig: Rig = .{};
    paged.start(&rig);
    const hart = &rig.hart;
    // Bits 63 to 38 are all set, so the root index is the top half of the table.
    const high: u64 = 0xffff_ffc0_0000_1000;
    _ = paged.map(&rig, high, paged.page_at, pte.v | pte.r | pte.a);
    paged.on(&rig, .supervisor);

    try testing.expectEqual(@as(u64, paged.word), try hart.load(high, .word, false));
}

test "a pointer entry carrying a bit that only a leaf uses faults" {
    // The specification reserves A, D and U in an entry that points at another table, so a walk
    // that meets one stops here. Nobody has asked the hardware whether it agrees.
    inline for (.{ pte.a, pte.d, pte.u }) |bit| {
        var rig: Rig = .{};
        paged.start(&rig);
        paged.on(&rig, .supervisor);
        _ = paged.map(&rig, paged.va, paged.page_at, pte.v | pte.r | pte.w | pte.x | pte.a | pte.d);
        paged.put(&rig, paged.root_at, paged.index(paged.va, 2), paged.entry(paged.mid_at, pte.v | bit));
        try paged.expectPageFault(&rig.hart, .load, paged.va);
    }
}

test "a counter open to a user needs the leave of both the machine and the supervisor" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    // The word the guest trapped on before this register existed: csrw scounteren, x5.
    hart.set(5, 1);
    hart.privilege = .supervisor;
    try hart.csrWrite(csr.number.scounteren, hart.get(5));
    try testing.expectEqual(@as(u64, 1), try hart.csrRead(csr.number.scounteren));

    // Supervisor mode reads the cycle counter on the machine's leave alone.
    hart.mcounteren = 1;
    _ = try hart.csrRead(csr.number.cycle);

    // A user needs both, and the supervisor's is the one it just granted.
    hart.privilege = .user;
    _ = try hart.csrRead(csr.number.cycle);
    hart.scounteren = 0;
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.cycle));
    try testing.expectEqual(csr.Cause.illegal_instruction, hart.fault.cause);

    // And the machine's refusal stands whatever the supervisor said.
    hart.scounteren = 1;
    hart.mcounteren = 0;
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.cycle));
}

test "a counter enable register keeps a bit for every counter the board builds" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;

    // Three counters every hart has and four of this board's, so the seven low bits stay and
    // anything above them is a counter nobody built.
    try hart.csrWrite(csr.number.mcounteren, ~@as(u64, 0));
    try testing.expectEqual(csr.counteren_mask, try hart.csrRead(csr.number.mcounteren));

    // A performance counter answers rather than trapping, and the event it was told to count
    // reads back.
    hart.mcounteren = csr.counteren_mask;
    hart.privilege = .supervisor;
    _ = try hart.csrRead(csr.number.hpmcounter3);
    _ = try hart.csrRead(csr.number.hpmcounter6);
    hart.privilege = .machine;
    try hart.csrWrite(csr.number.mhpmevent3, 7);
    try testing.expectEqual(@as(u64, 7), try hart.csrRead(csr.number.mhpmevent3));

    // The enable bit of a performance counter gates it the same way as the cycle counter's.
    hart.privilege = .supervisor;
    hart.mcounteren = csr.counteren_mask & ~(@as(u64, 1) << 3);
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.hpmcounter3));
    _ = try hart.csrRead(csr.number.hpmcounter6);
}

test "the AIA registers need Ssaia, and the file registers need an IMSIC" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.siselect));
    try testing.expectError(error.Trapped, hart.csrWrite(csr.number.siselect, 0x70));

    hart.ssaia = true;
    try hart.csrWrite(csr.number.siselect, 0x1_0070);
    try testing.expectEqual(@as(u64, 0x70), try hart.csrRead(csr.number.siselect));
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.sireg));
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.stopei));
    try hart.csrWrite(csr.number.siselect, 0x32);
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.sireg));
    try hart.csrWrite(csr.number.siselect, 0x31);
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.sireg));
}

test "the machine and supervisor selects reach their own file" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    var imsic: device.Imsic = .{};
    hart.ssaia = true;
    hart.imsic = &imsic;

    try hart.csrWrite(csr.number.miselect, 0x70);
    try hart.csrWrite(csr.number.mireg, 1);
    try std.testing.expect(imsic.machine.delivery);
    try std.testing.expect(!imsic.supervisor.delivery);

    hart.privilege = .supervisor;
    try testing.expectError(error.Trapped, hart.csrRead(csr.number.mireg));
    try hart.csrWrite(csr.number.siselect, 0xc0);
    try hart.csrWrite(csr.number.sireg, 1 << 5);
    imsic.supervisor.receive(5);
    try testing.expectEqual(@as(u64, 0x5_0005), try hart.csrRead(csr.number.stopei));
    try hart.csrWrite(csr.number.stopei, 0);
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.stopei));
}

test "topi names the interrupt that comes first at each level" {
    var rig: Rig = .{};
    rig.init();
    const hart = &rig.hart;
    hart.ssaia = true;
    hart.mideleg = supervisor_interrupts;
    hart.mie = supervisor_interrupts | machine_interrupts;
    try testing.expectEqual(@as(u64, 0), try hart.csrRead(csr.number.stopi));

    hart.mip = csr.bit(.supervisor_software);
    hart.lines = csr.bit(.supervisor_external) | csr.bit(.machine_timer);
    try testing.expectEqual(@as(u64, 9 << 16 | 1), try hart.csrRead(csr.number.stopi));
    try testing.expectEqual(@as(u64, 7 << 16 | 1), try hart.csrRead(csr.number.mtopi));
    try testing.expectEqual(@as(u64, 1 << 1), try hart.csrRead(csr.number.mvip));
}
