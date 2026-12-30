//! A hart behind the backend interface, so nothing above learns whether a hypervisor or this
//! model is under it.
//!
//! This backend serves the bus itself, so it never sends an access out as an exit. The exits it
//! does send are a quantum that ran out and a `wfi`.

const std = @import("std");
const testing = @import("mirage-testing");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const Backend = @import("mirage-backend").Backend;

const Clock = @import("Clock.zig");
const Hart = @import("Hart.zig");
const execute = @import("execute.zig");

const csr = riscv64.csr;
/// The contexts of the controller, one for each privilege.
pub const machine_context = 0;
pub const supervisor_context = 1;

const River = @This();

hart: Hart,
/// Instructions to run before coming back, so whoever runs this can poll its devices and check
/// its deadline. An exit here is a quantum and not a memory access.
///
/// An exit costs about as much as a few hundred instructions, so a quantum of ten thousand keeps
/// that cost small. The shared loop only sees a device between exits, and at the clock rate of
/// `Clock` ten thousand instructions are a few milliseconds of guest time at most, so an
/// interrupt from a device is late by less than a timer tick. A budget of `1 << 32` exits is
/// never the limit.
quantum: u32 = 10_000,
/// The timer and software interrupt source. Its answer is folded into the hart before each
/// instruction, so a timer the guest armed arrives without anyone asking for it.
clint: ?*device.Clint = null,
/// The interrupt controller, which has a context for each privilege. Held here rather than
/// reached through `setInterrupt`, because that carries one line and the board drives two.
plic: ?*device.Plic = null,
/// The interrupt files of a board with AIA, which has these in place of a controller.
imsic: ?*device.Imsic = null,
added: bool = false,
/// Who runs compiled code, where somebody does. The interpreter takes the rest.
engine: ?Engine = null,

pub const Engine = struct {
    ctx: *anyopaque,
    /// Run compiled code at the hart's pc. No interrupt is pending when this is called. `quiet`
    /// is a cycle count no timer falls due before, and `most` is the instructions left in the
    /// quantum.
    run: *const fn (ctx: *anyopaque, hart: *Hart, quiet: u64, most: u32) Ran,

    /// The instructions spent, at least one, and whether the last was a `wfi`.
    pub const Ran = struct { spent: u32, idle: bool = false };
};

const msi_mti = csr.bit(.machine_software) | csr.bit(.machine_timer);
const external = csr.bit(.machine_external) | csr.bit(.supervisor_external);

pub fn backend(self: *River) Backend {
    return .{ .ctx = self, .vtable = &vtable };
}

const vtable: Backend.VTable = .{
    .setInterrupt = setInterrupt,
    .addVcpu = addVcpu,
    .run = run,
    .completeMmioRead = completeMmioRead,
    .setRegister = setRegister,
    .getRegister = getRegister,
};

fn cast(ctx: *anyopaque) *River {
    return @ptrCast(@alignCast(ctx));
}

fn check(self: *const River, vcpu: Backend.VcpuId) Backend.Error!void {
    if (!self.added or vcpu != 0) return Backend.Error.NoSuchVcpu;
}

fn addVcpu(ctx: *anyopaque) Backend.Error!Backend.VcpuId {
    const self = cast(ctx);
    if (self.added) return Backend.Error.TooManyVcpus;
    self.added = true;
    return 0;
}

fn setInterrupt(ctx: *anyopaque, vcpu: Backend.VcpuId, level: bool) Backend.Error!void {
    const self = cast(ctx);
    try self.check(vcpu);
    const line = csr.bit(.machine_external);
    if (level) {
        self.hart.lines |= line;
    } else {
        self.hart.lines &= ~line;
    }
}

fn poll(self: *River) void {
    if (self.clint) |clint| {
        const waiting = clint.pending(0);
        var lines = self.hart.lines & ~msi_mti;
        if (waiting.software) lines |= csr.bit(.machine_software);
        if (waiting.timer) lines |= csr.bit(.machine_timer);
        self.hart.lines = lines;
    }
    if (self.plic) |plic| {
        // The board's controller has a context for each privilege, and a machine external
        // interrupt cannot be delegated downwards. So a supervisor guest hears a device only
        // through the second context, and driving the first alone reaches an operating system
        // with no device interrupts at all.
        var lines = self.hart.lines & ~external;
        if (plic.signalled(machine_context)) lines |= csr.bit(.machine_external);
        if (plic.signalled(supervisor_context)) lines |= csr.bit(.supervisor_external);
        self.hart.lines = lines;
    }
    if (self.imsic) |imsic| {
        var lines = self.hart.lines & ~external;
        if (imsic.machine.line()) lines |= csr.bit(.machine_external);
        if (imsic.supervisor.line()) lines |= csr.bit(.supervisor_external);
        self.hart.lines = lines;
    }
}

fn run(ctx: *anyopaque, vcpu: Backend.VcpuId) Backend.Error!Backend.Exit {
    const self = cast(ctx);
    try self.check(vcpu);

    var left = self.quantum;
    while (left > 0) {
        self.poll();
        const ran: Engine.Ran = if (self.engine) |engine|
            if (execute.interrupted(&self.hart) != null)
                .{ .spent = 1 }
            else
                engine.run(engine.ctx, &self.hart, self.quiet(), left)
        else
            .{ .spent = 1, .idle = self.hart.step() == .idle };
        left -= ran.spent;
        if (ran.idle) {
            // Time passes while a hart waits, and no instruction carries it. Without this a guest
            // waiting on a timer spends an exit for every fourteen cycles, and a timeout the
            // firmware sets for ninety seconds is never reached.
            self.hart.cycles = self.nextDue() orelse return .wfi;
        }
    }
    return .interrupted;
}

/// The cycle count of the next timer that has not fallen due yet.
fn quiet(self: *const River) u64 {
    const now = self.hart.now();
    var soonest: u64 = std.math.maxInt(u64);
    if (self.clint) |clint| {
        const at: ?u64 = clint.deadline(0);
        if (at) |when| if (when > now) {
            soonest = when;
        };
    }
    if (self.hart.stimecmp > now) soonest = @min(soonest, self.hart.stimecmp);
    return soonest;
}

/// The soonest time a timer will wake this hart, if one will. An interrupt that is already
/// pending answers now, so a hart with work to do is never carried past it.
fn nextDue(self: *River) ?u64 {
    if (self.hart.interrupt() != null) return self.hart.now();
    var soonest: ?u64 = null;
    if (self.clint) |clint| soonest = clint.deadline(0);
    // A deadline nobody set reads as the largest time there is, and that is not a wait.
    const supervisor = self.hart.stimecmp;
    if (supervisor != std.math.maxInt(u64) and supervisor > self.hart.now()) {
        if (soonest == null or supervisor < soonest.?) soonest = supervisor;
    }
    return soonest;
}

fn completeMmioRead(ctx: *anyopaque, vcpu: Backend.VcpuId, value: u64) Backend.Error!void {
    _ = value;
    try cast(ctx).check(vcpu);
    return Backend.Error.HypervisorFault;
}

fn setRegister(ctx: *anyopaque, vcpu: Backend.VcpuId, reg: Backend.Register, value: u64) Backend.Error!void {
    const self = cast(ctx);
    try self.check(vcpu);
    const one = switch (reg) {
        .riscv64 => |named| named,
        else => return Backend.Error.NoSuchRegister,
    };
    const hart = &self.hart;
    switch (one) {
        .pc => hart.pc = value,
        .a0 => hart.set(10, value),
        .a1 => hart.set(11, value),
        .mcause => hart.mcause = value,
        .mtval => hart.mtval = value,
        .mepc => hart.mepc = value,
    }
}

fn getRegister(ctx: *anyopaque, vcpu: Backend.VcpuId, reg: Backend.Register) Backend.Error!u64 {
    const self = cast(ctx);
    try self.check(vcpu);
    const one = switch (reg) {
        .riscv64 => |named| named,
        else => return Backend.Error.NoSuchRegister,
    };
    const hart = &self.hart;
    return switch (one) {
        .pc => hart.pc,
        .a0 => hart.get(10),
        .a1 => hart.get(11),
        .mcause => hart.mcause,
        .mtval => hart.mtval,
        .mepc => hart.mepc,
    };
}

/// The base of RAM holds `count` nops. An `addi x0, x0, 0` is 0x0000_0013 by the I-type layout:
/// opcode 0x13 and every other field zero.
fn nops(rig: *Hart.Rig, count: usize) void {
    for (0..count) |index| rig.bus.write(Hart.Rig.base + 4 * index, .word, 0x0000_0013);
}

fn riverOf(rig: *Hart.Rig) River {
    return .{ .hart = rig.hart };
}

test "a river backend has one vcpu and refuses a second" {
    var rig: Hart.Rig = .{};
    rig.init();
    var river = riverOf(&rig);
    const hv = river.backend();

    try testing.expectError(Backend.Error.NoSuchVcpu, hv.run(0));
    try testing.expectEqual(@as(Backend.VcpuId, 0), try hv.addVcpu());
    try testing.expectError(Backend.Error.TooManyVcpus, hv.addVcpu());
    try testing.expectError(Backend.Error.NoSuchVcpu, hv.run(1));
}

test "the six riscv registers reach the hart and another architecture's register is refused" {
    var rig: Hart.Rig = .{};
    rig.init();
    var river = riverOf(&rig);
    const hv = river.backend();
    const id = try hv.addVcpu();

    const all = [_]struct { riscv64.Register, u64 }{
        .{ .pc, 0x8000_1000 },
        .{ .a0, 0x11 },
        .{ .a1, 0x22 },
        .{ .mcause, 0x33 },
        .{ .mtval, 0x44 },
        .{ .mepc, 0x55 },
    };
    for (all) |one| try hv.setRegister(id, .{ .riscv64 = one[0] }, one[1]);
    for (all) |one| try testing.expectEqual(one[1], try hv.getRegister(id, .{ .riscv64 = one[0] }));

    // The names are the registers the architecture gives them: a0 and a1 are x10 and x11.
    try testing.expectEqual(@as(u64, 0x11), river.hart.x[10]);
    try testing.expectEqual(@as(u64, 0x22), river.hart.x[11]);
    try testing.expectEqual(@as(u64, 0x8000_1000), river.hart.pc);
    try testing.expectEqual(@as(u64, 0x33), river.hart.mcause);
    try testing.expectEqual(@as(u64, 0x44), river.hart.mtval);
    try testing.expectEqual(@as(u64, 0x55), river.hart.mepc);

    try testing.expectError(Backend.Error.NoSuchRegister, hv.setRegister(id, .{ .arm64 = .pc }, 9));
    try testing.expectError(Backend.Error.NoSuchRegister, hv.getRegister(id, .{ .arm64 = .pc }));
    try testing.expectError(Backend.Error.NoSuchRegister, hv.setRegister(id, .{ .x86_64 = .rip }, 9));
    try testing.expectError(Backend.Error.NoSuchRegister, hv.getRegister(id, .{ .x86_64 = .rip }));
    // The refused writes touched nothing.
    try testing.expectEqual(@as(u64, 0x8000_1000), try hv.getRegister(id, .{ .riscv64 = .pc }));
    try testing.expectEqual(@as(u64, 0x11), try hv.getRegister(id, .{ .riscv64 = .a0 }));
}

test "a run ends with a quantum exit after exactly quantum instructions" {
    var rig: Hart.Rig = .{};
    rig.init();
    nops(&rig, 32);
    var river = riverOf(&rig);
    river.quantum = 5;
    const hv = river.backend();
    const id = try hv.addVcpu();

    try testing.expectEqual(@as(Backend.Exit, .interrupted), try hv.run(id));
    // Five instructions of four bytes each.
    try testing.expectEqual(@as(u64, Hart.Rig.base + 20), river.hart.pc);
    try testing.expectEqual(@as(u64, 5), river.hart.instret);

    try testing.expectEqual(@as(Backend.Exit, .interrupted), try hv.run(id));
    try testing.expectEqual(@as(u64, Hart.Rig.base + 40), river.hart.pc);
}

test "a wfi ends the run with a wfi exit and the next run carries on past it" {
    var rig: Hart.Rig = .{};
    rig.init();
    // wfi is 0x1050_0073 in the privileged specification.
    rig.bus.write(Hart.Rig.base, .word, 0x1050_0073);
    rig.bus.write(Hart.Rig.base + 4, .word, 0x0000_0013);
    rig.bus.write(Hart.Rig.base + 8, .word, 0x0000_0013);
    var river = riverOf(&rig);
    river.quantum = 2;
    const hv = river.backend();
    const id = try hv.addVcpu();

    try testing.expectEqual(@as(Backend.Exit, .wfi), try hv.run(id));
    try testing.expectEqual(@as(u64, Hart.Rig.base + 4), river.hart.pc);
    try testing.expectEqual(@as(Backend.Exit, .interrupted), try hv.run(id));
    try testing.expectEqual(@as(u64, Hart.Rig.base + 12), river.hart.pc);
}

test "the external line takes a trap only when mie and mstatus allow it" {
    var rig: Hart.Rig = .{};
    rig.init();
    nops(&rig, 32);
    var river = riverOf(&rig);
    river.quantum = 3;
    const hv = river.backend();
    const id = try hv.addVcpu();
    const handler = Hart.Rig.base + 0x400;
    river.hart.mtvec = handler;

    // The line is up, but MEIE and MIE are clear.
    try hv.setInterrupt(id, true);
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0), river.hart.mcause);
    try testing.expectEqual(@as(u64, Hart.Rig.base + 12), river.hart.pc);

    // MEIE alone is not enough in machine mode.
    river.hart.mie = csr.bit(.machine_external);
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0), river.hart.mcause);

    // With both set the next step takes the trap: cause is bit 63 and interrupt number 11.
    river.hart.mstatus |= Hart.status.mie;
    const here = river.hart.pc;
    river.quantum = 1;
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_000b), river.hart.mcause);
    try testing.expectEqual(here, river.hart.mepc);
    try testing.expectEqual(@as(u64, handler), river.hart.pc);
    // The trap cleared MIE, so the line that is still up does not trap again.
    try testing.expectEqual(@as(u64, 0), river.hart.mstatus & Hart.status.mie);
}

test "lowering the external line stops the interrupt" {
    var rig: Hart.Rig = .{};
    rig.init();
    nops(&rig, 8);
    var river = riverOf(&rig);
    river.quantum = 1;
    const hv = river.backend();
    const id = try hv.addVcpu();
    river.hart.mtvec = Hart.Rig.base + 0x400;
    river.hart.mie = csr.bit(.machine_external);
    river.hart.mstatus |= Hart.status.mie;

    try hv.setInterrupt(id, true);
    try hv.setInterrupt(id, false);
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0), river.hart.mcause);
    try testing.expectEqual(@as(u64, Hart.Rig.base + 4), river.hart.pc);
}

test "an mmio completion is a fault because this backend serves the bus itself" {
    var rig: Hart.Rig = .{};
    rig.init();
    var river = riverOf(&rig);
    const hv = river.backend();
    const id = try hv.addVcpu();

    try testing.expectError(Backend.Error.HypervisorFault, hv.completeMmioRead(id, 1));
}

test "a timer the guest armed in the clint arrives, and a later deadline does not" {
    var rig: Hart.Rig = .{};
    rig.init();
    nops(&rig, 64);
    var river = riverOf(&rig);
    var clock: Clock = .{ .hart = &river.hart };
    river.hart.ticks = clock.ticks();
    var clint: device.Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    river.clint = &clint;
    river.quantum = 1;
    const hv = river.backend();
    const id = try hv.addVcpu();
    river.hart.mtvec = Hart.Rig.base + 0x80;
    river.hart.mie = csr.bit(.machine_timer);
    river.hart.mstatus |= Hart.status.mie;

    // A nop costs `Clock.cycles.simple` cycles, so three nops are 42 and the deadline of 50 is
    // due once the fourth has retired.
    clint.mtimecmp[0] = 3 * Clock.cycles.simple + 8;
    for (0..3) |_| _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0), river.hart.mcause);
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0), river.hart.mcause);
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_0007), river.hart.mcause);

    // Moving the deadline away drops the level, so a hart that can take it again does not.
    clint.mtimecmp[0] = std.math.maxInt(u64);
    river.hart.mstatus |= Hart.status.mie;
    river.hart.mcause = 0;
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0), river.hart.mcause);
}

test "a software interrupt from the clint arrives as the machine software interrupt" {
    var rig: Hart.Rig = .{};
    rig.init();
    nops(&rig, 8);
    var river = riverOf(&rig);
    var clock: Clock = .{ .hart = &river.hart };
    var clint: device.Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    river.clint = &clint;
    river.quantum = 1;
    const hv = river.backend();
    const id = try hv.addVcpu();
    river.hart.mtvec = Hart.Rig.base + 0x400;
    river.hart.mie = csr.bit(.machine_software);
    river.hart.mstatus |= Hart.status.mie;

    clint.software[0] = true;
    _ = try hv.run(id);
    try testing.expectEqual(@as(u64, 0x8000_0000_0000_0003), river.hart.mcause);
}

test "an idle hart is carried to its timer rather than waiting an exit at a time" {
    var rig: Hart.Rig = .{};
    rig.init();
    var engine: River = .{ .hart = rig.hart };
    engine.hart.bus = &rig.bus;
    var clock: Clock = .{ .hart = &engine.hart };
    var clint: device.Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    engine.hart.ticks = clock.ticks();
    engine.clint = &clint;
    const hv = engine.backend();
    _ = try hv.addVcpu();

    // A hart that may take the machine timer, waiting on a wfi at the start of RAM.
    engine.hart.mie = csr.bit(.machine_timer);
    engine.hart.mstatus = 1 << 3;
    engine.hart.mtvec = Hart.Rig.base + 0x100;
    // A `wfi` to wait on, and another where the trap lands, so the hart stops there rather than
    // running into memory nobody wrote.
    rig.bus.write(Hart.Rig.base, .word, 0x1050_0073);
    rig.bus.write(Hart.Rig.base + 0x100, .word, 0x1050_0073);
    engine.hart.pc = Hart.Rig.base;

    // One second of this board's time, which is the timebase, and well past any quantum.
    const due = 33_333_333;
    clint.mtimecmp[0] = due;

    const exit = try hv.run(0);

    // The clock reached the deadline and the hart took the timer inside one exit. The trap
    // cleared `MIE`, so the handler's own wait has nothing left to wait for.
    try testing.expectEqual(@as(Backend.Exit, .wfi), exit);
    try std.testing.expect(engine.hart.cycles >= due);
    try testing.expectEqual(csr.interrupt(.machine_timer), engine.hart.mcause);
    // The `wfi` retired before the hart idled, so the trap belongs to the instruction after it.
    try testing.expectEqual(Hart.Rig.base + 4, engine.hart.mepc);
}

test "an idle hart with no timer set still comes back to its caller" {
    var rig: Hart.Rig = .{};
    rig.init();
    var engine: River = .{ .hart = rig.hart };
    engine.hart.bus = &rig.bus;
    var clock: Clock = .{ .hart = &engine.hart };
    var clint: device.Clint = .{ .ticks = clock.ticks(), .harts = 1 };
    engine.hart.ticks = clock.ticks();
    engine.clint = &clint;
    const hv = engine.backend();
    _ = try hv.addVcpu();

    rig.bus.write(Hart.Rig.base, .word, 0x1050_0073);
    engine.hart.pc = Hart.Rig.base;

    // Nobody armed either timer, so there is nothing to be carried to.
    try testing.expectEqual(@as(Backend.Exit, .wfi), try hv.run(0));
    try std.testing.expect(engine.hart.cycles < 33_333_333);
}

test "a device reaches a supervisor guest through the controller's own context" {
    var rig: Hart.Rig = .{};
    rig.init();
    var engine: River = .{ .hart = rig.hart };
    engine.hart.bus = &rig.bus;
    var plic: device.Plic = .{ .sources = 5, .contexts = 2 };
    engine.plic = &plic;
    const hv = engine.backend();
    _ = try hv.addVcpu();

    // A supervisor guest with the external interrupt delegated to it and enabled, waiting on a
    // `wfi` with a handler to land in.
    engine.hart.privilege = .supervisor;
    engine.hart.mideleg = csr.bit(.supervisor_external);
    engine.hart.mie = csr.bit(.supervisor_external);
    engine.hart.mstatus = Hart.status.sie;
    engine.hart.stvec = Hart.Rig.base + 0x200;
    rig.bus.write(Hart.Rig.base, .word, 0x1050_0073);
    rig.bus.write(Hart.Rig.base + 0x200, .word, 0x1050_0073);
    engine.hart.pc = Hart.Rig.base;

    // The uart's source, as the board numbers it, let through to the supervisor context alone.
    const source = 1;
    var gate = plic.device(0x400_0000);
    gate.vtable.write(gate.ctx, device.Plic.reg.priority(source), .word, 1);
    gate.vtable.write(gate.ctx, device.Plic.reg.enable(supervisor_context) + source / 8, .byte, @as(u64, 1) << @intCast(source % 8));
    plic.raise(source);

    _ = try hv.run(0);

    // The guest took it as a supervisor external interrupt, not a machine one. The handler ran
    // its own `wfi`, which retires, so the program counter sits just past it.
    try testing.expectEqual(csr.interrupt(.supervisor_external), engine.hart.scause);
    try testing.expectEqual(Hart.Rig.base + 0x204, engine.hart.pc);
    try testing.expectEqual(Hart.Privilege.supervisor, engine.hart.privilege);
}

test "a wire reaches a supervisor guest through the APLIC and the IMSIC" {
    var rig: Hart.Rig = .{};
    rig.init();
    var imsic: device.Imsic = .{};
    var aplic: device.Aplic = .{ .sources = 8, .imsic = &imsic };
    var window: device.Aplic.Window = .{ .aplic = &aplic, .domain = .supervisor };
    var devices = [_]device.Device{ rig.devices[0], window.device(0xc00_4000) };
    rig.bus.devices = &devices;

    var engine: River = .{ .hart = rig.hart };
    engine.hart.bus = &rig.bus;
    engine.hart.ssaia = true;
    engine.hart.imsic = &imsic;
    engine.imsic = &imsic;
    const hv = engine.backend();
    _ = try hv.addVcpu();

    // The supervisor claims in its handler: `csrrw a0, stopei, x0`, then `wfi`.
    engine.hart.privilege = .supervisor;
    engine.hart.mideleg = csr.bit(.supervisor_external);
    engine.hart.mie = csr.bit(.supervisor_external);
    engine.hart.mstatus = Hart.status.sie;
    engine.hart.stvec = Hart.Rig.base + 0x200;
    rig.bus.write(Hart.Rig.base, .word, 0x1050_0073);
    rig.bus.write(Hart.Rig.base + 0x200, .word, 0x15c0_1573);
    rig.bus.write(Hart.Rig.base + 0x204, .word, 0x1050_0073);
    engine.hart.pc = Hart.Rig.base;

    const at = 0xc00_4000;
    const reg = device.Aplic.reg;
    rig.bus.write(at + reg.domaincfg, .word, 0x100);
    rig.bus.write(at + reg.sourcecfg(1), .word, device.Aplic.Mode.level_high);
    rig.bus.write(at + reg.target(1), .word, 5);
    rig.bus.write(at + reg.setienum, .word, 1);
    try std.testing.expect(imsic.supervisor.write(device.Imsic.select.eie, 1 << 5));
    try std.testing.expect(imsic.supervisor.write(device.Imsic.select.eidelivery, 1));
    aplic.setWire(1, true);

    _ = try hv.run(0);

    try testing.expectEqual(csr.interrupt(.supervisor_external), engine.hart.scause);
    try testing.expectEqual(@as(u64, 0x5_0005), engine.hart.get(10));
    try testing.expectEqual(@as(u64, 0), imsic.supervisor.pending);
}
