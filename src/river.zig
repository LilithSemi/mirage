//! The River machine: the board's devices on a bus, an emulated hart in front of it, and the loop
//! that runs a guest on both. It needs no hypervisor, so it runs on any host.

const std = @import("std");
const core = @import("mirage-core");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const river = @import("mirage-river");
const GuestMemory = @import("mirage-memory").GuestMemory;
const Options = @import("Options.zig");

const platform = riscv64.platform;
const Bus = device.Bus;

const Machine = @This();

/// The context of the controller that drives the hart's machine external line. The next one is the
/// supervisor's.
const machine_context = 0;

/// What goes in the flash. A file that is missing here leaves that part of the flash erased.
pub const Flash = struct {
    /// Fills the whole flash, which is how a board is programmed.
    image: ?[]const u8 = null,
    /// Goes at `platform.fsbl_offset`.
    fsbl: ?[]const u8 = null,
    /// Goes at `platform.firmware_offset`.
    firmware: ?[]const u8 = null,
};

pub const Error = error{
    ImageTooLong,
    FsblTooLong,
    FirmwareTooLong,
    FsblOverlapsFirmware,
    OutOfMemory,
};

soc: platform.Soc,
gpa: std.mem.Allocator,
ram: []u8,
flash_bytes: []u8,
rom_bytes: []u8,
sram_bytes: []u8,
rom: device.Store,
sram: device.Store,
ram_store: device.Store,
flash: device.NorFlash,
clint: device.Clint,
plic: device.Plic,
uart: device.Uart16550,
devices: [max_devices]Bus.Device,
bus: Bus,
cpu: river.River,
clock: river.Clock,
regions: [1]GuestMemory.Region,
memory: GuestMemory,
services: [1]device.Service,
phases: Phases,

const max_devices = 8;

/// What the firmware had run by the time it reached each phase of its boot. The counter that
/// drives the guest's clock is the one that answers here, so a phase costs what it costs in
/// instructions and in the guest's own seconds.
///
/// The lines come from the firmware, and the port already offers every byte the guest says, so
/// nothing in a device has to know about any of this.
pub const Phases = struct {
    const Mark = struct { name: []const u8, line: []const u8 };

    const marks = [_]Mark{
        .{ .name = "first stage", .line = "[fsbl] Weir FSBL" },
        .{ .name = "memory up", .line = "[fsbl] ddr: memtest" },
        .{ .name = "image copied", .line = "[fsbl] jumping to main firmware" },
        .{ .name = "firmware", .line = "[weir] boot hart 0" },
        .{ .name = "tables built", .line = "[acpi] checksums" },
        .{ .name = "sbi up", .line = "[sbi] self-test" },
    };

    /// Enough to hold the longest line, taken from the table so the two cannot drift apart.
    const window_len = longest: {
        var most: usize = 0;
        for (marks) |mark| most = @max(most, mark.line.len);
        break :longest most;
    };

    pub const Count = struct { instructions: u64, cycles: u64 };

    hart: *const river.Hart,
    at: [marks.len]?Count = @splat(null),
    /// The last bytes the guest said, compared whole each time. A position carried along is easy
    /// to get wrong where a line can begin again inside itself.
    window: [window_len]u8 = @splat(0),
    held: usize = 0,

    pub fn echo(self: *Phases) device.Echo {
        return .{ .ctx = self, .byte = Phases.heard };
    }

    fn heard(ctx: *anyopaque, said: u8) void {
        const self: *Phases = @ptrCast(@alignCast(ctx));
        if (self.held < self.window.len) {
            self.window[self.held] = said;
            self.held += 1;
        } else {
            std.mem.copyForwards(u8, self.window[0 .. self.window.len - 1], self.window[1..]);
            self.window[self.window.len - 1] = said;
        }

        for (marks, 0..) |mark, index| {
            if (self.at[index] != null or self.held < mark.line.len) continue;
            if (!std.mem.eql(u8, self.window[self.held - mark.line.len .. self.held], mark.line)) continue;
            self.at[index] = .{ .instructions = self.hart.instret, .cycles = self.hart.cycles };
        }
    }

    /// Whether the guest reached any of them, which is whether there is anything worth printing.
    pub fn any(self: *const Phases) bool {
        for (self.at) |one| if (one != null) return true;
        return false;
    }

    pub fn report(self: *const Phases, say: *std.Io.Writer) !void {
        var before: u64 = 0;
        for (marks, self.at) |mark, stamp| {
            const one = stamp orelse {
                try say.print("  {s: <13} not reached\n", .{mark.name});
                continue;
            };
            const seconds = one.cycles / platform.timebase_hz;
            const millis = (one.cycles % platform.timebase_hz) * 1000 / platform.timebase_hz;
            try say.print("  {s: <13} {d: >9} instructions, {d: >8} in this phase, {d}.{d:0>3} s of guest time\n", .{
                mark.name, one.instructions, one.instructions - before, seconds, millis,
            });
            before = one.instructions;
        }
    }
};

/// The machine is built in place on the heap, because the clock holds the address of the hart and
/// the hart holds the address of the bus. Neither may move afterwards.
pub fn create(gpa: std.mem.Allocator, soc: platform.Soc, flash: Flash, sink: *std.Io.Writer) Error!*Machine {
    const flash_entry = platform.find(soc, "spi-nor").?;
    try fitFlash(flash, flash_entry.len);

    const self = try gpa.create(Machine);
    errdefer gpa.destroy(self);

    const ram = try gpa.alloc(u8, platform.ramBytes(soc));
    errdefer gpa.free(ram);
    @memset(ram, 0);
    const flash_bytes = try gpa.alloc(u8, flash_entry.len);
    errdefer gpa.free(flash_bytes);
    // Flash nobody wrote reads as erased.
    @memset(flash_bytes, 0xff);
    const rom_bytes = try gpa.alloc(u8, platform.find(soc, "maskrom").?.len);
    errdefer gpa.free(rom_bytes);
    @memset(rom_bytes, 0);
    const sram_bytes = try gpa.alloc(u8, platform.find(soc, "sram").?.len);
    errdefer gpa.free(sram_bytes);
    @memset(sram_bytes, 0);

    if (flash.image) |bytes| @memcpy(flash_bytes[0..bytes.len], bytes);
    if (flash.fsbl) |bytes| @memcpy(flash_bytes[platform.fsbl_offset..][0..bytes.len], bytes);
    if (flash.firmware) |bytes| @memcpy(flash_bytes[platform.firmware_offset..][0..bytes.len], bytes);

    self.soc = soc;
    self.gpa = gpa;
    self.ram = ram;
    self.flash_bytes = flash_bytes;
    self.rom_bytes = rom_bytes;
    self.sram_bytes = sram_bytes;
    self.rom = .{ .bytes = rom_bytes, .writable = false };
    self.sram = .{ .bytes = sram_bytes, .writable = true };
    self.ram_store = .{ .bytes = ram, .writable = true };
    self.flash = .{ .store = flash_bytes };
    self.plic = .{ .sources = platform.plic_sources, .contexts = 2 };
    self.uart = .{ .sink = sink };

    // The order matters: the clock reads the hart, the clint reads the clock, and the hart reads the
    // time from the same clock.
    self.cpu = .{ .hart = .{ .bus = &self.bus, .pc = flash_entry.base + platform.fsbl_offset } };
    self.clock = .{ .hart = &self.cpu.hart };
    const ticks = self.clock.ticks();
    self.cpu.hart.ticks = ticks;
    self.clint = .{ .ticks = ticks, .harts = 1 };
    self.cpu.clint = &self.clint;

    var count: usize = 0;
    for (platform.devices(soc)) |entry| {
        const one: Bus.Device = if (std.mem.eql(u8, entry.name, "maskrom"))
            self.rom.device(entry.base)
        else if (std.mem.eql(u8, entry.name, "sram"))
            self.sram.device(entry.base)
        else if (std.mem.eql(u8, entry.name, "clint"))
            self.clint.device(entry.base)
        else if (std.mem.eql(u8, entry.name, "plic"))
            self.plic.device(entry.base)
        else if (std.mem.eql(u8, entry.name, "uart-16550")) wide: {
            var port = self.uart.device(entry.base);
            // The window the board gives is wider than the registers the port answers, and the port
            // ignores the rest.
            port.len = entry.len;
            break :wide port;
        } else if (std.mem.eql(u8, entry.name, "spi-nor"))
            self.flash.device(entry.base, entry.len)
        else
            // The card reader has no model yet, so an access to it faults.
            continue;
        self.devices[count] = one;
        count += 1;
    }
    self.devices[count] = self.ram_store.device(platform.ram_base);
    count += 1;
    self.bus = .{ .devices = self.devices[0..count] };

    self.regions = .{.{ .gpa = platform.ram_base, .len = ram.len, .backing = .{ .shared = ram } }};
    self.memory = .{ .regions = &self.regions };

    const uart_entry = platform.find(soc, "uart-16550").?;
    self.services = .{self.uart.service(uart_entry.irq)};

    self.phases = .{ .hart = &self.cpu.hart };
    self.uart.echo = self.phases.echo();
    return self;
}

pub fn destroy(self: *Machine) void {
    const gpa = self.gpa;
    gpa.free(self.ram);
    gpa.free(self.flash_bytes);
    gpa.free(self.rom_bytes);
    gpa.free(self.sram_bytes);
    gpa.destroy(self);
}

/// Say before the guest starts whether the files fit, rather than cut one short.
fn fitFlash(flash: Flash, window: u64) Error!void {
    if (flash.image) |bytes| if (bytes.len > window) return error.ImageTooLong;
    if (flash.fsbl) |bytes| {
        if (platform.fsbl_offset + bytes.len > window) return error.FsblTooLong;
        if (flash.firmware != null and platform.fsbl_offset + bytes.len > platform.firmware_offset) {
            return error.FsblOverlapsFirmware;
        }
    }
    if (flash.firmware) |bytes| if (platform.firmware_offset + bytes.len > window) return error.FirmwareTooLong;
}

fn plicOf(ctx: *anyopaque) *device.Plic {
    return @ptrCast(@alignCast(ctx));
}

fn signalled(ctx: *anyopaque, cpu: u32) bool {
    _ = cpu;
    return plicOf(ctx).signalled(machine_context);
}

fn raise(ctx: *anyopaque, intid: u32) void {
    plicOf(ctx).raise(intid);
}

fn raiseOn(ctx: *anyopaque, cpu: u32, intid: u32) void {
    _ = cpu;
    plicOf(ctx).raise(intid);
}

fn lower(ctx: *anyopaque, intid: u32) void {
    plicOf(ctx).lower(intid);
}

fn acting(ctx: *anyopaque, cpu: u32) void {
    _ = .{ ctx, cpu };
}

/// The line into the hart, as the shared loop drives it.
pub fn controller(self: *Machine) device.Controller {
    return .{
        .ctx = &self.plic,
        .signalled = signalled,
        .raise = raise,
        .raiseOn = raiseOn,
        .lower = lower,
        .acting = acting,
    };
}

/// Run the guest for at most this many instructions. The shared loop counts exits, and this
/// backend leaves once for each quantum, so the count is the budget divided by the quantum and
/// rounded up.
pub fn go(self: *Machine, instructions: u64, host: ?core.Launch.Host) core.Launch.RunError!core.Launch.Reason {
    const hv = self.cpu.backend();
    if (!self.cpu.added) _ = try hv.addVcpu();
    const quantum: u64 = self.cpu.quantum;
    return core.Launch.run(hv, 0, .{
        .bus = &self.bus,
        .memory = &self.memory,
        .controller = self.controller(),
        .services = &self.services,
        .exits = (instructions + quantum - 1) / quantum,
        .host = host,
    });
}

/// Ends a run when the guest has said what it was waited on to say, or when the time is up.
pub const Watcher = struct {
    heard: *const bool,
    out: ?*std.Io.Writer = null,
    io: ?std.Io = null,
    deadline: ?i96 = null,
    said_it: bool = false,
    timed_out: bool = false,
    turns: u32 = 0,

    pub fn host(self: *Watcher) core.Launch.Host {
        return .{ .ctx = self, .step = step };
    }

    fn step(ctx: *anyopaque) bool {
        const self: *Watcher = @ptrCast(@alignCast(ctx));
        if (self.heard.*) {
            self.said_it = true;
            return false;
        }
        self.turns +%= 1;
        if (self.out) |out| if (self.turns % 512 == 0) out.flush() catch {};
        if (self.deadline) |when| {
            const io = self.io.?;
            if (std.Io.Clock.awake.now(io).nanoseconds > when) {
                self.timed_out = true;
                return false;
            }
        }
        return true;
    }
};

const file_limit: std.Io.Limit = .limited(1 << 30);

/// `mirage run --machine river`. Whatever the guest prints goes to `out` and what this program has
/// to say goes to `say`.
pub fn run(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, say: *std.Io.Writer, options: Options) !void {
    if (try options.complain(say, 1)) return;
    const soc = options.soc() catch {
        try say.writeAll("the soc is ulx3s or arty-s7\n");
        return;
    };

    const spi = options.asked("spi-nor") orelse Options.Device{};
    var loaded: [3]?[]u8 = @splat(null);
    defer for (loaded) |one| if (one) |bytes| gpa.free(bytes);
    const keys = [_][]const u8{ "image", "fsbl", "firmware" };
    for (keys, 0..) |key, index| {
        const path = spi.get(key) orelse continue;
        loaded[index] = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, file_limit) catch |err| {
            try say.print("cannot read {s}: {t}\n", .{ path, err });
            return;
        };
    }
    const flash: Flash = .{ .image = loaded[0], .fsbl = loaded[1], .firmware = loaded[2] };

    const machine = Machine.create(gpa, soc, flash, out) catch |err| {
        try say.print("the flash cannot be filled: {t}\n", .{err});
        return;
    };
    defer machine.destroy();
    machine.uart.watch = options.stop_on orelse &.{};

    var watcher: Watcher = .{
        .heard = &machine.uart.said,
        .out = out,
        .io = io,
        .deadline = if (options.seconds) |limit|
            std.Io.Clock.awake.now(io).nanoseconds + @as(i96, limit) * std.time.ns_per_s
        else
            null,
    };
    const budget = options.exits * machine.cpu.quantum;

    const reason = machine.go(budget, watcher.host()) catch |err| {
        try out.flush();
        try say.print("the guest stopped badly: {t}\n", .{err});
        try stopped(machine, say);
        return;
    };
    _ = reason;
    try out.flush();
    try byPhase(machine, say);
    if (options.stop_on) |text| {
        if (!watcher.said_it) {
            try say.print("the guest never said {s}\n", .{text});
            try stopped(machine, say);
            try say.flush();
            std.process.exit(1);
        }
    }
}

fn stopped(machine: *const Machine, say: *std.Io.Writer) !void {
    const hart = &machine.cpu.hart;
    try say.print("pc={x} mcause={x} mepc={x} mtval={x} instret={d}\n", .{
        hart.pc, hart.mcause, hart.mepc, hart.mtval, hart.instret,
    });
    try byPhase(machine, say);
}

/// What each phase of the boot cost, for whoever is holding a budget for it.
fn byPhase(machine: *const Machine, say: *std.Io.Writer) !void {
    if (!machine.phases.any()) return;
    try say.writeAll("the boot by phase:\n");
    try machine.phases.report(say);
}

const testing = std.testing;

const uart_window = platform.find(.delta_v1_ulx3s, "uart-16550").?;
const sdhci_window = platform.find(.delta_v1_ulx3s, "sdhci").?;
const spi_nor = platform.find(.delta_v1_ulx3s, "spi-nor").?;

/// `lui rd, imm` puts the upper twenty bits in a register: opcode 0x37, rd at bit 7, imm at bit 12.
fn lui(rd: u32, upper: u32) u32 {
    return (upper << 12) | (rd << 7) | 0x37;
}

/// `addi rd, rs1, imm`: opcode 0x13, rd at bit 7, rs1 at bit 15, imm at bit 20.
fn addi(rd: u32, rs1: u32, imm: u32) u32 {
    return (imm << 20) | (rs1 << 15) | (rd << 7) | 0x13;
}

/// `sb rs2, 0(rs1)`: opcode 0x23 with width 0, rs2 at bit 20, rs1 at bit 15.
fn sb(rs2: u32, rs1: u32) u32 {
    return (rs2 << 20) | (rs1 << 15) | 0x23;
}

/// `sw rs2, 0(rs1)`: as `sb` with width 2 at bit 12.
fn sw(rs2: u32, rs1: u32) u32 {
    return (rs2 << 20) | (rs1 << 15) | (2 << 12) | 0x23;
}

const wfi_word: u32 = 0x1050_0073;
/// `jal x0, -4`: a jump back onto the instruction before it.
const jump_back: u32 = 0xffdf_f06f;

fn place(machine: *Machine, at: u64, words: []const u32) void {
    for (words, 0..) |word, index| machine.bus.write(at + 4 * index, .word, word);
}

test "a program in ram prints through the uart and the watch hears it" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{}, &sink.writer);
    defer machine.destroy();

    const word = "ready\n";
    var program: [3 + 2 * word.len + 2]u32 = undefined;
    var used: usize = 0;
    // t0 holds the uart base. The window is 4 KiB aligned, so the upper bits are the whole address.
    program[used] = lui(5, @intCast(uart_window.base >> 12));
    used += 1;
    for (word) |letter| {
        program[used] = addi(6, 0, letter);
        program[used + 1] = sb(6, 5);
        used += 2;
    }
    program[used] = wfi_word;
    program[used + 1] = jump_back;
    used += 2;
    place(machine, platform.ram_base, program[0..used]);
    machine.cpu.hart.pc = platform.ram_base;
    machine.uart.watch = "ready";

    var watcher: Watcher = .{ .heard = &machine.uart.said };
    const reason = try machine.go(1_000_000, watcher.host());

    try testing.expectEqual(core.Launch.Reason.stopped, reason);
    try testing.expect(watcher.said_it);
    try testing.expectEqualSlices(u8, word, sink.written());
}

test "the uart answers across the whole window the board gives it" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{}, &sink.writer);
    defer machine.destroy();

    // The port models eight registers and the board gives it a page, so the last word of the page
    // is inside the window and must not count as an access nobody owns.
    _ = machine.bus.tryRead(uart_window.base + uart_window.len - 4, .word).?;
    try testing.expect(machine.bus.tryWrite(uart_window.base + uart_window.len - 4, .word, 0));
    try testing.expectEqual(@as(u64, 0), machine.bus.unmapped);
    // One byte past the page belongs to the next device on the board, which here is the card reader
    // that has no model, so nothing owns it.
    try testing.expect(machine.bus.tryRead(uart_window.base + uart_window.len, .byte) == null);
}

test "an access to the card reader faults with its address in the trap value" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{}, &sink.writer);
    defer machine.destroy();

    place(machine, platform.ram_base, &.{ lui(5, @intCast(sdhci_window.base >> 12)), sw(0, 5) });
    machine.cpu.hart.pc = platform.ram_base;
    machine.cpu.quantum = 2;
    _ = machine.go(2, null) catch |err| try testing.expectEqual(error.ExitsExhausted, err);

    // Cause 7 is a store access fault in the privileged specification.
    try testing.expectEqual(@as(u64, 7), machine.cpu.hart.mcause);
    try testing.expectEqual(@as(u64, sdhci_window.base), machine.cpu.hart.mtval);
    try testing.expectEqual(@as(u64, platform.ram_base + 4), machine.cpu.hart.mepc);
}

test "the flash is erased where nobody wrote and holds each file where it was put" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{
        .fsbl = "first",
        .firmware = "second",
    }, &sink.writer);
    defer machine.destroy();

    const at = spi_nor.base;
    try testing.expectEqual(@as(u64, 0xff), machine.bus.read(at, .byte));
    try testing.expectEqual(@as(u64, 0xff), machine.bus.read(at + spi_nor.len - 1, .byte));
    try testing.expectEqual(@as(u64, 'f'), machine.bus.read(at + platform.fsbl_offset, .byte));
    try testing.expectEqual(@as(u64, 't'), machine.bus.read(at + platform.fsbl_offset + 4, .byte));
    try testing.expectEqual(@as(u64, 's'), machine.bus.read(at + platform.firmware_offset, .byte));
    try testing.expectEqual(@as(u64, 'd'), machine.bus.read(at + platform.firmware_offset + 5, .byte));
    // The first stage is where the hart starts.
    try testing.expectEqual(at + platform.fsbl_offset, machine.cpu.hart.pc);
}

test "an image fills the flash from its start and a part laid over it wins" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{
        .image = "abcd",
        .fsbl = "Z",
    }, &sink.writer);
    defer machine.destroy();

    try testing.expectEqual(@as(u64, 'a'), machine.bus.read(spi_nor.base, .byte));
    try testing.expectEqual(@as(u64, 'd'), machine.bus.read(spi_nor.base + 3, .byte));
    try testing.expectEqual(@as(u64, 0xff), machine.bus.read(spi_nor.base + 4, .byte));
    try testing.expectEqual(@as(u64, 'Z'), machine.bus.read(spi_nor.base + platform.fsbl_offset, .byte));
}

test "a file that does not fit is refused before the guest starts" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const window = spi_nor.len;
    const big = try testing.allocator.alloc(u8, window + 1);
    defer testing.allocator.free(big);

    try testing.expectError(error.ImageTooLong, Machine.create(testing.allocator, .delta_v1_ulx3s, .{ .image = big }, &sink.writer));
    // One byte past the end from its offset, though shorter than the window.
    const past = big[0 .. window - platform.fsbl_offset + 1];
    try testing.expectError(error.FsblTooLong, Machine.create(testing.allocator, .delta_v1_ulx3s, .{ .fsbl = past }, &sink.writer));
    const past_firmware = big[0 .. window - platform.firmware_offset + 1];
    try testing.expectError(error.FirmwareTooLong, Machine.create(testing.allocator, .delta_v1_ulx3s, .{ .firmware = past_firmware }, &sink.writer));
    // A first stage that runs into the main firmware would lose its tail in silence.
    const overlap = big[0 .. platform.firmware_offset - platform.fsbl_offset + 1];
    try testing.expectError(error.FsblOverlapsFirmware, Machine.create(testing.allocator, .delta_v1_ulx3s, .{
        .fsbl = overlap,
        .firmware = "x",
    }, &sink.writer));

    // A file that ends exactly at the end of the window fits.
    const exact = big[0 .. window - platform.firmware_offset];
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{ .firmware = exact }, &sink.writer);
    machine.destroy();
}

test "weir's first stage prints its banner from a flash image" {
    const path = @import("river-options").flash;
    if (path.len == 0) return error.SkipZigTest;

    const image = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, file_limit);
    defer testing.allocator.free(image);

    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{ .image = image }, &sink.writer);
    defer machine.destroy();
    // The first line the first stage prints is its own string, which is what a gate may expect.
    machine.uart.watch = "Weir FSBL: DDR bring-up + main load";

    var watcher: Watcher = .{ .heard = &machine.uart.said };
    const reason = machine.go(gate_instructions, watcher.host()) catch |err| {
        std.debug.print("pc={x} mcause={x} mtval={x}\n{s}\n", .{
            machine.cpu.hart.pc, machine.cpu.hart.mcause, machine.cpu.hart.mtval, sink.written(),
        });
        return err;
    };
    try testing.expectEqual(core.Launch.Reason.stopped, reason);
    try testing.expect(watcher.said_it);
}

/// Instructions the firmware gate may use. Weir reaches its first line within a few thousand.
const gate_instructions: u64 = 50_000_000;

test "weir's firmware reaches its self test and then faults at the card reader" {
    const path = @import("river-options").flash;
    if (path.len == 0) return error.SkipZigTest;

    const image = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, file_limit);
    defer testing.allocator.free(image);

    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{ .image = image }, &sink.writer);
    defer machine.destroy();
    // The firmware prints this through a call into machine mode and back, so hearing it means the
    // trap vector, the call and the return all worked.
    machine.uart.watch = "console_putchar('Y') via ecall -> Y";

    var watcher: Watcher = .{ .heard = &machine.uart.said };
    const reason = try machine.go(gate_instructions * 10, watcher.host());
    try testing.expectEqual(core.Launch.Reason.stopped, reason);

    // The board has no card reader model, so the firmware's next step is an access nobody owns. The
    // firmware then sits in its own trap handler until the budget ends, which is what ends this run.
    try testing.expectError(error.ExitsExhausted, machine.go(gate_instructions, null));
    try testing.expectEqual(@as(u64, 7), machine.cpu.hart.mcause);
    try testing.expectEqual(@as(u64, sdhci_window.base), machine.cpu.hart.mtval);

    // Every phase of the boot was reached, and each one costs more instructions than the last.
    var before: u64 = 0;
    for (machine.phases.at) |stamp| {
        const one = stamp orelse return error.TestUnexpectedResult;
        try testing.expect(one.instructions > before);
        before = one.instructions;
    }
}

test "a phase is stamped with what the guest had run when it said the line" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try Machine.create(testing.allocator, .delta_v1_ulx3s, .{}, &sink.writer);
    defer machine.destroy();

    // The first two lines of the real boot, in order, with a gap of instructions between them.
    const first = Phases.marks[0].line;
    const second = Phases.marks[1].line;
    const text = first ++ "\n" ++ second ++ "\n";

    var program: [3 + 2 * text.len + 2]u32 = undefined;
    var used: usize = 0;
    program[used] = lui(5, @intCast(uart_window.base >> 12));
    used += 1;
    for (text) |letter| {
        program[used] = addi(6, 0, letter);
        program[used + 1] = sb(6, 5);
        used += 2;
    }
    program[used] = wfi_word;
    program[used + 1] = jump_back;
    used += 2;
    place(machine, platform.ram_base, program[0..used]);
    machine.cpu.hart.pc = platform.ram_base;
    machine.uart.watch = second;

    var watcher: Watcher = .{ .heard = &machine.uart.said };
    _ = try machine.go(1_000_000, watcher.host());

    try testing.expect(machine.phases.any());
    const one = machine.phases.at[0].?;
    const two = machine.phases.at[1].?;
    // Each letter costs the two instructions the program spends on it, so the second line is
    // stamped later than the first by at least twice the letters between them.
    try testing.expect(two.instructions >= one.instructions + 2 * (second.len + 1));
    try testing.expect(two.cycles > one.cycles);
    // A line the program never printed has no count, rather than a zero that reads like one.
    for (machine.phases.at[2..]) |later| try testing.expectEqual(@as(?Phases.Count, null), later);
}
