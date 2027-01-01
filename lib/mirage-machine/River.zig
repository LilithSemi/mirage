//! The River machine: the board's devices on a bus, an emulated hart in front of it, and the loop
//! that runs a guest on both. It needs no hypervisor, so it runs on any host.

const std = @import("std");
const core = @import("mirage-core");
const device = @import("mirage-device");
const riscv64 = @import("mirage-riscv64");
const river = @import("mirage-river");
const Jit = @import("mirage-jit").River;
const GuestMemory = @import("mirage-memory").GuestMemory;

const Board = riscv64.Board;
const Bus = device.Bus;

const Machine = @This();

pub const Albion = @import("River/Albion.zig");

/// What the board is given. A flash file that is missing leaves that part of the flash erased, and
/// no card leaves the slot empty.
pub const Media = struct {
    /// Fills the whole flash, which is how a board is programmed.
    image: ?[]const u8 = null,
    /// Goes at the `river-fsbl` partition.
    fsbl: ?[]const u8 = null,
    /// Goes at the `river-firmware` partition.
    firmware: ?[]const u8 = null,
    /// The raw card in the reader. A card of a whole number of `card_unit` is used where it is, so
    /// it holds what the guest writes. A shorter one is copied and padded with zeros.
    card: ?[]u8 = null,
    /// Goes in the mask ROM, and the hart then starts there. With none it starts at `river-fsbl`.
    rom: ?[]const u8 = null,
    /// The Albion enclave beside the hart.
    albion: ?Albion.Config = null,
};

pub const Error = error{
    ImageTooLong,
    FsblTooLong,
    FirmwareTooLong,
    FsblOverlapsFirmware,
    NoFirmwarePartition,
    NoCardReader,
    NoMaskRom,
    RomTooLong,
    AlbionOverlaps,
    OutOfMemory,
} || Board.Error || Albion.Enclave.Error;

/// What the device tree says this board is.
layout: Board,
gpa: std.mem.Allocator,
ram: []u8,
flash_bytes: []u8,
rom_bytes: []u8,
sram_bytes: []u8,
card_bytes: []u8,
card_owned: bool,
rom: device.Store,
sram: device.Store,
ram_store: device.Store,
flash: device.NorFlash,
clint: device.Clint,
plic: device.Plic,
/// An AIA board uses these three in place of the PLIC.
imsic: device.Imsic,
aplic: device.Aplic,
domains: [2]device.Aplic.Window,
uart: device.Uart16550,
sdio: device.Sdio,
ctrl_proto: device.CtrlProto,
reset: device.ResetController,
display: device.ScanoutDisplay,
flash_port: device.FlashPort,
/// How often the guest has reset the machine.
restarts: u32,
spd_bytes: [Board.spd_info_len]u8,
spd_info: device.Store,
devices: [Board.max_entries + 3]Bus.Device,
bus: Bus,
cpu: river.River,
clock: river.Clock,
/// Where the hart starts after a reset.
reset_vector: u64,
albion: ?*Albion,
regions: [1]GuestMemory.Region,
memory: GuestMemory,
services: [2]device.Service,
service_count: usize,
windows: [4]Jit.Window,
window_count: usize,
jit: Jit,

/// The card reader counts a card in units of 1024 blocks, so a card image is padded to that.
const card_block = 512;
pub const card_unit = 1024 * card_block;

/// The machine is built in place on the heap, because the clock holds the address of the hart and
/// the hart holds the address of the bus. Neither may move afterwards.
pub fn create(gpa: std.mem.Allocator, blob: []const u8, media: Media, sink: *std.Io.Writer) Error!*Machine {
    const layout = try Board.parse(blob);
    const flash_window = layout.find(.flash).?.window;
    const sdhci_entry = layout.find(.sdhci);
    if (media.card != null and sdhci_entry == null) return error.NoCardReader;
    try fitFlash(media, &layout);
    if (media.rom) |bytes| {
        const mask = layout.find(.maskrom) orelse return error.NoMaskRom;
        if (bytes.len > mask.window.len) return error.RomTooLong;
    }

    const self = try gpa.create(Machine);
    errdefer gpa.destroy(self);

    const ram = try gpa.alloc(u8, layout.ram.len);
    errdefer gpa.free(ram);
    @memset(ram, 0);
    const flash_bytes = try gpa.alloc(u8, flash_window.len);
    errdefer gpa.free(flash_bytes);
    // Flash nobody wrote reads as erased.
    @memset(flash_bytes, 0xff);
    const rom_bytes = try gpa.alloc(u8, if (layout.find(.maskrom)) |one| one.window.len else 0);
    errdefer gpa.free(rom_bytes);
    @memset(rom_bytes, 0);
    if (media.rom) |bytes| @memcpy(rom_bytes[0..bytes.len], bytes);
    const sram_bytes = try gpa.alloc(u8, if (layout.find(.sram)) |one| one.window.len else 0);
    errdefer gpa.free(sram_bytes);
    @memset(sram_bytes, 0);
    const card_len = if (media.card) |bytes| std.mem.alignForward(usize, bytes.len, card_unit) else 0;
    const in_place = if (media.card) |bytes| bytes.len == card_len else false;
    const card_bytes = if (in_place) media.card.? else try gpa.alloc(u8, card_len);
    errdefer if (!in_place) gpa.free(card_bytes);
    if (!in_place) {
        @memset(card_bytes, 0);
        if (media.card) |bytes| @memcpy(card_bytes[0..bytes.len], bytes);
    }

    if (media.image) |bytes| @memcpy(flash_bytes[0..bytes.len], bytes);
    if (media.fsbl) |bytes| @memcpy(flash_bytes[layout.fsbl_offset..][0..bytes.len], bytes);
    if (media.firmware) |bytes| @memcpy(flash_bytes[layout.firmware_offset.?..][0..bytes.len], bytes);

    self.layout = layout;
    self.gpa = gpa;
    self.ram = ram;
    self.flash_bytes = flash_bytes;
    self.rom_bytes = rom_bytes;
    self.sram_bytes = sram_bytes;
    self.card_bytes = card_bytes;
    self.card_owned = !in_place;
    self.rom = .{ .bytes = rom_bytes, .writable = false };
    self.sram = .{ .bytes = sram_bytes, .writable = true };
    self.ram_store = .{ .bytes = ram, .writable = true };
    self.flash = .{ .store = flash_bytes };
    self.resetControllers();
    self.uart = .{ .sink = sink, .shift = if (layout.find(.uart)) |one| one.shift else 0 };
    self.display = .{ .mode = layout.screen };
    self.flash_port = .{ .flash = flash_bytes, .partition_count = layout.partition_count };
    @memcpy(self.flash_port.partitions[0..layout.partition_count], layout.partitions[0..layout.partition_count]);
    self.reset = .{};
    self.restarts = 0;
    self.ctrl_proto = .{};
    const name_len = @min(layout.model.len, self.ctrl_proto.soc_name.len - 1);
    @memcpy(self.ctrl_proto.soc_name[0..name_len], layout.model[0..name_len]);
    // The read of the memory module ended and nothing answered, because there is no module. The
    // firmware then keeps the size the tree gives.
    self.spd_bytes = @splat(0);
    std.mem.writeInt(u32, self.spd_bytes[0..4], 0x9, .little);
    self.spd_info = .{ .bytes = &self.spd_bytes, .writable = false };
    self.sdio = .{ .blocks = card_bytes.len / card_block, .image = card_bytes, .memory = &self.memory };

    self.reset_vector = if (media.rom != null) layout.find(.maskrom).?.window.base else flash_window.base + layout.fsbl_offset;

    // The order matters: the clock reads the hart, the clint reads the clock, and the hart reads the
    // time from the same clock.
    self.cpu = .{ .hart = .{ .bus = &self.bus, .pc = self.reset_vector } };
    self.clock = .{ .hart = &self.cpu.hart };
    const ticks = self.clock.ticks();
    self.cpu.hart.ticks = ticks;
    self.clint = .{ .ticks = ticks, .harts = 1 };
    self.cpu.clint = &self.clint;
    self.wireHart();

    self.service_count = 0;
    self.window_count = 0;
    self.addWindow(.{ .base = layout.ram.base, .bytes = ram });
    var count: usize = 0;
    for (layout.entries[0..layout.count]) |entry| {
        const base = entry.window.base;
        self.devices[count] = switch (entry.kind) {
            .maskrom => rom: {
                self.addWindow(.{ .base = base, .bytes = rom_bytes, .writable = false });
                break :rom self.rom.device(base);
            },
            .sram => sram: {
                self.addWindow(.{ .base = base, .bytes = sram_bytes });
                break :sram self.sram.device(base);
            },
            .flash => flash: {
                self.addWindow(.{ .base = base, .bytes = flash_bytes, .writable = false });
                break :flash self.flash.device(base, entry.window.len);
            },
            .clint => self.clint.device(base),
            .ctrl_proto => self.ctrl_proto.device(base),
            .spd_info => self.spd_info.device(base),
            .reset => self.reset.device(base),
            .display => self.display.device(base),
            .flash_port => self.flash_port.device(base),
            .plic => self.plic.device(base),
            .aplic_machine => self.domains[0].device(base),
            .aplic_supervisor => self.domains[1].device(base),
            .imsic_machine => self.imsic.device(.machine, base),
            .imsic_supervisor => self.imsic.device(.supervisor, base),
            .uart => wide: {
                self.addService(self.uart.service(entry.irq));
                var port = self.uart.device(base);
                // The window the board gives is wider than the registers the port answers, and the
                // port ignores the rest.
                port.len = entry.window.len;
                break :wide port;
            },
            .sdhci => sdhci: {
                self.addService(self.sdio.service(entry.irq));
                break :sdhci self.sdio.device(base);
            },
        };
        count += 1;
    }
    self.devices[count] = self.ram_store.device(layout.ram.base);
    count += 1;

    self.albion = null;
    errdefer if (self.albion) |enclave| enclave.destroy();
    if (media.albion) |config| {
        const enclave = try Albion.create(gpa, config, layout.ram.base, ram);
        self.albion = enclave;
        for ([_]Bus.Device{ enclave.bootPort(), enclave.window() }) |port| {
            for (self.devices[0..count]) |other| {
                if (port.base < other.base +| other.len and other.base < port.base +| port.len) {
                    return error.AlbionOverlaps;
                }
            }
            self.devices[count] = port;
            count += 1;
        }
    }
    self.bus = .{ .devices = self.devices[0..count] };

    self.regions = .{.{ .gpa = layout.ram.base, .len = ram.len, .backing = .{ .shared = ram } }};
    self.memory = .{ .regions = &self.regions };

    self.jit = .{ .allocator = gpa, .windows = self.windows[0..self.window_count] };
    self.cpu.engine = self.jit.engine();

    return self;
}

fn resetControllers(self: *Machine) void {
    const layout = &self.layout;
    self.plic = .{ .sources = layout.sources, .contexts = 2 };
    self.imsic = .{};
    self.aplic = .{ .sources = layout.sources, .imsic = &self.imsic };
    if (layout.aia) {
        self.aplic.machine_files = layout.find(.imsic_machine).?.window.base;
        self.aplic.supervisor_files = layout.find(.imsic_supervisor).?.window.base;
    }
    self.domains = .{
        .{ .aplic = &self.aplic, .domain = .machine },
        .{ .aplic = &self.aplic, .domain = .supervisor },
    };
}

/// Give the hart and its backend the parts of the controller that the board has.
fn wireHart(self: *Machine) void {
    self.cpu.hart.ssaia = self.layout.ssaia;
    if (self.layout.aia) {
        self.cpu.imsic = &self.imsic;
        self.cpu.hart.imsic = &self.imsic;
    } else {
        self.cpu.plic = &self.plic;
    }
}

fn addWindow(self: *Machine, window: Jit.Window) void {
    self.windows[self.window_count] = window;
    self.window_count += 1;
}

fn addService(self: *Machine, service: device.Service) void {
    self.services[self.service_count] = service;
    self.service_count += 1;
}

/// Run the guest one instruction at a time from here on. A test holds the compiled blocks to
/// what this does.
pub fn interpret(self: *Machine) void {
    self.cpu.engine = null;
}

pub fn destroy(self: *Machine) void {
    self.jit.deinit();
    if (self.albion) |enclave| enclave.destroy();
    const gpa = self.gpa;
    gpa.free(self.ram);
    gpa.free(self.flash_bytes);
    gpa.free(self.rom_bytes);
    gpa.free(self.sram_bytes);
    if (self.card_owned) gpa.free(self.card_bytes);
    gpa.destroy(self);
}

/// Say before the guest starts whether the files fit, rather than cut one short.
fn fitFlash(flash: Media, layout: *const Board) Error!void {
    const window = layout.find(.flash).?.window.len;
    if (flash.image) |bytes| if (bytes.len > window) return error.ImageTooLong;
    if (flash.firmware) |bytes| {
        const at = layout.firmware_offset orelse return error.NoFirmwarePartition;
        if (bytes.len > window - at) return error.FirmwareTooLong;
    }
    if (flash.fsbl) |bytes| {
        if (bytes.len > window - layout.fsbl_offset) return error.FsblTooLong;
        if (flash.firmware != null and layout.firmware_offset.? > layout.fsbl_offset and
            bytes.len > layout.firmware_offset.? - layout.fsbl_offset)
        {
            return error.FsblOverlapsFirmware;
        }
    }
}

fn machineOf(ctx: *anyopaque) *Machine {
    return @ptrCast(@alignCast(ctx));
}

fn signalled(ctx: *anyopaque, cpu: u32) bool {
    _ = cpu;
    const self = machineOf(ctx);
    if (self.layout.aia) return self.imsic.machine.line() or self.imsic.supervisor.line();
    return self.plic.signalled(river.River.machine_context);
}

fn setLine(ctx: *anyopaque, intid: u32, level: bool) void {
    const self = machineOf(ctx);
    if (self.layout.aia) return self.aplic.setWire(intid, level);
    if (level) self.plic.raise(intid) else self.plic.lower(intid);
}

fn raise(ctx: *anyopaque, intid: u32) void {
    setLine(ctx, intid, true);
}

fn raiseOn(ctx: *anyopaque, cpu: u32, intid: u32) void {
    _ = cpu;
    setLine(ctx, intid, true);
}

fn lower(ctx: *anyopaque, intid: u32) void {
    setLine(ctx, intid, false);
}

fn acting(ctx: *anyopaque, cpu: u32) void {
    _ = .{ ctx, cpu };
}

/// The line into the hart, as the shared loop drives it.
pub fn controller(self: *Machine) device.Controller {
    return .{
        .ctx = self,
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
    var gate: Gate = .{ .machine = self, .next = host };
    while (true) {
        const reason = try core.Launch.run(hv, 0, .{
            .bus = &self.bus,
            .memory = &self.memory,
            .controller = self.controller(),
            .services = self.services[0..self.service_count],
            .exits = (instructions + quantum - 1) / quantum,
            .host = .{ .ctx = &gate, .step = Gate.step },
        });
        if (!self.reset.asked) return reason;
        self.restart();
    }
}

/// Stops the run loop when the guest asks for a reset, and asks the caller's host otherwise.
const Gate = struct {
    machine: *Machine,
    next: ?core.Launch.Host,

    fn step(ctx: *anyopaque) bool {
        const self: *Gate = @ptrCast(@alignCast(ctx));
        if (self.machine.reset.asked) return false;
        if (self.next) |next| if (!next.step(next.ctx)) return false;
        return self.machine.turnEnclave(self.next);
    }
};

/// Give the enclave its turn. While it holds the hart, only the enclave runs. Returns false to
/// end the run.
fn turnEnclave(self: *Machine, host: ?core.Launch.Host) bool {
    const albion = self.albion orelse return true;
    _ = albion.enclave.run(self.cpu.quantum);
    if (!albion.enclave.boot.hold) return true;
    while (albion.enclave.boot.hold) {
        // A held hart sends nothing, so an enclave that waits for it waits always.
        if (!albion.enclave.run(self.cpu.quantum)) {
            albion.say.writeAll("albion: holds the hart and waits for it\n") catch {};
            return false;
        }
        if (host) |next| if (!next.step(next.ctx)) return false;
    }
    self.resetHart();
    return true;
}

fn resetHart(self: *Machine) void {
    self.cpu.hart = .{ .bus = &self.bus, .pc = self.reset_vector, .ticks = self.clock.ticks() };
    self.wireHart();
}

/// Put the hart and the devices back as they are after a reset. Memory and the card keep what
/// they hold, as on the board.
fn restart(self: *Machine) void {
    if (self.albion) |albion| albion.enclave.reset();
    self.clint = .{ .ticks = self.clock.ticks(), .harts = 1 };
    self.resetControllers();
    self.resetHart();
    const sink = self.uart.sink;
    const watch = self.uart.watch;
    const said = self.uart.said;
    self.uart = .{ .sink = sink, .shift = self.uart.shift, .watch = watch, .said = said };
    self.sdio = .{ .blocks = self.sdio.blocks, .image = self.card_bytes, .memory = &self.memory };
    self.display = .{ .mode = self.layout.screen };
    // A reset is the only thing that unlocks a partition.
    self.flash_port.lock_mask = 0;
    self.flash_port.claimed = false;
    self.flash_port.status = 0;
    self.reset.take();
    self.restarts += 1;
}

/// Ends a run when the guest has said what it was waited on to say, or when the time is up.
pub const Watcher = struct {
    heard: *const bool,
    out: ?*std.Io.Writer = null,
    io: ?std.Io = null,
    deadline: ?i96 = null,
    /// The port that takes what somebody types, where a person is driving this run.
    port: ?*device.Uart16550 = null,
    /// Where the bytes for `port` come from. It must not wait.
    keys: ?*const fn (into: []u8) []const u8 = null,
    /// A byte from `keys` that ends the run and is not passed on.
    farewell: ?u8 = null,
    said_it: bool = false,
    timed_out: bool = false,
    quit: bool = false,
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
        if (self.port) |port| {
            // The console is pumped here because this is the one place between exits that runs on
            // the thread the guest runs on. A read that waited would stop the guest.
            if (self.out) |out| out.flush() catch {};
            var typed: [device.Uart16550.input_room]u8 = undefined;
            const got = if (self.keys) |keys| keys(&typed) else typed[0..0];
            if (got.len > 0) {
                if (if (self.farewell) |byte| std.mem.indexOfScalar(u8, got, byte) else null) |end| {
                    _ = port.hears(got[0..end]);
                    self.quit = true;
                    return false;
                }
                _ = port.hears(got);
            }
        }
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

const testing = std.testing;

const file_limit: std.Io.Limit = .limited(1 << 30);

/// Where the sample tree puts things.
const ram_base = 0x8000_0000;
const uart_window: Board.Window = .{ .base = 0x1000_0000, .len = 0x1000 };
const sdhci_window: Board.Window = .{ .base = 0x1000_1000, .len = 0x1000 };
const spi_nor: Board.Window = .{ .base = 0x2000_0000, .len = 16 * 1024 * 1024 };
const fsbl_offset = 0x30_0000;
const firmware_offset = 0x40_0000;

fn testMachine(shape: Board.Sample, media: Media, sink: *std.Io.Writer) !*Machine {
    const blob = try Board.sample(testing.allocator, shape);
    defer testing.allocator.free(blob);
    const machine = try Machine.create(testing.allocator, blob, media, sink);
    // The names point into the blob, which is gone when this returns.
    machine.layout.skipped_count = 0;
    return machine;
}

/// The board of the tree `-Ddtb=` names, for the gates that boot a real image.
fn gateMachine(media: Media, sink: *std.Io.Writer) !*Machine {
    const path = @import("river-options").dtb;
    const blob = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, file_limit);
    defer testing.allocator.free(blob);
    const machine = try Machine.create(testing.allocator, blob, media, sink);
    machine.layout.skipped_count = 0;
    return machine;
}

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
    const machine = try testMachine(.{}, .{}, &sink.writer);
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
    place(machine, ram_base, program[0..used]);
    machine.cpu.hart.pc = ram_base;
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
    const machine = try testMachine(.{}, .{}, &sink.writer);
    defer machine.destroy();

    // The port models eight registers and the board gives it a page, so the last word of the page
    // is inside the window and must not count as an access nobody owns.
    _ = machine.bus.tryRead(uart_window.base + uart_window.len - 4, .word).?;
    try testing.expect(machine.bus.tryWrite(uart_window.base + uart_window.len - 4, .word, 0));
    try testing.expectEqual(@as(u64, 0), machine.bus.unmapped);
    // One byte past the page is the first byte of the card reader, so the wider window stops where
    // the next device begins.
    try testing.expectEqual(sdhci_window.base, uart_window.base + uart_window.len);
    try testing.expect(machine.bus.tryRead(uart_window.base + uart_window.len, .byte) != null);
}

test "a store from the hart reaches the card reader without a trap" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try testMachine(.{}, .{}, &sink.writer);
    defer machine.destroy();

    // t0 holds the base of the reader and t1 holds 1, which the first register takes as enable.
    place(machine, ram_base, &.{ lui(5, @intCast(sdhci_window.base >> 12)), addi(6, 0, 1), sw(6, 5) });
    machine.cpu.hart.pc = ram_base;
    machine.cpu.quantum = 3;
    _ = machine.go(3, null) catch |err| try testing.expectEqual(error.ExitsExhausted, err);

    try testing.expectEqual(@as(u64, 0), machine.cpu.hart.mcause);
    try testing.expectEqual(@as(u64, 1), machine.bus.read(sdhci_window.base + device.Sdio.reg.ctrl, .word));
}

test "the card reader answers its whole window and sees a card only when one is given" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    var short = "abc".*;
    defer sink.deinit();
    const empty = try testMachine(.{}, .{}, &sink.writer);
    defer empty.destroy();
    const full = try testMachine(.{}, .{ .card = &short }, &sink.writer);
    defer full.destroy();

    const status = sdhci_window.base + device.Sdio.reg.status;
    try testing.expectEqual(@as(u64, 0), empty.bus.read(status, .word));
    try testing.expectEqual(@as(u64, 1), full.bus.read(status, .word));
    _ = full.bus.tryRead(sdhci_window.base + sdhci_window.len - 4, .word).?;
    try testing.expectEqual(@as(u64, 0), full.bus.unmapped);
    try testing.expect(full.bus.tryRead(sdhci_window.base + sdhci_window.len, .byte) == null);
    // The reader and the board agree on how wide the window is.
    try testing.expectEqual(@as(u64, device.Sdio.len), sdhci_window.len);
}

/// Send one command to the card reader the way the driver does: clear the flags, set the
/// argument, write CMD. What the reader raised comes back.
fn command(machine: *Machine, index: u32, arg: u32, flags: u32) u32 {
    const reg = device.Sdio.reg;
    machine.bus.write(sdhci_window.base + reg.int_status, .word, device.Sdio.int.mask);
    machine.bus.write(sdhci_window.base + reg.cmd_arg, .word, arg);
    machine.bus.write(sdhci_window.base + reg.cmd, .word, index | flags);
    return @intCast(machine.bus.read(sdhci_window.base + reg.int_status, .word));
}

test "a block read through the bus lands in guest memory and a write changes the card" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    // Block 3 of the card holds a word the test chose, and the padding past the file is zero.
    const file = try testing.allocator.alloc(u8, 4 * 512);
    defer testing.allocator.free(file);
    @memset(file, 0);
    std.mem.writeInt(u32, file[3 * 512 ..][0..4], 0x600d_cafe, .little);
    const machine = try testMachine(.{}, .{ .card = file }, &sink.writer);
    defer machine.destroy();

    const reg = device.Sdio.reg;
    const base = sdhci_window.base;
    const short = 1 << 6;
    const long = 2 << 6;
    machine.bus.write(base + reg.ctrl, .word, 1);
    _ = command(machine, 0, 0, 0);
    _ = command(machine, 8, 0x1aa, short);
    var tries: u32 = 0;
    while (tries < 4) : (tries += 1) {
        _ = command(machine, 55, 0, short);
        _ = command(machine, 41, 0x40ff_8000, short);
        if (machine.bus.read(base + reg.resp0, .word) & (1 << 31) != 0) break;
    } else return error.TestUnexpectedResult;
    _ = command(machine, 2, 0, long);
    _ = command(machine, 3, 0, short);
    const rca: u32 = @intCast(machine.bus.read(base + reg.resp0, .word) >> 16);
    _ = command(machine, 7, rca << 16, 3 << 6);

    const buffer = ram_base + 0x1000;
    machine.bus.write(base + reg.adma_addr, .word, buffer);
    machine.bus.write(base + reg.blk_size, .word, 512);
    machine.bus.write(base + reg.blk_count, .word, 1);
    const raised = command(machine, 17, 3, short | (1 << 8) | (1 << 9) | (1 << 10));
    try testing.expectEqual(@as(u32, 0x03), raised);
    try testing.expectEqual(@as(u64, 0x600d_cafe), machine.bus.read(buffer, .word));

    // A write of that buffer to block 1000 changes the card, and a guest reads it back.
    machine.bus.write(buffer, .word, 0x1234_5678);
    const wrote = command(machine, 24, 1000, short | (1 << 8) | (1 << 10));
    try testing.expectEqual(@as(u32, 0x03), wrote);
    try testing.expectEqual(@as(u32, 0x1234_5678), std.mem.readInt(u32, machine.card_bytes[1000 * 512 ..][0..4], .little));
}

test "the flash is erased where nobody wrote and holds each file where it was put" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try testMachine(.{}, .{
        .fsbl = "first",
        .firmware = "second",
    }, &sink.writer);
    defer machine.destroy();

    const at = spi_nor.base;
    try testing.expectEqual(@as(u64, 0xff), machine.bus.read(at, .byte));
    try testing.expectEqual(@as(u64, 0xff), machine.bus.read(at + spi_nor.len - 1, .byte));
    try testing.expectEqual(@as(u64, 'f'), machine.bus.read(at + fsbl_offset, .byte));
    try testing.expectEqual(@as(u64, 't'), machine.bus.read(at + fsbl_offset + 4, .byte));
    try testing.expectEqual(@as(u64, 's'), machine.bus.read(at + firmware_offset, .byte));
    try testing.expectEqual(@as(u64, 'd'), machine.bus.read(at + firmware_offset + 5, .byte));
    // The first stage is where the hart starts.
    try testing.expectEqual(at + fsbl_offset, machine.cpu.hart.pc);
}

test "an image fills the flash from its start and a part laid over it wins" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try testMachine(.{}, .{
        .image = "abcd",
        .fsbl = "Z",
    }, &sink.writer);
    defer machine.destroy();

    try testing.expectEqual(@as(u64, 'a'), machine.bus.read(spi_nor.base, .byte));
    try testing.expectEqual(@as(u64, 'd'), machine.bus.read(spi_nor.base + 3, .byte));
    try testing.expectEqual(@as(u64, 0xff), machine.bus.read(spi_nor.base + 4, .byte));
    try testing.expectEqual(@as(u64, 'Z'), machine.bus.read(spi_nor.base + fsbl_offset, .byte));
}

test "a file that does not fit is refused before the guest starts" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const window = spi_nor.len;
    const big = try testing.allocator.alloc(u8, window + 1);
    defer testing.allocator.free(big);

    try testing.expectError(error.ImageTooLong, testMachine(.{}, .{ .image = big }, &sink.writer));
    // One byte past the end from its offset, though shorter than the window.
    const past = big[0 .. window - fsbl_offset + 1];
    try testing.expectError(error.FsblTooLong, testMachine(.{}, .{ .fsbl = past }, &sink.writer));
    const past_firmware = big[0 .. window - firmware_offset + 1];
    try testing.expectError(error.FirmwareTooLong, testMachine(.{}, .{ .firmware = past_firmware }, &sink.writer));
    // A first stage that runs into the main firmware would lose its tail in silence.
    const overlap = big[0 .. firmware_offset - fsbl_offset + 1];
    try testing.expectError(error.FsblOverlapsFirmware, testMachine(.{}, .{
        .fsbl = overlap,
        .firmware = "x",
    }, &sink.writer));

    // A file that ends exactly at the end of the window fits.
    const exact = big[0 .. window - firmware_offset];
    const machine = try testMachine(.{}, .{ .firmware = exact }, &sink.writer);
    machine.destroy();
}

test "weir's first stage prints its banner from a flash image" {
    const path = @import("river-options").flash;
    if (path.len == 0 or @import("river-options").dtb.len == 0) return error.SkipZigTest;

    const image = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, file_limit);
    defer testing.allocator.free(image);

    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try gateMachine(.{ .image = image }, &sink.writer);
    defer machine.destroy();
    // The first line the first stage prints is its own string, which is what a gate may expect.
    machine.uart.watch = "Weir FSBL: memory bring-up + main load";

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

test "weir's firmware reaches its self test and finds no block device in an empty slot" {
    const path = @import("river-options").flash;
    if (path.len == 0 or @import("river-options").dtb.len == 0) return error.SkipZigTest;

    const image = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, file_limit);
    defer testing.allocator.free(image);

    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try gateMachine(.{ .image = image }, &sink.writer);
    defer machine.destroy();
    // The firmware prints the first line through a call into machine mode and back, so hearing it
    // means the trap vector, the call and the return all worked. With nothing in the reader it then
    // starts the shell that ships in the firmware.
    machine.uart.watch = "Weir Shell";

    var watcher: Watcher = .{ .heard = &machine.uart.said };
    const reason = try machine.go(gate_instructions * 10, watcher.host());
    try testing.expectEqual(core.Launch.Reason.stopped, reason);

    const said = sink.written();
    try testing.expect(std.mem.indexOf(u8, said, "console_putchar('Y') via ecall -> Y") != null);
    try testing.expect(std.mem.indexOf(u8, said, "[weir] sd: storage subsystem found no block device") != null);
}

test "weir's firmware reads the card, finds the boot program on it and loads it" {
    const options = @import("river-options");
    if (options.flash.len == 0 or options.card.len == 0 or options.dtb.len == 0) return error.SkipZigTest;

    const image = try std.Io.Dir.cwd().readFileAlloc(testing.io, options.flash, testing.allocator, file_limit);
    defer testing.allocator.free(image);
    const card = try std.Io.Dir.cwd().readFileAlloc(testing.io, options.card, testing.allocator, file_limit);
    defer testing.allocator.free(card);

    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try gateMachine(.{ .image = image, .card = card }, &sink.writer);
    defer machine.destroy();
    // Weir prints this line when it has read the file off the card and is about to jump into it.
    machine.uart.watch = "[uefi] PE entry";

    var watcher: Watcher = .{ .heard = &machine.uart.said };
    const reason = try machine.go(gate_instructions * 10, watcher.host());
    try testing.expectEqual(core.Launch.Reason.stopped, reason);

    // The reader reports the file's size rounded up to the unit it counts in.
    const blocks = std.mem.alignForward(usize, card.len, card_unit) / card_block;
    var line: [96]u8 = undefined;
    const size = try std.fmt.bufPrint(&line, "[weir] sd: device 0 sdhci: {d} blocks", .{blocks});
    const said = sink.written();
    try testing.expect(std.mem.indexOf(u8, said, size) != null);
    try testing.expect(std.mem.indexOf(u8, said, "[boot] booting \\EFI\\BOOT\\BOOTRISCV64.EFI from device 0") != null);
}

test "a reset the guest asks for starts the first stage again and keeps memory" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try testMachine(.{ .reset = true }, .{}, &sink.writer);
    defer machine.destroy();

    // t0 holds the controller's base and t1 the key, which goes to the register at 0x30.
    const key = device.ResetController.reset_key;
    place(machine, ram_base, &.{
        lui(5, 0x10003),
        lui(6, (key + 0x800) >> 12),
        addi(6, 6, key & 0xfff),
        (6 << 20) | (5 << 15) | (2 << 12) | (1 << 25) | (16 << 7) | 0x23,
        jump_back,
    });
    machine.cpu.hart.pc = ram_base;
    machine.cpu.quantum = 8;
    _ = machine.go(16, null) catch |err| try testing.expectEqual(error.ExitsExhausted, err);

    try testing.expectEqual(@as(u32, 1), machine.restarts);
    try testing.expectEqual(@as(u64, 4), machine.bus.read(0x1000_3000 + device.ResetController.reg.status, .word));
    try testing.expectEqual(@as(u64, lui(5, 0x10003)), machine.bus.read(ram_base, .word));
}

test "a board's memory is as large as its tree says" {
    for ([_]u32{ 32 * 1024 * 1024, 256 * 1024 * 1024 }) |len| {
        var sink: std.Io.Writer.Discarding = .init(&.{});
        const machine = try testMachine(.{ .ram = len }, .{}, &sink.writer);
        defer machine.destroy();
        try testing.expectEqual(@as(usize, len), machine.ram.len);
    }
}

test "a card with no reader for it is refused" {
    var sink: std.Io.Writer.Discarding = .init(&.{});
    var short = "abc".*;
    try testing.expectError(error.NoCardReader, testMachine(.{ .sdhci = false }, .{ .card = &short }, &sink.writer));
    const machine = try testMachine(.{ .sdhci = false }, .{}, &sink.writer);
    machine.destroy();
}

test "weir boots the same with compiled blocks as with the interpreter alone" {
    const path = @import("river-options").flash;
    if (path.len == 0 or @import("river-options").dtb.len == 0) return error.SkipZigTest;

    const image = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, file_limit);
    defer testing.allocator.free(image);

    var sinks: [2]std.Io.Writer.Allocating = .{ .init(testing.allocator), .init(testing.allocator) };
    defer for (&sinks) |*sink| sink.deinit();
    var machines: [2]*Machine = undefined;
    var made: usize = 0;
    defer for (machines[0..made]) |machine| machine.destroy();
    for (&machines, &sinks) |*machine, *sink| {
        machine.* = try gateMachine(.{ .image = image }, &sink.writer);
        made += 1;
        machine.*.uart.watch = "Weir Shell";
    }
    machines[0].interpret();

    var spent: [2]i96 = @splat(0);
    // One quantum at a time on each, so a difference is named where it first appears.
    var turn: u64 = 0;
    while (!machines[0].uart.said) : (turn += 1) {
        for (machines, &spent) |machine, *time| {
            const began = std.Io.Clock.awake.now(testing.io).nanoseconds;
            _ = machine.go(machine.cpu.quantum, null) catch |err| try testing.expectEqual(error.ExitsExhausted, err);
            time.* += std.Io.Clock.awake.now(testing.io).nanoseconds - began;
        }
        const want = &machines[0].cpu.hart;
        const got = &machines[1].cpu.hart;
        errdefer std.debug.print("quantum {d}: pc {x} against {x}, instret {d} against {d}\n", .{ turn, want.pc, got.pc, want.instret, got.instret });
        try testing.expectEqual(want.pc, got.pc);
        try testing.expectEqualSlices(u64, &want.x, &got.x);
        try testing.expectEqual(want.instret, got.instret);
        try testing.expectEqual(want.cycles, got.cycles);
        try testing.expectEqual(want.privilege, got.privilege);
        try testing.expectEqual(want.mcause, got.mcause);
    }

    try testing.expectEqualStrings(sinks[0].written(), sinks[1].written());
    try testing.expectEqualSlices(u8, machines[0].ram, machines[1].ram);
    try testing.expectEqual(@as(u64, 0), machines[1].jit.failed);
    std.debug.print("interpreted {d} ms, compiled {d} ms, {d} blocks, {d} runs, {d} instructions\n", .{
        @divTrunc(spent[0], std.time.ns_per_ms), @divTrunc(spent[1], std.time.ns_per_ms),
        machines[1].jit.compiled,                machines[1].jit.ran,
        machines[1].cpu.hart.instret,
    });
}

const dtree = @import("dtree");

const albion_boot = 0x6000_0000;
const albion_window = 0x6001_0000;

/// Waits some turns, then holds the hart and lets it go.
const enclave_program = [_]u32{
    0x0000_4637, // lui a2, 4
    0xfff6_0613, // addi a2, a2, -1
    0xfe06_1ee3, // bnez a2, -4
    0x4000_3537, // lui a0, 0x40003
    0x00a0_0593, // li a1, 0xA
    0x00b5_2423, // sw a1, 8(a0)
    0x0050_0593, // li a1, 5
    0x00b5_2423, // sw a1, 8(a0)
    wfi_word,
    jump_back,
};

/// `enclave_program` as the ELF of a mask ROM.
fn enclaveRom() [84 + 4 * enclave_program.len]u8 {
    var elf: [84 + 4 * enclave_program.len]u8 = @splat(0);
    @memcpy(elf[0..6], "\x7fELF\x01\x01");
    std.mem.writeInt(u32, elf[28..32], 52, .little);
    std.mem.writeInt(u16, elf[42..44], 32, .little);
    std.mem.writeInt(u16, elf[44..46], 1, .little);
    for ([_]u32{ 1, 84, 0x2000_0000, 0x2000_0000, 4 * enclave_program.len }, 0..) |value, i| {
        std.mem.writeInt(u32, elf[52 + 4 * i ..][0..4], value, .little);
    }
    for (enclave_program, 0..) |word, i| std.mem.writeInt(u32, elf[84 + 4 * i ..][0..4], word, .little);
    return elf;
}

fn enclaveTree() ![]u8 {
    var tree = dtree.Builder.init(testing.allocator);
    defer tree.deinit();
    try tree.beginNode("");
    try tree.beginNode("soc");
    inline for (.{
        .{ "maskrom", "harbor,maskrom", 0x2000_0000, 0x100 },
        .{ "tcm", "lilithsemi,tcm", 0x8000_0000, 0x100 },
        .{ "id", "lilithsemi,albion-id", 0x4000_0000, 0x10 },
        .{ "root", "lilithsemi,albion-root", 0x4000_2000, 0x80 },
        .{ "boot", "lilithsemi,albion-boot-control", 0x4000_3000, 0x100 },
        .{ "mailbox", "lilithsemi,albion-mailbox", 0x4001_0000, 0x8000 },
    }) |node| {
        try tree.beginNode(node[0]);
        try tree.propString("compatible", node[1]);
        try tree.propCells("reg", &.{ node[2], node[3] });
        if (std.mem.eql(u8, node[0], "id")) {
            try tree.propString("lilithsemi,core", "ap1-s");
            try tree.propCells("lilithsemi,id", &.{ 0, 0x10300, 0, 0 });
        }
        if (std.mem.eql(u8, node[0], "root")) {
            try tree.propString("lilithsemi,source", "build");
            try tree.propU32("lilithsemi,floor", 0);
        }
        if (std.mem.eql(u8, node[0], "boot")) {
            try tree.propU32("lilithsemi,masters", 5);
            try tree.propString("lilithsemi,mode", "dev");
        }
        if (std.mem.eql(u8, node[0], "mailbox")) try tree.propU32("lilithsemi,channels", 2);
        try tree.endNode();
    }
    try tree.endNode();
    try tree.endNode();
    return tree.finish();
}

test "a machine with a boot rom starts its hart there" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    const machine = try testMachine(.{}, .{ .rom = &.{ 0x6f, 0, 0, 0 } }, &sink.writer);
    defer machine.destroy();

    try testing.expectEqual(@as(u64, 0x1_0000), machine.cpu.hart.pc);
    try testing.expectEqual(@as(u64, 0x6f), machine.bus.read(0x1_0000, .word));
}

test "the enclave answers the hart, and holds it and restarts it" {
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    var said: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    defer said.deinit();
    const tree = try enclaveTree();
    defer testing.allocator.free(tree);
    const elf = enclaveRom();
    // Prints one letter at each start, then stays.
    const words = [_]u32{ lui(5, @intCast(uart_window.base >> 12)), addi(6, 0, 'r'), sb(6, 5), 0x0000_006f };
    var rom: [4 * words.len]u8 = undefined;
    for (words, 0..) |word, i| std.mem.writeInt(u32, rom[4 * i ..][0..4], word, .little);

    const machine = try testMachine(.{}, .{ .rom = &rom, .albion = .{
        .rom = &elf,
        .tree = tree,
        .boot = albion_boot,
        .window = albion_window,
        .seed = @splat(1),
        .say = &said.writer,
    } }, &sink.writer);
    defer machine.destroy();

    try testing.expectEqual(@as(u64, 0x314D_4241), machine.bus.read(albion_window, .word));
    try testing.expectEqual(@as(u64, 4), machine.bus.read(albion_boot + 8, .word));

    try testing.expectError(error.ExitsExhausted, machine.go(200_000, null));
    try testing.expectEqualSlices(u8, "rr", sink.written());
}
