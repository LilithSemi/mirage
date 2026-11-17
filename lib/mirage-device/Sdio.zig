//! The SD card reader of a River board, and the card in it.
//!
//! The board's device tree calls this `sdhci`. It is not the SD Host Controller Standard register
//! map, and a driver written for that standard finds nothing it knows here. The registers are
//! Harbor's own, each in an eight byte slot, because the fabric decodes the byte offset shifted
//! right by three. A four byte access at the upper half of a slot therefore lands on the register
//! of that slot, and every register here answers it so.
//!
//! The model has no latency to hide. A write to CMD runs the command at once, so a guest that
//! polls STATUS never sees it busy, and the command either finishes or times out before the
//! write returns. There is one exception, and it is the hardware's: the command engine only
//! advances on an SD clock edge and that clock is gated by the enable bit, so a command written
//! to a controller nobody enabled stays busy for ever and answers nothing. A guest that forgot
//! the enable bit hangs on the real board, and a model that timed out instead would let that
//! firmware look as though it worked. The card is the part a guest could not tell from a real one: it keeps a state,
//! and a command that is not legal in that state gets no answer, which the host sees as a
//! timeout. CMD9 is the one that matters, because the driver reads the capacity in stand-by
//! and a card that answered it in transfer state would hide a driver that reads it too late.
//!
//! This file holds the identification sequence. A command that carries data is not answered yet.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");

const Sdio = @This();

/// The window the device tree gives it.
pub const len = 0x1000;

pub const reg = struct {
    pub const ctrl = 0x00;
    pub const status = 0x08;
    pub const clk_div = 0x10;
    pub const cmd = 0x18;
    pub const cmd_arg = 0x20;
    pub const resp0 = 0x28;
    pub const resp3 = 0x40;
    pub const data = 0x48;
    pub const blk_size = 0x50;
    pub const blk_count = 0x58;
    pub const int_status = 0x60;
    pub const int_enable = 0x68;
    pub const adma_addr = 0x70;
    pub const data_timeout = 0x78;
    pub const adma_err = 0x80;
    pub const adma_err_addr = 0x88;
};

pub const int = struct {
    pub const cmd_done = 0x01;
    pub const cmd_timeout = 0x10;
    /// Every bit the register has. The data bits are set by the transfers, which come later.
    pub const mask = 0x1ff;
};

const ctrl_mask = 0x133;
const ctrl_enable = 1 << 0;
const ctrl_width_shift = 4;

const status_card_detect = 1 << 0;
const status_busy = 1 << 8;

const cmd_data = 1 << 8;

/// The width of the response a command asks the host to wait for.
const Kind = enum(u2) { none, short, long, short_busy };

/// A card that has an image is 512 byte blocks in groups of 1024, because the version two CSD
/// counts its capacity in units of 512 KiB.
const capacity_unit = 1024;
const c_size_bits = 22;

/// What the card puts in the registers it answers with. The values are the card's own choice.
pub const identity = struct {
    pub const manufacturer = 0x7e;
    pub const oem = "MR";
    pub const product = "MIRAG";
    pub const revision = 0x10;
    pub const serial = 1;
    /// Year since 2000 in the upper eight bits and month in the lower four.
    pub const date = (26 << 4) | 11;
    pub const rca = 0x1234;
};

/// The OCR a card in the voltage range of the board answers with.
const ocr_voltage = 0x00ff_8000;
const ocr_ready = 1 << 31;
const ocr_high_capacity = 1 << 30;
const acmd41_high_capacity = 1 << 30;

/// R1 card status bits the card sets.
const status_ready_for_data = 1 << 8;
const status_state_shift = 9;
const status_app_cmd = 1 << 5;

const State = enum(u4) { idle = 0, ready = 1, ident = 2, stby = 3, tran = 4 };

const Response = union(enum) {
    /// The card took the command and sends nothing back.
    silent,
    short: u32,
    long: u128,
};

/// How many 512 byte blocks the card in the slot has. Zero is an empty slot. The count has to be
/// a multiple of 1024, so the capacity the CSD reports is the capacity the card has.
blocks: u64 = 0,

ctrl: u32 = 0,
clk_div: u32 = 124,
cmd_reg: u32 = 0,
cmd_arg: u32 = 0,
resp: [4]u32 = @splat(0),
blk_size: u32 = 512,
blk_count: u32 = 1,
int_status: u32 = 0,
int_enable: u32 = 0,
adma_addr: u32 = 0,
data_timeout: u32 = 4194304,

state: State = .idle,
/// Set by CMD55, and used up by the command that follows.
app_cmd: bool = false,
/// A command the clock never reached. The enable bit gates the clock, so this is how a
/// controller nobody enabled holds a command for ever.
waiting: bool = false,
/// The command that is waiting, as it was when the host wrote CMD.
held: Held = undefined,
/// A card says it is not ready for the first ACMD41 that asks and becomes ready on the next.
powered_up: bool = false,
wide: bool = false,

pub fn device(self: *Sdio, base: u64) Bus.Device {
    std.debug.assert(self.blocks % capacity_unit == 0);
    std.debug.assert(self.blocks / capacity_unit <= 1 << c_size_bits);
    return .{
        .base = base,
        .len = len,
        .ctx = self,
        .vtable = &.{ .read = Sdio.read, .write = Sdio.write },
    };
}

/// Whether the line to the interrupt controller is asserted.
pub fn interrupt(self: *const Sdio) bool {
    return self.int_status & self.int_enable != 0;
}

fn present(self: *const Sdio) bool {
    return self.blocks != 0;
}

/// Where an access of this width at this offset falls inside the thirty two bit register of its
/// slot. The upper half of the slot is the same register, so an access there takes the same
/// bytes as one in the lower half.
const Lane = struct {
    shift: u5,
    mask: u32,

    fn of(offset: u64, size: Bus.Size) Lane {
        const width: u64 = @backingInt(size);
        const byte = offset % 4;
        const bits = @min(width, 4 - byte) * 8;
        const mask: u64 = (@as(u64, 1) << @intCast(bits)) - 1;
        return .{ .shift = @intCast(byte * 8), .mask = @intCast(mask) };
    }

    fn take(self: Lane, value: u32) u64 {
        return (value >> self.shift) & self.mask;
    }

    fn merge(self: Lane, old: u32, value: u64) u32 {
        const put: u32 = @as(u32, @truncate(value)) & self.mask;
        return (old & ~(self.mask << self.shift)) | (put << self.shift);
    }
};

fn load(self: *const Sdio, slot: u64) u32 {
    if (slot >= reg.resp0 and slot <= reg.resp3) return self.resp[(slot - reg.resp0) / 8];
    return switch (slot) {
        reg.ctrl => self.ctrl,
        reg.status => (if (self.present()) @as(u32, status_card_detect) else 0) |
            (if (self.waiting) @as(u32, status_busy) else 0),
        reg.clk_div => self.clk_div,
        reg.cmd => self.cmd_reg,
        reg.cmd_arg => self.cmd_arg,
        reg.blk_size => self.blk_size,
        reg.blk_count => self.blk_count,
        reg.int_status => self.int_status,
        reg.int_enable => self.int_enable,
        reg.adma_addr => self.adma_addr,
        reg.data_timeout => self.data_timeout,
        // The programmed data path and the DMA error registers are not modelled yet.
        else => 0,
    };
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *Sdio = @ptrCast(@alignCast(ctx));
    return Lane.of(offset, size).take(self.load(offset & ~@as(u64, 7)));
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *Sdio = @ptrCast(@alignCast(ctx));
    const lane = Lane.of(offset, size);
    const slot = offset & ~@as(u64, 7);

    switch (slot) {
        // The width selection reads back as it was written. The hardware clamps it to the lanes
        // it was built with where it drives them, and a register read cannot see that.
        reg.ctrl => {
            self.ctrl = lane.merge(self.ctrl, value) & ctrl_mask;
            // The clock the command engine runs on starts here, so a command that was waiting
            // for it goes now.
            if (self.waiting and self.ctrl & ctrl_enable != 0) {
                self.waiting = false;
                self.answer(self.held);
            }
        },
        reg.clk_div => self.clk_div = lane.merge(self.clk_div, value) & 0xffff,
        reg.cmd => {
            // A write while a command is in flight is dropped, and the one in flight carries on.
            if (self.waiting) return;
            self.cmd_reg = lane.merge(self.cmd_reg, value) & 0xfff;
            // The command starts when either of the two lower bytes is written.
            if (lane.shift < 16) self.run();
        },
        reg.cmd_arg => self.cmd_arg = lane.merge(self.cmd_arg, value),
        reg.blk_size => self.blk_size = lane.merge(self.blk_size, value) & 0xfff,
        reg.blk_count => self.blk_count = lane.merge(self.blk_count, value) & 0xffff,
        reg.int_status => self.int_status &= ~lane.merge(0, value),
        reg.int_enable => self.int_enable = lane.merge(self.int_enable, value) & int.mask,
        reg.adma_addr => self.adma_addr = lane.merge(self.adma_addr, value),
        reg.data_timeout => self.data_timeout = lane.merge(self.data_timeout, value) & 0xff_ffff,
        // STATUS and the responses are read only, and the rest has nothing behind it yet.
        else => {},
    }
}

fn run(self: *Sdio) void {
    const held = self.latch();
    // The engine advances on the clock the enable bit gates, so a disabled controller holds the
    // command instead of answering it. Nothing releases it but the enable bit.
    if (self.ctrl & ctrl_enable == 0) {
        self.held = held;
        self.waiting = true;
        return;
    }
    self.answer(held);
}

/// What the host asked for, taken when it wrote CMD. The hardware builds the frame there, so a
/// write to CMD_ARG after that does not reach a command already in flight.
const Held = struct {
    index: u6,
    kind: Kind,
    arg: u32,
    data: bool,
    app: bool,
};

fn latch(self: *Sdio) Held {
    const app = self.app_cmd;
    self.app_cmd = false;
    return .{
        .index = @truncate(self.cmd_reg),
        .kind = @fromBackingInt(@intCast(@as(u2, @truncate(self.cmd_reg >> 6)))),
        .arg = self.cmd_arg,
        .data = self.cmd_reg & cmd_data != 0,
        .app = app,
    };
}

fn answer(self: *Sdio, held: Held) void {
    const index = held.index;
    const kind = held.kind;

    // A command with data is not answered until the data path exists.
    const heard = self.present() and !held.data;
    const reply: ?Response = if (heard) self.receive(index, held.arg, held.app) else null;

    if (kind == .none) {
        self.int_status |= int.cmd_done;
        return;
    }
    const sent = reply orelse return self.timeout();
    switch (sent) {
        .silent => self.timeout(),
        .short => |word| {
            if (kind == .long) return self.timeout();
            self.resp = .{ word, 0, 0, 0 };
            self.int_status |= int.cmd_done;
        },
        .long => |bits| {
            if (kind != .long) return self.timeout();
            for (&self.resp, 0..) |*word, i| word.* = @truncate(bits >> @intCast(32 * i));
            self.int_status |= int.cmd_done;
        },
    }
}

fn timeout(self: *Sdio) void {
    self.int_status |= int.cmd_timeout;
}

/// The R1 card status the card reports, with the state it was in when the command arrived.
fn status(state: State, app: bool) u32 {
    const app_bit: u32 = if (app) status_app_cmd else 0;
    return (@as(u32, @backingInt(state)) << status_state_shift) | status_ready_for_data | app_bit;
}

/// Run one command on the card. Null means the card does not answer, because the command is not
/// legal in the state it is in or is not meant for it.
fn receive(self: *Sdio, index: u6, arg: u32, app: bool) ?Response {
    const rca: u32 = identity.rca;
    const was = self.state;

    if (app and (index == 41 or index == 6)) {
        switch (index) {
            41 => {
                if (was != .idle) return null;
                var ocr: u32 = ocr_voltage;
                if (self.powered_up) {
                    self.state = .ready;
                    ocr |= ocr_ready;
                    if (arg & acmd41_high_capacity != 0) ocr |= ocr_high_capacity;
                }
                self.powered_up = true;
                return .{ .short = ocr };
            },
            6 => {
                if (was != .tran) return null;
                switch (arg & 3) {
                    0 => self.wide = false,
                    2 => self.wide = true,
                    else => return null,
                }
                return .{ .short = status(was, true) };
            },
            else => unreachable,
        }
    }

    switch (index) {
        0 => {
            self.state = .idle;
            self.wide = false;
            return .silent;
        },
        2 => {
            if (was != .ready) return null;
            self.state = .ident;
            return .{ .long = cid() };
        },
        3 => {
            if (was != .ident and was != .stby) return null;
            self.state = .stby;
            const card = status(was, false) & 0xffff;
            return .{ .short = (rca << 16) | card };
        },
        7 => {
            if (was != .stby or arg >> 16 != rca) return null;
            self.state = .tran;
            return .{ .short = status(was, false) };
        },
        8 => {
            if (was != .idle) return null;
            // The card answers only a voltage range it supports, and 0x1 is 2.7 to 3.6 volts.
            if ((arg >> 8) & 0xf != 1) return null;
            return .{ .short = arg & 0xfff };
        },
        9 => {
            if (was != .stby or arg >> 16 != rca) return null;
            return .{ .long = self.csd() };
        },
        55 => {
            const addressed = switch (was) {
                .stby, .tran => arg >> 16 == rca,
                .idle, .ready, .ident => true,
            };
            if (!addressed) return null;
            self.app_cmd = true;
            return .{ .short = status(was, true) };
        },
        else => return null,
    }
}

/// Put a value into bits `hi` down to `lo` of a register of the card.
fn field(into: *u128, hi: u7, lo: u7, value: u128) void {
    const bits = hi - lo + 1;
    const mask = (@as(u128, 1) << @intCast(bits)) - 1;
    std.debug.assert(value <= mask);
    into.* |= value << @intCast(lo);
}

/// The CRC7 of the upper `bits` bits of a value, taken most significant bit first, with the
/// polynomial x^7 + x^3 + 1 the SD bus uses.
fn crc7(value: u128, bits: u8) u7 {
    var crc: u7 = 0;
    var i: u8 = bits;
    while (i > 0) {
        i -= 1;
        const in: u1 = @truncate(value >> @intCast(i));
        const top: u1 = @truncate(crc >> 6);
        crc <<= 1;
        if (in ^ top == 1) crc ^= 0x09;
    }
    return crc;
}

/// Close a register of the card with its CRC7 in bits 7 to 1 and the end bit in bit 0.
fn seal(body: u128) u128 {
    const crc: u128 = crc7(body >> 8, 120);
    return body | (crc << 1) | 1;
}

fn cid() u128 {
    var v: u128 = 0;
    field(&v, 127, 120, identity.manufacturer);
    field(&v, 119, 104, std.mem.readInt(u16, identity.oem[0..2], .big));
    field(&v, 103, 64, std.mem.readInt(u40, identity.product[0..5], .big));
    field(&v, 63, 56, identity.revision);
    field(&v, 55, 24, identity.serial);
    field(&v, 19, 8, identity.date);
    return seal(v);
}

fn csd(self: *const Sdio) u128 {
    var v: u128 = 0;
    // Version two, which counts the capacity in units of 512 KiB.
    field(&v, 127, 126, 1);
    field(&v, 119, 112, 0x0e);
    field(&v, 103, 96, 0x32);
    field(&v, 95, 84, 0x5b5);
    field(&v, 83, 80, 9);
    field(&v, 69, 48, self.blocks / capacity_unit - 1);
    field(&v, 46, 46, 1);
    field(&v, 45, 39, 0x7f);
    field(&v, 28, 26, 2);
    field(&v, 25, 22, 9);
    return seal(v);
}

const window = 0x4000;

const Rig = struct {
    sdio: Sdio,
    devices: [1]Bus.Device = undefined,
    bus: Bus = undefined,

    fn up(self: *Rig) void {
        self.devices = .{self.sdio.device(window)};
        self.bus = .{ .devices = &self.devices };
    }

    fn put(self: *Rig, slot: u64, value: u32) void {
        self.bus.write(window + slot, .word, value);
    }

    fn get(self: *Rig, slot: u64) u32 {
        return @intCast(self.bus.read(window + slot, .word));
    }

    /// One command the way the driver sends it: clear the flags, set the argument, write CMD.
    /// The answer is the interrupt flags it left behind.
    fn send(self: *Rig, index: u32, arg: u32, kind: Kind) u32 {
        self.put(reg.int_status, int.mask);
        self.put(reg.cmd_arg, arg);
        self.put(reg.cmd, index | (@as(u32, @backingInt(kind)) << 6));
        return self.get(reg.int_status);
    }

    fn resp(self: *Rig, word: u32) u32 {
        return self.get(reg.resp0 + 8 * word);
    }

    fn long(self: *Rig) u128 {
        var v: u128 = 0;
        for (0..4) |i| v |= @as(u128, self.resp(@intCast(i))) << @intCast(32 * i);
        return v;
    }

    /// Everything up to and including CMD3. Returns the address the card gave.
    fn identify(self: *Rig) !u32 {
        self.put(reg.ctrl, ctrl_enable);
        _ = self.send(0, 0, .none);
        _ = self.send(8, 0x1aa, .short);
        var tries: u32 = 0;
        while (tries < 8) : (tries += 1) {
            _ = self.send(55, 0, .short);
            _ = self.send(41, 0x40ff_8000, .short);
            if (self.resp(0) & ocr_ready != 0) break;
        } else return error.NeverReady;
        _ = self.send(2, 0, .long);
        _ = self.send(3, 0, .short);
        return self.resp(0) >> 16;
    }
};

fn slice(v: u128, hi: u7, lo: u7) u128 {
    return (v >> lo) & ((@as(u128, 1) << (hi - lo + 1)) - 1);
}

test "the card detect bit follows the image and the reset values are the hardware's" {
    var empty: Rig = .{ .sdio = .{} };
    empty.up();
    var full: Rig = .{ .sdio = .{ .blocks = 2048 } };
    full.up();

    try testing.expectEqual(@as(u32, 0), empty.get(reg.status));
    try testing.expectEqual(@as(u32, 1), full.get(reg.status));
    // Reset values from the hardware description: a divider for about 400 kHz from 50 MHz, one
    // block of 512 bytes, nothing enabled, and a read timeout of 4194304 SD clocks.
    try testing.expectEqual(@as(u32, 124), full.get(reg.clk_div));
    try testing.expectEqual(@as(u32, 512), full.get(reg.blk_size));
    try testing.expectEqual(@as(u32, 1), full.get(reg.blk_count));
    try testing.expectEqual(@as(u32, 0), full.get(reg.ctrl));
    try testing.expectEqual(@as(u32, 0), full.get(reg.int_enable));
    try testing.expectEqual(@as(u32, 4194304), full.get(reg.data_timeout));
}

test "a command with no card in the slot times out and one that wants no answer finishes" {
    var rig: Rig = .{ .sdio = .{} };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);

    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(0, 0, .none));
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(8, 0x1aa, .short));
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(2, 0, .long));
}

test "a command with no clock waits, and the enable bit releases it" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();

    // The engine runs on the clock the enable bit gates, so nothing is answered and nothing
    // times out. The host sees the controller busy, which is where a real board leaves a driver
    // that forgot the bit.
    try testing.expectEqual(@as(u32, 0), rig.send(8, 0x1aa, .short));
    try testing.expectEqual(@as(u32, status_busy), rig.get(reg.status) & status_busy);

    // A second command while it waits is dropped, so the first one is still the one in flight.
    rig.put(reg.cmd_arg, 0);
    rig.put(reg.cmd, 0 | (@as(u32, 1) << 6));
    rig.put(reg.ctrl, ctrl_enable);
    try testing.expectEqual(@as(u32, int.cmd_done), rig.get(reg.int_status));
    try testing.expectEqual(@as(u32, 0), rig.get(reg.status) & status_busy);
    // CMD8 is what answered, and its response carries back the check pattern.
    try testing.expectEqual(@as(u32, 0x1aa), rig.get(reg.resp0) & 0xfff);
}

test "CMD8 echoes the voltage and the check pattern in the low byte" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);

    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(8, 0x1aa, .short));
    // R7 carries bits 11:0 of the argument back, and the driver tests the low byte against 0xaa.
    try testing.expectEqual(@as(u32, 0x1aa), rig.resp(0));
    try testing.expectEqual(@as(u32, 0), rig.resp(1) | rig.resp(2) | rig.resp(3));
    // A voltage range the card does not support gets no answer.
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(8, 0x2aa, .short));
}

test "ACMD41 reports busy while the card powers up and then ready with high capacity" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);
    _ = rig.send(8, 0x1aa, .short);

    _ = rig.send(55, 0, .short);
    try testing.expectEqual(@as(u32, 1 << 5), rig.resp(0) & (1 << 5));
    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(41, 0x40ff_8000, .short));
    try testing.expectEqual(@as(u32, 0), rig.resp(0) & (1 << 31));

    _ = rig.send(55, 0, .short);
    _ = rig.send(41, 0x40ff_8000, .short);
    // Bit 31 is power up done and bit 30 is card capacity status, and the voltage window is the
    // bits 23 to 15 the host asked for.
    try testing.expectEqual(@as(u32, 0xc0ff_8000), rig.resp(0));
}

test "ACMD41 without CMD55 in front is not a command the card knows" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);

    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(41, 0x40ff_8000, .short));
}

test "CMD2 answers the CID with its fields in the places the specification gives them" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);
    _ = rig.send(8, 0x1aa, .short);
    _ = rig.send(55, 0, .short);
    _ = rig.send(41, 0x40ff_8000, .short);
    _ = rig.send(55, 0, .short);
    _ = rig.send(41, 0x40ff_8000, .short);
    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(2, 0, .long));
    const v = rig.long();

    try testing.expectEqual(@as(u128, identity.manufacturer), slice(v, 127, 120));
    try testing.expectEqualSlices(u8, identity.oem, &[_]u8{ @intCast(slice(v, 119, 112)), @intCast(slice(v, 111, 104)) });
    var name: [5]u8 = undefined;
    for (&name, 0..) |*byte, i| byte.* = @intCast(slice(v, @intCast(103 - 8 * i), @intCast(96 - 8 * i)));
    try testing.expectEqualSlices(u8, identity.product, &name);
    try testing.expectEqual(@as(u128, identity.revision), slice(v, 63, 56));
    try testing.expectEqual(@as(u128, identity.serial), slice(v, 55, 24));
    try testing.expectEqual(@as(u128, identity.date), slice(v, 19, 8));
    // The end bit is one and the CRC7 covers the 120 bits above it.
    try testing.expectEqual(@as(u128, 1), slice(v, 0, 0));
    try testing.expectEqual(@as(u128, crc7(v >> 8, 120)), slice(v, 7, 1));
}

test "CMD3 gives the card an address in the top sixteen bits" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    const rca = try rig.identify();

    try testing.expectEqual(@as(u32, identity.rca), rca);
    try std.testing.expect(rca != 0);
    // The state in the low half is the one the card was in when CMD3 arrived, which is ident.
    try testing.expectEqual(@as(u32, 2), (rig.resp(0) >> 9) & 0xf);
}

test "CMD9 reports the capacity of the image through the version two CSD" {
    // The driver works the block count out as (C_SIZE + 1) * 1024 from CSD bits 69:48, and
    // CSD_STRUCTURE in bits 127:126 has to be 1 for it to read C_SIZE that way.
    for ([_]u64{ 1024, 2048, 1024 * 1024, 1024 * 4096 }) |blocks| {
        var rig: Rig = .{ .sdio = .{ .blocks = blocks } };
        rig.up();
        const rca = try rig.identify();

        try testing.expectEqual(@as(u32, int.cmd_done), rig.send(9, rca << 16, .long));
        try testing.expectEqual(@as(u32, 1), rig.resp(3) >> 30);
        const c_size: u64 = ((@as(u64, rig.resp(2)) & 0x3f) << 16) | (rig.resp(1) >> 16);
        try testing.expectEqual(blocks, (c_size + 1) * 1024);

        const sheet = rig.long();
        try testing.expectEqual(@as(u128, 1), slice(sheet, 0, 0));
        try testing.expectEqual(@as(u128, crc7(sheet >> 8, 120)), slice(sheet, 7, 1));
    }
}

test "CMD9 is answered in stand-by and refused once the card is selected" {
    var rig: Rig = .{ .sdio = .{ .blocks = 2048 } };
    rig.up();
    const rca = try rig.identify();

    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(9, rca << 16, .long));
    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(7, rca << 16, .short_busy));
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(9, rca << 16, .long));
}

test "CMD9 for another address is not for this card" {
    var rig: Rig = .{ .sdio = .{ .blocks = 2048 } };
    rig.up();
    const rca = try rig.identify();

    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(9, (rca + 1) << 16, .long));
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(7, (rca + 1) << 16, .short_busy));
}

test "CMD7 moves the card to transfer and ACMD6 with argument 2 widens its bus" {
    var rig: Rig = .{ .sdio = .{ .blocks = 2048 } };
    rig.up();
    const rca = try rig.identify();

    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(7, rca << 16, .short_busy));
    // Card status bits 12:9 are the state the card was in on arrival, stand-by here.
    try testing.expectEqual(@as(u32, 3), (rig.resp(0) >> 9) & 0xf);

    _ = rig.send(55, rca << 16, .short);
    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(6, 2, .short));
    // The driver compares bits 12:9 of this answer with 4, the transfer state.
    try testing.expectEqual(@as(u32, 4), (rig.resp(0) >> 9) & 0xf);
    try std.testing.expect(rig.sdio.wide);
}

test "ACMD6 is refused until the card is selected" {
    var rig: Rig = .{ .sdio = .{ .blocks = 2048 } };
    rig.up();
    const rca = try rig.identify();

    _ = rig.send(55, rca << 16, .short);
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(6, 2, .short));
    try std.testing.expect(!rig.sdio.wide);
}

test "CMD2 is refused outside the ready state" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);

    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(2, 0, .long));
}

test "CMD0 takes a selected card back to idle" {
    var rig: Rig = .{ .sdio = .{ .blocks = 2048 } };
    rig.up();
    const rca = try rig.identify();
    _ = rig.send(7, rca << 16, .short_busy);

    _ = rig.send(0, 0, .none);
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(9, rca << 16, .long));
    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(8, 0x1aa, .short));
}

test "a short answer after a long one clears the upper response words" {
    var rig: Rig = .{ .sdio = .{ .blocks = 2048 } };
    rig.up();
    const rca = try rig.identify();
    _ = rig.send(9, rca << 16, .long);
    try std.testing.expect(rig.resp(3) != 0);

    _ = rig.send(7, rca << 16, .short_busy);
    try testing.expectEqual(@as(u32, 0), rig.resp(1) | rig.resp(2) | rig.resp(3));
}

test "a host that expects the wrong answer length sees a timeout" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);

    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(8, 0x1aa, .long));
}

test "a command that carries data is not answered yet" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);

    rig.put(reg.int_status, int.mask);
    rig.put(reg.cmd_arg, 0x1aa);
    rig.put(reg.cmd, 8 | (1 << 6) | cmd_data);
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.get(reg.int_status));
}

test "a four byte access in the upper half of a slot reaches the register of that slot" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    const writable = [_]struct { slot: u64, value: u32 }{
        .{ .slot = reg.clk_div, .value = 0x1234 },
        .{ .slot = reg.cmd_arg, .value = 0xdead_beef },
        .{ .slot = reg.blk_size, .value = 0x0abc },
        .{ .slot = reg.blk_count, .value = 0x4321 },
        .{ .slot = reg.int_enable, .value = 0x0155 },
        .{ .slot = reg.adma_addr, .value = 0x8000_0040 },
    };
    for (writable) |w| {
        rig.bus.write(window + w.slot + 4, .word, w.value);
        try testing.expectEqual(@as(u64, w.value), rig.bus.read(window + w.slot, .word));
        try testing.expectEqual(@as(u64, w.value), rig.bus.read(window + w.slot + 4, .word));
    }

    // A write at 0x04 is CTRL and never STATUS, which sits at 0x08.
    rig.bus.write(window + reg.ctrl + 4, .word, ctrl_enable);
    try testing.expectEqual(@as(u64, ctrl_enable), rig.bus.read(window + reg.ctrl, .word));
    try testing.expectEqual(@as(u64, 1), rig.bus.read(window + reg.status, .word));

    // The card detect bit of STATUS and the responses read the same at +4.
    try testing.expectEqual(@as(u64, 1), rig.bus.read(window + reg.status + 4, .word));
    _ = rig.send(8, 0x1aa, .short);
    try testing.expectEqual(@as(u64, rig.resp(0)), rig.bus.read(window + reg.resp0 + 4, .word));
}

test "the window past the last register reads zero and ignores a write" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.bus.write(window + 0x90, .word, 0xffff_ffff);
    rig.bus.write(window + len - 8, .double, 0xffff_ffff_ffff_ffff);

    try testing.expectEqual(@as(u64, 0), rig.bus.read(window + 0x90, .word));
    try testing.expectEqual(@as(u64, 0), rig.bus.read(window + len - 8, .double));
    try testing.expectEqual(@as(u64, 0), rig.bus.read(window + len - 4, .word));
}

test "a write to STATUS or to a response register is dropped" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(8, 0x1aa, .short);

    rig.put(reg.status, 0);
    rig.put(reg.status, 0xffff_ffff);
    rig.put(reg.resp0, 0);
    try testing.expectEqual(@as(u32, 1), rig.get(reg.status));
    try testing.expectEqual(@as(u32, 0x1aa), rig.resp(0));
}

test "INT_STATUS clears only the bits that are written" {
    var rig: Rig = .{ .sdio = .{} };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(0, 0, .none);
    rig.put(reg.cmd_arg, 0x1aa);
    rig.put(reg.cmd, 8 | (1 << 6));
    try testing.expectEqual(@as(u32, int.cmd_done | int.cmd_timeout), rig.get(reg.int_status));

    rig.put(reg.int_status, int.cmd_done);
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.get(reg.int_status));
    // A write of zero changes nothing.
    rig.put(reg.int_status, 0);
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.get(reg.int_status));
}

test "INT_ENABLE keeps nine bits and gates the interrupt line" {
    var rig: Rig = .{ .sdio = .{} };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable);
    _ = rig.send(8, 0x1aa, .short);

    try std.testing.expect(!rig.sdio.interrupt());
    rig.put(reg.int_enable, 0xffff_ffff);
    try testing.expectEqual(@as(u32, 0x1ff), rig.get(reg.int_enable));
    try std.testing.expect(rig.sdio.interrupt());
    rig.put(reg.int_enable, int.cmd_done);
    try std.testing.expect(!rig.sdio.interrupt());
}

test "CTRL keeps its bits and a byte write to the upper byte leaves the lower alone" {
    var rig: Rig = .{ .sdio = .{} };
    rig.up();
    rig.put(reg.ctrl, ctrl_enable | (1 << 4));
    rig.bus.write(window + reg.ctrl + 1, .byte, 1);

    try testing.expectEqual(@as(u32, ctrl_enable | (1 << 4) | (1 << 8)), rig.get(reg.ctrl));
    // The width selection reads back whole. The hardware clamps it where it drives the lanes,
    // which a register read cannot see.
    rig.put(reg.ctrl, ctrl_enable | (2 << 4));
    try testing.expectEqual(@as(u32, ctrl_enable | (2 << 4)), rig.get(reg.ctrl));
}

test "the CRC7 of the frames the specification gives is the one it gives" {
    // CMD0 with argument 0 is 0x40 0x00000000 and ends in the byte 0x95, so its CRC7 is 0x4a.
    try testing.expectEqual(@as(u7, 0x4a), crc7(0x40_0000_0000, 40));
    // CMD8 with argument 0x1aa ends in the byte 0x87, so its CRC7 is 0x43.
    try testing.expectEqual(@as(u7, 0x43), crc7(0x48_0000_01aa, 40));
}
