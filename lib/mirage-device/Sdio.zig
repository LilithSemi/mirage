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
//! The data path is DMA. With CMD[11] clear, ADMA_ADDR is the address of one buffer and BLK_SIZE
//! times BLK_COUNT is its length. With CMD[11] set, ADMA_ADDR is a table of eight byte
//! descriptors, the way the Linux driver sends it: word 0 is the buffer address, and word 1 has
//! the byte length in bits 15:0 and the end flag in bit 31. Either way the transfer is a stream
//! of bytes between the card and the buffers in order, so a block of the card can be split
//! between two buffers. The card moves a transfer to or from guest memory before the write to
//! CMD returns, and data done means the bytes are already there. The programmed data path
//! through the DATA register has no model.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");
const GuestMemory = @import("mirage-memory").GuestMemory;
const Service = @import("../mirage-device.zig").Service;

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

/// What ADMA_ERR says about the first error of a transfer.
pub const adma_error = struct {
    pub const none = 0;
    pub const fetch = 1;
    pub const transfer = 3;
};

pub const int = struct {
    pub const cmd_done = 0x01;
    pub const data_done = 0x02;
    pub const data_crc = 0x08;
    pub const cmd_timeout = 0x10;
    pub const write_err = 0x20;
    pub const adma_err = 0x80;
    pub const data_timeout = 0x100;
    /// Every bit the register has.
    pub const mask = 0x1ff;
};

const ctrl_mask = 0x133;
const ctrl_enable = 1 << 0;
const ctrl_width_shift = 4;

const status_card_detect = 1 << 0;
const status_busy = 1 << 8;

const cmd_data = 1 << 8;
const cmd_read = 1 << 9;
const cmd_dma = 1 << 10;
const cmd_table = 1 << 11;

/// The size of a block of the card, which no register changes.
const block_len = 512;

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
const status_out_of_range = 1 << 31;

const State = enum(u4) { idle = 0, ready = 1, ident = 2, stby = 3, tran = 4, data = 5, rcv = 6, prg = 7 };

/// A transfer the card has agreed to, which the data phase of the command then carries out.
const Pending = struct {
    write: bool,
    /// Whether the card keeps going until CMD12, as it does for a multiple block read or write.
    open: bool,
    block: u32,
    /// The bytes of a register the card sends in the data phase, such as the SCR. Zero means the
    /// transfer is blocks of the image.
    register: [register_max]u8 = @splat(0),
    register_len: u8 = 0,
};

/// The longest register of the card the host reads through the data phase, which is the 64 byte
/// switch function status and SD status.
const register_max = 64;

/// The SCR, which the card sends most significant byte first. Version 2.00 of the physical layer
/// specification, no erase data, no security, and a 1 bit and a 4 bit bus.
const scr = [8]u8{ 0x02, 0x05, 0, 0, 0, 0, 0, 0 };

const Response = union(enum) {
    /// The card took the command and sends nothing back.
    silent,
    short: u32,
    long: u128,
};

/// How many 512 byte blocks the card in the slot has. Zero is an empty slot. The count has to be
/// a multiple of 1024, so the capacity the CSD reports is the capacity the card has.
blocks: u64 = 0,
/// What the blocks hold. A block past the end of it is out of range for the card.
image: []u8 = &.{},
/// The memory the card moves its data to and from. A transfer with none is an ADMA error.
memory: ?*GuestMemory = null,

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
/// What the first ADMA error of a transfer was and where, until a write of 1 to INT_STATUS[7].
adma_err_state: u2 = adma_error.none,
adma_err_addr: u32 = 0,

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
/// The transfer the command that is being answered started on the card.
pending: ?Pending = null,
/// A read waits for a block the card never sends, and the timeout that would end it is off.
/// Nothing but a reset of the board ends that.
hung: bool = false,

pub fn device(self: *Sdio, base: u64) Bus.Device {
    std.debug.assert(self.blocks % capacity_unit == 0);
    std.debug.assert(self.blocks / capacity_unit <= 1 << c_size_bits);
    std.debug.assert(self.image.len == 0 or self.image.len / block_len >= self.blocks);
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

/// An adapter for the run loop's poll path. The loop raises `intid` while the line is asserted.
pub fn service(self: *Sdio, intid: u32) Service {
    return .{ .ctx = self, .intid = intid, .poll = Sdio.poll };
}

fn poll(ctx: *anyopaque, memory: *GuestMemory) Service.Error!bool {
    _ = memory;
    const self: *Sdio = @ptrCast(@alignCast(ctx));
    return self.interrupt();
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
            (if (self.waiting or self.hung) @as(u32, status_busy) else 0),
        reg.clk_div => self.clk_div,
        reg.cmd => self.cmd_reg,
        reg.cmd_arg => self.cmd_arg,
        reg.blk_size => self.blk_size,
        reg.blk_count => self.blk_count,
        reg.int_status => self.int_status,
        reg.int_enable => self.int_enable,
        reg.adma_addr => self.adma_addr,
        reg.data_timeout => self.data_timeout,
        reg.adma_err => self.adma_err_state,
        reg.adma_err_addr => self.adma_err_addr,
        // The programmed data path has no model.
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
            if (self.waiting or self.hung) return;
            self.cmd_reg = lane.merge(self.cmd_reg, value) & 0xfff;
            // The command starts when either of the two lower bytes is written.
            if (lane.shift < 16) self.run();
        },
        reg.cmd_arg => self.cmd_arg = lane.merge(self.cmd_arg, value),
        reg.blk_size => self.blk_size = lane.merge(self.blk_size, value) & 0xfff,
        reg.blk_count => self.blk_count = lane.merge(self.blk_count, value) & 0xffff,
        reg.int_status => {
            const clear = lane.merge(0, value);
            self.int_status &= ~clear;
            if (clear & int.adma_err != 0) {
                self.adma_err_state = adma_error.none;
                self.adma_err_addr = 0;
            }
        },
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
    read: bool,
    dma: bool,
    table: bool,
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
        .read = self.cmd_reg & cmd_read != 0,
        .dma = self.cmd_reg & cmd_dma != 0,
        .table = self.cmd_reg & cmd_table != 0,
        .app = app,
    };
}

fn answer(self: *Sdio, held: Held) void {
    const index = held.index;
    const kind = held.kind;

    self.pending = null;
    const reply: ?Response = if (self.present()) self.receive(index, held.arg, held.app) else null;
    const card = self.pending;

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
            if (held.data) self.dataPhase(held, card);
        },
        .long => |bits| {
            if (kind != .long) return self.timeout();
            for (&self.resp, 0..) |*word, i| word.* = @truncate(bits >> @intCast(32 * i));
            self.int_status |= int.cmd_done;
            if (held.data) self.dataPhase(held, card);
        },
    }
}

fn timeout(self: *Sdio) void {
    self.int_status |= int.cmd_timeout;
}

/// How many blocks the card can reach.
fn reach(self: *const Sdio) u64 {
    return @min(self.blocks, self.image.len / block_len);
}

fn blockAt(self: *Sdio, block: u64) *[block_len]u8 {
    return self.image[block * block_len ..][0..block_len];
}

/// The most descriptors one transfer walks. The driver builds at most 128, and a table of zero
/// length descriptors with no end flag would otherwise never finish.
const max_descriptors = 4096;
const desc_len_mask = 0xffff;
const desc_end: u32 = 1 << 31;

/// The bytes of memory a transfer moves, in order. A direct transfer is one run. With a table
/// the runs are the descriptors, and a block of the card can cross from one into the next.
const Walk = struct {
    /// The address of the next descriptor, or null for a direct transfer.
    table: ?u64,
    addr: u64,
    left: u64,
    last: bool,
    walked: u32 = 0,
    /// Where the access that stopped the walk was.
    at: u64 = 0,

    /// Fetch means a descriptor could not be read, transfer means the data could not be reached,
    /// and short means the descriptors ended before the bytes did.
    const Stop = error{ Fetch, Transfer, Short };

    fn start(held: Held, addr: u32, size: u32, count: u32) Walk {
        if (held.table) return .{ .table = addr, .addr = 0, .left = 0, .last = false };
        return .{ .table = null, .addr = addr, .left = @as(u64, size) * count, .last = true };
    }

    fn fill(self: *Walk, memory: ?*const GuestMemory) Stop!void {
        while (self.left == 0) {
            const table = self.table orelse return error.Short;
            if (self.last or self.walked == max_descriptors) return error.Short;
            self.at = table;
            var word: [8]u8 = undefined;
            (memory orelse return error.Fetch).read(table, &word) catch return error.Fetch;
            self.addr = std.mem.readInt(u32, word[0..4], .little);
            const ctrl = std.mem.readInt(u32, word[4..8], .little);
            self.left = ctrl & desc_len_mask;
            self.last = ctrl & desc_end != 0;
            self.table = table + 8;
            self.walked += 1;
        }
    }

    /// Put bytes into the memory the walk is at, crossing descriptors as it needs to.
    fn put(self: *Walk, memory: ?*GuestMemory, bytes: []const u8) Stop!void {
        var done: usize = 0;
        while (done < bytes.len) {
            try self.fill(memory);
            const n: usize = @intCast(@min(self.left, bytes.len - done));
            self.at = self.addr;
            (memory orelse return error.Transfer).write(self.addr, bytes[done..][0..n]) catch return error.Transfer;
            self.addr += n;
            self.left -= n;
            done += n;
        }
    }

    /// Take bytes from the memory the walk is at.
    fn get(self: *Walk, memory: ?*GuestMemory, bytes: []u8) Stop!void {
        var done: usize = 0;
        while (done < bytes.len) {
            try self.fill(memory);
            const n: usize = @intCast(@min(self.left, bytes.len - done));
            self.at = self.addr;
            (memory orelse return error.Transfer).read(self.addr, bytes[done..][0..n]) catch return error.Transfer;
            self.addr += n;
            self.left -= n;
            done += n;
        }
    }
};

/// The data phase of a command the card answered. Only the DMA paths have a model.
fn dataPhase(self: *Sdio, held: Held, card: ?Pending) void {
    if (!held.dma) return;
    var walk = Walk.start(held, self.adma_addr, self.blk_size, self.blk_count);
    if (held.read) {
        self.readBlocks(card, &walk);
    } else {
        self.writeBlocks(card, &walk);
    }
}

/// A transfer that failed on the way to memory. The first one is the one ADMA_ERR keeps, and a
/// failed transfer never reports that it finished.
fn fault(self: *Sdio, state: u2, at: u64, to_card: bool) void {
    self.int_status |= int.adma_err;
    if (to_card) self.int_status |= int.write_err;
    if (self.adma_err_state != adma_error.none) return;
    self.adma_err_state = state;
    self.adma_err_addr = @truncate(at);
}

/// Report what stopped a walk. A table that ended early raises nothing, and data done stays
/// clear, so the driver sees a transfer that never finished.
fn stopped(self: *Sdio, walk: *const Walk, stop: Walk.Stop, to_card: bool) void {
    switch (stop) {
        error.Fetch => self.fault(adma_error.fetch, walk.at, to_card),
        error.Transfer => self.fault(adma_error.transfer, walk.at, to_card),
        error.Short => {},
    }
}

fn readBlocks(self: *Sdio, card: ?Pending, walk: *Walk) void {
    const count: u32 = self.blk_count;
    const sent: u64 = if (card) |c| blk: {
        if (c.write) break :blk 0;
        break :blk if (c.open) self.reach() - c.block else 1;
    } else 0;

    if (card) |c| if (c.register_len != 0) return self.readRegister(c, walk);
    if (count == 0) return;
    // The card sends blocks of its own length, and a host that reads another length takes the
    // end of a block for the start of the check value.
    if (sent != 0 and self.blk_size != block_len) {
        self.int_status |= int.data_crc | int.data_done;
        return;
    }
    var landed: u32 = 0;
    while (landed < count and landed < sent) : (landed += 1) {
        walk.put(self.memory, self.blockAt(card.?.block + landed)) catch |e| {
            return self.stopped(walk, e, false);
        };
    }
    if (landed == count) {
        self.int_status |= int.data_done;
    } else if (self.data_timeout == 0) {
        self.hung = true;
    } else {
        // The controller reports the timeout and then the end, once the blocks that did come are
        // in memory.
        self.int_status |= int.data_timeout | int.data_done;
    }
}

/// A register the card sends in place of a block. The host has to ask for exactly its length, or
/// it takes the end of it for the start of the check value.
fn readRegister(self: *Sdio, c: Pending, walk: *Walk) void {
    if (@as(u32, self.blk_size) * self.blk_count != c.register_len) {
        self.int_status |= int.data_crc | int.data_done;
        return;
    }
    walk.put(self.memory, c.register[0..c.register_len]) catch |e| return self.stopped(walk, e, false);
    self.int_status |= int.data_done;
}

fn writeBlocks(self: *Sdio, card: ?Pending, walk: *Walk) void {
    const count: u32 = self.blk_count;
    if (count == 0) return;
    // A card that is not taking data, or a block of a length it does not take, gives no
    // acceptance token, which the host reports as a rejected write.
    const taking = if (card) |c| c.write and self.blk_size == block_len else false;
    if (!taking) {
        self.int_status |= int.write_err | int.data_done;
        return;
    }
    const c = card.?;
    // A single block write takes one block whatever the count says. An open write takes them all.
    const wanted: u32 = if (c.open) count else 1;
    var landed: u32 = 0;
    while (landed < wanted) : (landed += 1) {
        const at = @as(u64, c.block) + landed;
        if (at >= self.reach()) {
            self.int_status |= int.write_err | int.data_done;
            return;
        }
        var one: [block_len]u8 = undefined;
        walk.get(self.memory, &one) catch |e| return self.stopped(walk, e, true);
        @memcpy(self.blockAt(at), &one);
    }
    self.int_status |= int.data_done;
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

    if (app and (index == 41 or index == 6 or index == 13 or index == 51)) {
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
            13 => {
                if (was != .tran) return null;
                // The SD status. Every field is zero, so no allocation unit and no speed class.
                self.pending = .{ .write = false, .open = false, .block = 0, .register_len = 64 };
                return .{ .short = status(was, true) };
            },
            51 => {
                if (was != .tran) return null;
                self.pending = .{ .write = false, .open = false, .block = 0, .register_len = 8 };
                self.pending.?.register[0..8].* = scr;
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
        6 => {
            if (was != .tran) return null;
            // The switch function status. The card offers no function in any group, so a check
            // and a switch both answer with zeros.
            self.pending = .{ .write = false, .open = false, .block = 0, .register_len = 64 };
            return .{ .short = status(was, false) };
        },
        12 => {
            if (was != .data and was != .rcv) return null;
            self.state = .tran;
            return .{ .short = status(was, false) };
        },
        13 => {
            switch (was) {
                .stby, .tran, .data, .rcv, .prg => {},
                .idle, .ready, .ident => return null,
            }
            if (arg >> 16 != rca) return null;
            return .{ .short = status(was, false) };
        },
        17, 18, 24, 25 => {
            if (was != .tran) return null;
            // A high capacity card takes a block number, not a byte offset.
            if (arg >= self.reach()) return .{ .short = status(was, false) | status_out_of_range };
            self.pending = .{ .write = index >= 24, .open = index == 18 or index == 25, .block = arg };
            if (index == 18) self.state = .data;
            if (index == 25) self.state = .rcv;
            return .{ .short = status(was, false) };
        },
        55 => {
            const addressed = switch (was) {
                .stby, .tran => arg >> 16 == rca,
                .idle, .ready, .ident => true,
                .data, .rcv, .prg => false,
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
        return self.sendWith(index, arg, kind, 0);
    }

    fn sendWith(self: *Rig, index: u32, arg: u32, kind: Kind, flags: u32) u32 {
        self.put(reg.int_status, int.mask);
        self.put(reg.cmd_arg, arg);
        self.put(reg.cmd, index | (@as(u32, @backingInt(kind)) << 6) | flags);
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

const ram_at = 0x1000_0000;
const ram_len = 64 * 1024;
const ram_guard = 0xa5;
const read_dma = cmd_data | cmd_read | cmd_dma;
const write_dma = cmd_data | cmd_dma;
const card_blocks = 1024;

/// A block of the card as the tests fill it. The first word names the block, so a read from the
/// wrong place cannot match, and the rest changes with the position, so a shifted read cannot.
fn fill(block: u32, out: *[block_len]u8) void {
    std.mem.writeInt(u32, out[0..4], 0xb10c_0000 + block, .little);
    for (out[4..], 4..) |*byte, i| byte.* = @truncate(block *% 31 +% @as(u32, @intCast(i)));
}

/// A card with an image, guest memory to move it to, and the host's side of the identification
/// already done, so the card is in the transfer state.
const Disk = struct {
    gpa: std.mem.Allocator,
    rig: Rig,
    image: []u8,
    ram: []u8,
    regions: [1]GuestMemory.Region,
    memory: GuestMemory,

    fn create(gpa: std.mem.Allocator) !*Disk {
        const self = try gpa.create(Disk);
        errdefer gpa.destroy(self);
        const image = try gpa.alloc(u8, card_blocks * block_len);
        errdefer gpa.free(image);
        const ram = try gpa.alloc(u8, ram_len);
        errdefer gpa.free(ram);
        for (0..card_blocks) |block| fill(@intCast(block), image[block * block_len ..][0..block_len]);
        @memset(ram, ram_guard);
        self.* = .{
            .gpa = gpa,
            .rig = .{ .sdio = .{ .blocks = card_blocks, .image = image } },
            .image = image,
            .ram = ram,
            .regions = .{.{ .gpa = ram_at, .len = ram_len, .backing = .{ .shared = ram } }},
            .memory = undefined,
        };
        self.memory = .{ .regions = &self.regions };
        self.rig.sdio.memory = &self.memory;
        self.rig.up();
        const rca = try self.rig.identify();
        _ = self.rig.send(7, rca << 16, .short_busy);
        return self;
    }

    fn destroy(self: *Disk) void {
        self.gpa.free(self.image);
        self.gpa.free(self.ram);
        self.gpa.destroy(self);
    }

    /// One data command the way the driver sends it: the buffer, the block size and the count,
    /// then the command.
    fn go(self: *Disk, index: u32, arg: u32, flags: u32, at: u32, size: u32, count: u32) u32 {
        self.rig.put(reg.adma_addr, at);
        self.rig.put(reg.blk_size, size);
        self.rig.put(reg.blk_count, count);
        return self.rig.sendWith(index, arg, .short, flags);
    }

    fn expectRam(self: *const Disk, offset: usize, block: u32) !void {
        var want: [block_len]u8 = undefined;
        fill(block, &want);
        try testing.expectEqualSlices(u8, &want, self.ram[offset..][0..block_len]);
    }

    fn expectUntouched(self: *const Disk, from: usize, to: usize) !void {
        for (self.ram[from..to]) |byte| try testing.expectEqual(@as(u8, ram_guard), byte);
    }

    fn cardState(self: *Disk) u32 {
        _ = self.rig.send(13, identity.rca << 16, .short);
        return (self.rig.resp(0) >> status_state_shift) & 0xf;
    }
};

test "CMD17 reads the block the argument numbers, not the byte offset it would be" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(17, 5, read_dma, ram_at + 512, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    try disk.expectRam(512, 5);
    try disk.expectUntouched(0, 512);
    try disk.expectUntouched(1024, ram_len);
    // The card answers with its status as it was when the command came.
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), disk.cardState());
}

test "CMD18 reads a run of blocks and the card keeps sending until CMD12" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(18, 10, read_dma, ram_at, block_len, 3);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    for (0..3) |i| try disk.expectRam(i * block_len, @intCast(10 + i));
    try disk.expectUntouched(3 * block_len, ram_len);
    try testing.expectEqual(@as(u32, @backingInt(State.data)), disk.cardState());

    // The stop is answered with the state the card was in, and it returns to transfer.
    _ = disk.rig.send(12, 0, .short_busy);
    try testing.expectEqual(@as(u32, int.cmd_done), disk.rig.get(reg.int_status) & int.mask);
    try testing.expectEqual(@as(u32, @backingInt(State.data)), (disk.rig.resp(0) >> status_state_shift) & 0xf);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), disk.cardState());
}

test "CMD12 is not answered by a card that is not sending" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    try testing.expectEqual(@as(u32, int.cmd_timeout), disk.rig.send(12, 0, .short_busy));
}

test "CMD24 writes the block the argument numbers and a read gives it back" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var other: [block_len]u8 = undefined;
    fill(0x7000, &other);
    @memcpy(disk.ram[0..block_len], &other);

    const flags = disk.go(24, 7, write_dma, ram_at, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    try testing.expectEqualSlices(u8, &other, disk.image[7 * block_len ..][0..block_len]);
    // The blocks either side keep what the card was filled with.
    var neighbour: [block_len]u8 = undefined;
    fill(6, &neighbour);
    try testing.expectEqualSlices(u8, &neighbour, disk.image[6 * block_len ..][0..block_len]);
    fill(8, &neighbour);
    try testing.expectEqualSlices(u8, &neighbour, disk.image[8 * block_len ..][0..block_len]);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), disk.cardState());

    _ = disk.go(17, 7, read_dma, ram_at + block_len, block_len, 1);
    try testing.expectEqualSlices(u8, &other, disk.ram[block_len..][0..block_len]);
}

test "CMD13 reports the state, and only to the address the card was given" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    const rca = try rig.identify();

    // In stand-by the card answers its own address and reports stand-by.
    try testing.expectEqual(@as(u32, int.cmd_done), rig.send(13, rca << 16, .short));
    try testing.expectEqual(@as(u32, @backingInt(State.stby)), (rig.resp(0) >> status_state_shift) & 0xf);
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(13, (rca + 1) << 16, .short));
}

test "a card that is not in the transfer state takes no data command" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    _ = try rig.identify();

    for ([_]u32{ 17, 18, 24, 25 }) |index| {
        try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(index, 0, .short));
    }
}

test "a block past the end of the card is out of range and nothing is sent" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(17, card_blocks, read_dma, ram_at, block_len, 1);
    // The host waits for a block that does not come, and gives up when the timeout runs out.
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_timeout | int.data_done), flags);
    try std.testing.expect(disk.rig.resp(0) & status_out_of_range != 0);
    try disk.expectUntouched(0, ram_len);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), disk.cardState());
}

test "a read that runs off the end of the card lands what exists and then times out" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(18, card_blocks - 2, read_dma, ram_at, block_len, 4);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_timeout | int.data_done), flags);
    try disk.expectRam(0, card_blocks - 2);
    try disk.expectRam(block_len, card_blocks - 1);
    try disk.expectUntouched(2 * block_len, ram_len);
}

test "a read that times out with the timeout turned off holds the controller busy" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    disk.rig.put(reg.data_timeout, 0);

    const flags = disk.go(17, card_blocks, read_dma, ram_at, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done), flags);
    try std.testing.expect(disk.rig.get(reg.status) & status_busy != 0);
    // A command written while it is busy is dropped.
    try testing.expectEqual(@as(u32, 0), disk.rig.send(13, identity.rca << 16, .short));
}

test "a data flag on a command that sends no data ends in a timeout" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(13, identity.rca << 16, read_dma, ram_at, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_timeout | int.data_done), flags);
    try disk.expectUntouched(0, ram_len);
}

test "a host that writes while the card is sending gets a rejected write and nothing moves" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var before: [block_len]u8 = undefined;
    fill(9, &before);

    const flags = disk.go(17, 9, write_dma, ram_at, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.write_err | int.data_done), flags);
    try testing.expectEqualSlices(u8, &before, disk.image[9 * block_len ..][0..block_len]);
    try disk.expectUntouched(0, ram_len);
}

test "a block size other than the card's is a failed check value and moves nothing" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(17, 1, read_dma, ram_at, 256, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_crc | int.data_done), flags);
    try disk.expectUntouched(0, ram_len);
}

const table_off = 0xf000;

/// The bytes a run of blocks has on the card, one after the other.
fn stream(first: u32, blocks: u32, out: []u8) void {
    for (0..blocks) |i| fill(first + @as(u32, @intCast(i)), out[i * block_len ..][0..block_len]);
}

/// A descriptor in the guest memory of the test, at an offset from the start of it.
fn descriptor(disk: *Disk, at: usize, addr: u32, bytes: u32, last: bool) void {
    std.mem.writeInt(u32, disk.ram[at..][0..4], addr, .little);
    std.mem.writeInt(u32, disk.ram[at + 4 ..][0..4], bytes | if (last) desc_end else 0, .little);
}

/// A table at `table_off`. Each run is an offset into the memory and a length, and the last one
/// carries the end flag.
fn lay(disk: *Disk, runs: []const [2]u32) void {
    for (runs, 0..) |piece, i| descriptor(disk, table_off + 8 * i, ram_at + piece[0], piece[1], i == runs.len - 1);
}

fn goTable(disk: *Disk, index: u32, arg: u32, flags: u32, count: u32) u32 {
    return disk.go(index, arg, flags | cmd_table, ram_at + table_off, block_len, count);
}

test "one descriptor over the whole transfer lands what direct mode lands" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var want: [3 * block_len]u8 = undefined;
    stream(10, 3, &want);

    const direct = disk.go(18, 10, read_dma, ram_at, block_len, 3);
    _ = disk.rig.send(12, 0, .short_busy);
    lay(disk, &.{.{ 0x4000, 3 * block_len }});
    const through = goTable(disk, 18, 10, read_dma, 3);
    _ = disk.rig.send(12, 0, .short_busy);

    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), direct);
    try testing.expectEqual(direct, through);
    try testing.expectEqualSlices(u8, &want, disk.ram[0..want.len]);
    try testing.expectEqualSlices(u8, &want, disk.ram[0x4000..][0..want.len]);
    try testing.expectEqual(@as(u32, adma_error.none), disk.rig.get(reg.adma_err));

    // A single block write of one block, and of a count of two, end the same way.
    var pattern: [block_len]u8 = undefined;
    fill(0x7000, &pattern);
    @memcpy(disk.ram[0x2000..][0..block_len], &pattern);
    const one_direct = disk.go(24, 20, write_dma, ram_at + 0x2000, block_len, 1);
    lay(disk, &.{.{ 0x2000, block_len }});
    const one_table = goTable(disk, 24, 21, write_dma, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), one_direct);
    try testing.expectEqual(one_direct, one_table);
    try testing.expectEqualSlices(u8, &pattern, disk.image[20 * block_len ..][0..block_len]);
    try testing.expectEqualSlices(u8, &pattern, disk.image[21 * block_len ..][0..block_len]);

    const two_direct = disk.go(24, 22, write_dma, ram_at + 0x2000, block_len, 2);
    lay(disk, &.{.{ 0x2000, 2 * block_len }});
    const two_table = goTable(disk, 24, 23, write_dma, 2);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), two_direct);
    try testing.expectEqual(two_direct, two_table);
    try testing.expectEqualSlices(u8, &pattern, disk.image[22 * block_len ..][0..block_len]);
    try testing.expectEqualSlices(u8, &pattern, disk.image[23 * block_len ..][0..block_len]);
}

test "two descriptors that each hold whole blocks place the blocks in both buffers" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var want: [3 * block_len]u8 = undefined;
    stream(40, 3, &want);

    lay(disk, &.{ .{ 0, 2 * block_len }, .{ 0x8000, block_len } });
    const flags = goTable(disk, 18, 40, read_dma, 3);

    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    try testing.expectEqualSlices(u8, want[0 .. 2 * block_len], disk.ram[0 .. 2 * block_len]);
    try testing.expectEqualSlices(u8, want[2 * block_len ..], disk.ram[0x8000..][0..block_len]);
    try disk.expectUntouched(2 * block_len, 0x8000);
    try disk.expectUntouched(0x8000 + block_len, table_off);
}

test "a block that straddles two descriptors is split between the buffers" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var want: [3 * block_len]u8 = undefined;
    stream(50, 3, &want);

    // 700 is a multiple of four and not of 512, so block 51 starts in the first buffer and ends
    // in the second.
    const first = 700;
    lay(disk, &.{ .{ 0x100, first }, .{ 0x8000, want.len - first } });
    const flags = goTable(disk, 18, 50, read_dma, 3);

    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    try testing.expectEqualSlices(u8, want[0..first], disk.ram[0x100..][0..first]);
    try testing.expectEqualSlices(u8, want[first..], disk.ram[0x8000..][0 .. want.len - first]);
    // The bytes either side of the split.
    try testing.expectEqual(want[first - 1], disk.ram[0x100 + first - 1]);
    try testing.expectEqual(want[first], disk.ram[0x8000]);
    try disk.expectUntouched(0, 0x100);
    try disk.expectUntouched(0x100 + first, 0x8000);
    try disk.expectUntouched(0x8000 + want.len - first, table_off);
}

test "a block of a write that straddles two descriptors is joined from both buffers" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var pattern: [block_len]u8 = undefined;
    fill(0x7002, &pattern);
    const first = 300;
    @memcpy(disk.ram[0x200..][0..first], pattern[0..first]);
    @memcpy(disk.ram[0x9000..][0 .. block_len - first], pattern[first..]);

    lay(disk, &.{ .{ 0x200, first }, .{ 0x9000, block_len - first } });
    const flags = goTable(disk, 24, 60, write_dma, 1);

    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    try testing.expectEqualSlices(u8, &pattern, disk.image[60 * block_len ..][0..block_len]);
    var neighbour: [block_len]u8 = undefined;
    fill(61, &neighbour);
    try testing.expectEqualSlices(u8, &neighbour, disk.image[61 * block_len ..][0..block_len]);
}

test "the end flag stops the walk and a table that ends early gives no data done" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var want: [3 * block_len]u8 = undefined;
    stream(70, 3, &want);

    // The second descriptor ends the table. A third one that follows it is never read, so the
    // fourth block has nowhere to go.
    descriptor(disk, table_off, ram_at, block_len, false);
    descriptor(disk, table_off + 8, ram_at + 0x1000, 2 * block_len, true);
    descriptor(disk, table_off + 16, ram_at + 0x2000, block_len, false);
    const flags = goTable(disk, 18, 70, read_dma, 4);

    try testing.expectEqual(@as(u32, int.cmd_done), flags);
    try testing.expectEqual(@as(u32, adma_error.none), disk.rig.get(reg.adma_err));
    try testing.expectEqualSlices(u8, want[0..block_len], disk.ram[0..block_len]);
    try testing.expectEqualSlices(u8, want[block_len..], disk.ram[0x1000..][0 .. 2 * block_len]);
    try disk.expectUntouched(0x2000, table_off);
}

test "a write whose table ends before the block does is not programmed and gives no data done" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var before: [block_len]u8 = undefined;
    fill(80, &before);

    lay(disk, &.{.{ 0, 256 }});
    const flags = goTable(disk, 24, 80, write_dma, 1);

    try testing.expectEqual(@as(u32, int.cmd_done), flags);
    try testing.expectEqualSlices(u8, &before, disk.image[80 * block_len ..][0..block_len]);
}

test "a descriptor that points at memory no device owns is a transfer error with its address" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    descriptor(disk, table_off, 0x40, block_len, true);
    const flags = goTable(disk, 17, 3, read_dma, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err), flags);
    try testing.expectEqual(@as(u32, adma_error.transfer), disk.rig.get(reg.adma_err));
    try testing.expectEqual(@as(u32, 0x40), disk.rig.get(reg.adma_err_addr));
    try disk.expectUntouched(0, table_off);

    // A descriptor after good ones fails once the blocks before it are in memory.
    disk.rig.put(reg.int_status, int.adma_err);
    lay(disk, &.{ .{ 0x400, block_len }, .{ ram_len, block_len } });
    const later = goTable(disk, 18, 4, read_dma, 2);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err), later);
    try testing.expectEqual(@as(u32, ram_at + ram_len), disk.rig.get(reg.adma_err_addr));
    try disk.expectRam(0x400, 4);
}

test "a write from memory no device owns is rejected by the card and not programmed" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var before: [block_len]u8 = undefined;
    fill(5, &before);

    descriptor(disk, table_off, 0x40, block_len, true);
    const flags = goTable(disk, 24, 5, write_dma, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err | int.write_err), flags);
    try testing.expectEqual(@as(u32, adma_error.transfer), disk.rig.get(reg.adma_err));
    try testing.expectEqualSlices(u8, &before, disk.image[5 * block_len ..][0..block_len]);
}

test "a table at an address no device owns is a fetch error with the descriptor address" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(17, 1, read_dma | cmd_table, 0x40, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err), flags);
    try testing.expectEqual(@as(u32, adma_error.fetch), disk.rig.get(reg.adma_err));
    try testing.expectEqual(@as(u32, 0x40), disk.rig.get(reg.adma_err_addr));
    try disk.expectUntouched(0, ram_len);

    // The second descriptor sits past the end of memory. The first block is already in place.
    disk.rig.put(reg.int_status, int.adma_err);
    descriptor(disk, ram_len - 8, ram_at, block_len, false);
    const later = disk.go(18, 3, read_dma | cmd_table, ram_at + ram_len - 8, block_len, 2);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err), later);
    try testing.expectEqual(@as(u32, adma_error.fetch), disk.rig.get(reg.adma_err));
    try testing.expectEqual(@as(u32, ram_at + ram_len), disk.rig.get(reg.adma_err_addr));
}

test "ACMD51 sends the SCR with its fields in the places the specification gives them" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    // Eight bytes split over two descriptors, the way a driver with a buffer on a boundary does.
    lay(disk, &.{ .{ 0x100, 4 }, .{ 0x9000, 4 } });
    _ = disk.rig.send(55, identity.rca << 16, .short);
    const flags = disk.go(51, 0, read_dma | cmd_table, ram_at + table_off, 8, 1);

    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    var scr_bytes: [8]u8 = undefined;
    @memcpy(scr_bytes[0..4], disk.ram[0x100..][0..4]);
    @memcpy(scr_bytes[4..], disk.ram[0x9000..][0..4]);
    const bits = std.mem.readInt(u64, &scr_bytes, .big);
    // SCR_STRUCTURE is bits 63:60 and SD_SPEC is 59:56, version 2.00. SD_BUS_WIDTHS is 51:48,
    // with bit 0 for one data line and bit 2 for four.
    try testing.expectEqual(@as(u64, 0), bits >> 60);
    try testing.expectEqual(@as(u64, 2), (bits >> 56) & 0xf);
    try testing.expectEqual(@as(u64, 0x5), (bits >> 48) & 0xf);
    try testing.expectEqual(@as(u64, 0), bits & 0xffff_ffff_ffff);
}

test "ACMD51 asked for any length but eight bytes is a failed check value" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    _ = disk.rig.send(55, identity.rca << 16, .short);
    const flags = disk.go(51, 0, read_dma, ram_at, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_crc | int.data_done), flags);
    try disk.expectUntouched(0, ram_len);
}

test "ACMD51 is not answered by a card that is not in the transfer state" {
    var rig: Rig = .{ .sdio = .{ .blocks = 1024 } };
    rig.up();
    const rca = try rig.identify();

    _ = rig.send(55, rca << 16, .short);
    try testing.expectEqual(@as(u32, int.cmd_timeout), rig.send(51, 0, .short));
}

test "CMD6 and ACMD13 send sixty four bytes that offer nothing" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    // The status of the switch function, a check of mode zero with every group left alone.
    lay(disk, &.{.{ 0x400, 64 }});
    var flags = disk.go(6, 0x00ff_fff0, read_dma | cmd_table, ram_at + table_off, 64, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    for (disk.ram[0x400..][0..64]) |byte| try testing.expectEqual(@as(u8, 0), byte);
    try disk.expectUntouched(0x440, table_off);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), (disk.rig.resp(0) >> status_state_shift) & 0xf);

    lay(disk, &.{.{ 0x800, 64 }});
    _ = disk.rig.send(55, identity.rca << 16, .short);
    flags = disk.go(13, 0, read_dma | cmd_table, ram_at + table_off, 64, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    for (disk.ram[0x800..][0..64]) |byte| try testing.expectEqual(@as(u8, 0), byte);
    try disk.expectUntouched(0x840, table_off);
}

test "a buffer outside memory is an ADMA error with the address, and data done stays clear" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    // The first block fits at the end of memory and the second does not.
    const edge = ram_at + ram_len - block_len;
    const flags = disk.go(18, 3, read_dma, edge, block_len, 2);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err), flags);
    try testing.expectEqual(@as(u32, adma_error.transfer), disk.rig.get(reg.adma_err));
    try testing.expectEqual(@as(u32, edge + block_len), disk.rig.get(reg.adma_err_addr));
    try disk.expectRam(ram_len - block_len, 3);

    // The first error stays until it is cleared, and clearing the bit clears both registers. The
    // second transfer is started by hand, because `go` clears the flags the way the driver does.
    disk.rig.put(reg.cmd_arg, 0);
    disk.rig.put(reg.cmd, 12 | (3 << 6));
    disk.rig.put(reg.adma_addr, 0x40);
    disk.rig.put(reg.blk_count, 1);
    disk.rig.put(reg.cmd_arg, 3);
    disk.rig.put(reg.cmd, 17 | (1 << 6) | read_dma);
    try testing.expectEqual(@as(u32, edge + block_len), disk.rig.get(reg.adma_err_addr));
    disk.rig.put(reg.int_status, int.adma_err);
    try testing.expectEqual(@as(u32, adma_error.none), disk.rig.get(reg.adma_err));
    try testing.expectEqual(@as(u32, 0), disk.rig.get(reg.adma_err_addr));
    disk.rig.put(reg.cmd, 17 | (1 << 6) | read_dma);
    try testing.expectEqual(@as(u32, 0x40), disk.rig.get(reg.adma_err_addr));
}

test "a write whose buffer is outside memory is rejected by the card and not programmed" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    var before: [block_len]u8 = undefined;
    fill(4, &before);

    const flags = disk.go(24, 4, write_dma, 0x40, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err | int.write_err), flags);
    try testing.expectEqual(@as(u32, adma_error.transfer), disk.rig.get(reg.adma_err));
    try testing.expectEqualSlices(u8, &before, disk.image[4 * block_len ..][0..block_len]);
}

test "a transfer with no memory behind the card is an ADMA error" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    disk.rig.sdio.memory = null;

    const flags = disk.go(17, 3, read_dma, ram_at, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done | int.adma_err), flags);
}

test "a transfer without the DMA bit moves nothing and raises no data flag" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();

    const flags = disk.go(17, 3, cmd_data | cmd_read, ram_at, block_len, 1);
    try testing.expectEqual(@as(u32, int.cmd_done), flags);
    try disk.expectUntouched(0, ram_len);
}

test "the service asserts the line once a flag the guest enabled is set" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    const line = disk.rig.sdio.service(2);

    try testing.expectEqual(@as(u32, 2), line.intid);
    try std.testing.expect(!try line.poll(line.ctx, &disk.memory));
    disk.rig.put(reg.int_enable, int.data_done);
    _ = disk.go(17, 1, read_dma, ram_at, block_len, 1);
    try std.testing.expect(try line.poll(line.ctx, &disk.memory));
    disk.rig.put(reg.int_status, int.data_done);
    try std.testing.expect(!try line.poll(line.ctx, &disk.memory));
}

/// Put a run of blocks into the guest memory of the test at an offset, to be the source of a write.
fn source(disk: *Disk, at: usize, first: u32, blocks: u32) void {
    stream(first, blocks, disk.ram[at..][0 .. blocks * block_len]);
}

fn expectCard(disk: *const Disk, block: u32, as: u32) !void {
    var want: [block_len]u8 = undefined;
    fill(as, &want);
    try testing.expectEqualSlices(u8, &want, disk.image[block * block_len ..][0..block_len]);
}

test "CMD25 writes four consecutive blocks from one buffer" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    source(disk, 0, 0x7100, 4);

    const flags = disk.go(25, 30, write_dma, ram_at, block_len, 4);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    for (0..4) |i| try expectCard(disk, 30 + @as(u32, @intCast(i)), 0x7100 + @as(u32, @intCast(i)));
    // The blocks either side keep what the card was filled with.
    try expectCard(disk, 29, 29);
    try expectCard(disk, 34, 34);
    // The card stays in the receive state until the stop.
    try testing.expectEqual(@as(u32, @backingInt(State.rcv)), disk.cardState());
}

test "CMD25 across two descriptors with the split inside a block" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    // 700 is a multiple of four and not of 512, so the second block starts in the first buffer
    // and ends in the second.
    const first = 700;
    const total = 4 * block_len;
    var want: [total]u8 = undefined;
    stream(0x7200, 4, &want);
    @memcpy(disk.ram[0x100..][0..first], want[0..first]);
    @memcpy(disk.ram[0x8000..][0 .. total - first], want[first..]);

    lay(disk, &.{ .{ 0x100, first }, .{ 0x8000, total - first } });
    const flags = goTable(disk, 25, 100, write_dma, 4);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    for (0..4) |i| try expectCard(disk, 100 + @as(u32, @intCast(i)), 0x7200 + @as(u32, @intCast(i)));
    try expectCard(disk, 99, 99);
    try expectCard(disk, 104, 104);
}

test "CMD12 ends an open write and the card returns to the transfer state" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    source(disk, 0, 0x7300, 2);

    _ = disk.go(25, 8, write_dma, ram_at, block_len, 2);
    try testing.expectEqual(@as(u32, @backingInt(State.rcv)), disk.cardState());
    _ = disk.rig.send(12, 0, .short_busy);
    try testing.expectEqual(@as(u32, int.cmd_done), disk.rig.get(reg.int_status) & int.mask);
    // The stop is answered with the state the card was in.
    try testing.expectEqual(@as(u32, @backingInt(State.rcv)), (disk.rig.resp(0) >> status_state_shift) & 0xf);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), disk.cardState());
    // A second stop has nothing to end.
    disk.rig.put(reg.int_status, int.mask);
    try testing.expectEqual(@as(u32, int.cmd_timeout), disk.rig.send(12, 0, .short_busy));
}

test "a count of four with a table for three blocks stops without data done" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    source(disk, 0, 0x7400, 3);

    lay(disk, &.{.{ 0, 3 * block_len }});
    const flags = goTable(disk, 25, 200, write_dma, 4);
    try testing.expectEqual(@as(u32, int.cmd_done), flags);
    try testing.expectEqual(@as(u32, adma_error.none), disk.rig.get(reg.adma_err));
    for (0..3) |i| try expectCard(disk, 200 + @as(u32, @intCast(i)), 0x7400 + @as(u32, @intCast(i)));
    try expectCard(disk, 203, 203);
}

test "CMD25 to a block past the end of the card answers out of range and writes nothing" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    source(disk, 0, 0x7500, 2);

    const flags = disk.go(25, card_blocks, write_dma, ram_at, block_len, 2);
    try testing.expectEqual(@as(u32, int.cmd_done | int.write_err | int.data_done), flags);
    try std.testing.expect(disk.rig.resp(0) & status_out_of_range != 0);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), disk.cardState());
    for (0..card_blocks) |b| try expectCard(disk, @intCast(b), @intCast(b));
}

test "a write that runs off the end of the card stops at the last block" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    source(disk, 0, 0x7600, 3);

    const flags = disk.go(25, card_blocks - 2, write_dma, ram_at, block_len, 3);
    try testing.expectEqual(@as(u32, int.cmd_done | int.write_err | int.data_done), flags);
    try expectCard(disk, card_blocks - 2, 0x7600);
    try expectCard(disk, card_blocks - 1, 0x7601);
    try expectCard(disk, card_blocks - 3, card_blocks - 3);
}

test "CMD24 writes exactly one block for a count above one and reports no error" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    source(disk, 0, 0x7700, 3);

    const flags = disk.go(24, 50, write_dma, ram_at, block_len, 3);
    try testing.expectEqual(@as(u32, int.cmd_done | int.data_done), flags);
    try expectCard(disk, 50, 0x7700);
    try expectCard(disk, 51, 51);
    try expectCard(disk, 52, 52);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), disk.cardState());
}

test "the state a write leaves is one CMD13 reports" {
    const disk = try Disk.create(testing.allocator());
    defer disk.destroy();
    source(disk, 0, 0x7800, 2);

    _ = disk.go(24, 60, write_dma, ram_at, block_len, 1);
    // The model has no programming latency, so the single block write has settled.
    try testing.expectEqual(@as(u32, int.cmd_done), disk.rig.send(13, identity.rca << 16, .short) & int.cmd_done);
    try testing.expectEqual(@as(u32, @backingInt(State.tran)), (disk.rig.resp(0) >> status_state_shift) & 0xf);
    try std.testing.expect(disk.rig.resp(0) & status_ready_for_data != 0);

    _ = disk.go(25, 62, write_dma, ram_at, block_len, 2);
    try testing.expectEqual(@as(u32, int.cmd_done), disk.rig.send(13, identity.rca << 16, .short) & int.cmd_done);
    try testing.expectEqual(@as(u32, @backingInt(State.rcv)), (disk.rig.resp(0) >> status_state_shift) & 0xf);
}
