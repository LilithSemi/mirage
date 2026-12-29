//! A 16550 UART, enough of one for an x86 guest to print through both the kernel's polled
//! console and the interrupt-driven tty the first process writes to.
//!
//! The kernel's early console polls the line status and writes a byte at a time. The full
//! driver the first process reaches instead writes a byte, enables the transmit interrupt,
//! and waits for it before writing the next. So the transmit holding register carries the
//! bytes and the line status says the transmitter is free.
//!
//! The transmit interrupt is a **latch**, not a level, and that is the whole of why. This
//! transmitter is never busy, so a port that raised the interrupt for as long as the guest
//! wanted it would raise it again the instant the handler returned, and a guest that leaves the
//! interrupt enabled would do nothing else ever again. One guest here spent a hundred times its
//! own boot inside that loop. So the latch is set when the transmitter becomes free, and reading
//! the identification register clears it, which is what the register is for.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");
const Service = @import("../mirage-device.zig").Service;
const GuestMemory = @import("mirage-memory").GuestMemory;

const Uart16550 = @This();

pub const len = 8;

/// Bytes the port holds for the guest. A person types far slower than a guest reads, and a run
/// that is fed from a file is read a chunk at a time, so this only has to cover one pump.
pub const input_room = 256;

/// The registers this port exposes, by offset from the base port address.
const reg = struct {
    /// Transmit holding register (write) / receive buffer register (read).
    const thr = 0;
    /// Interrupt enable register.
    const ier = 1;
    /// Interrupt identification / FIFO control.
    const iir_fcr = 2;
    /// Line control register. Accepted and ignored.
    const lcr = 3;
    /// Modem control register. Accepted and ignored.
    const mcr = 4;
    /// Line status register. Reports the transmitter always ready.
    const lsr = 5;
    /// Modem status register. Accepted and ignored.
    const msr = 6;
    /// Scratch register.
    const scr = 7;
};

/// THRE (bit 5) and TEMT (bit 6): the transmitter holds nothing and has nothing in
/// flight. A guest polls the line status before writing, so a port that never reports
/// itself ready leaves the guest spinning forever.
const lsr_ready: u64 = 0x60;

/// `UART_IER_THRI`: the guest wants an interrupt when the transmitter is free.
/// `UART_LSR_DR`: a byte the guest has not read yet is waiting in the receive register.
const lsr_data: u64 = 0x01;

/// `UART_IER_RDI`: the guest wants an interrupt when a byte arrives.
const ier_rdi: u8 = 0x01;

/// `UART_IIR_RDI`: the identification register's code for a byte having arrived. It outranks the
/// transmitter being free, which is the order a real port reports them in.
const iir_rdi: u8 = 0x04;

const ier_thri: u8 = 0x02;

/// `UART_IIR_THRI`: the identification register's code for a transmitter-empty interrupt.
const iir_thri: u8 = 0x02;

/// `UART_IIR_NO_INT`: the low bit set means nothing is pending.
const iir_none: u8 = 0x01;

/// The modem control lines a guest drives, and the status lines they come back on in loopback.
const mcr_dtr: u8 = 0x01;
const mcr_rts: u8 = 0x02;
const mcr_out1: u8 = 0x04;
const mcr_out2: u8 = 0x08;
const mcr_loop: u8 = 0x10;
const msr_cts: u8 = 0x10;
const msr_dsr: u8 = 0x20;
const msr_ring: u8 = 0x40;
const msr_carrier: u8 = 0x80;

/// Clear to send, data set ready and carrier, which is a cable that is plugged in.
const msr_connected: u8 = msr_cts | msr_dsr | msr_carrier;

/// `UART_LCR_DLAB`: the first two registers carry the baud rate divisor while this is set.
const lcr_dlab: u8 = 0x80;

sink: *std.Io.Writer,
/// How far apart the registers sit, as `reg-shift` in a device tree gives it.
shift: u2 = 0,
/// Bytes somebody typed that the guest has not read. A console nobody can type at is a console
/// a shell cannot be used from, so the port holds what arrives until the guest asks for it.
typed: [input_room]u8 = @splat(0),
held: usize = 0,
/// Whether the transmitter going free is waiting to be told about. Set when a byte leaves and
/// when the guest asks to hear about it, cleared by the read that services it.
empty_latched: bool = false,
/// The modem control register. A guest sets the loopback bit and expects to read its own control
/// lines back as status, which is how a driver decides the port exists at all.
mcr: u8 = 0,
/// Something to watch the guest say, and whether it has said it yet. A caller testing a guest
/// runs it until it prints a thing it knows rather than until a clock runs out, which is the
/// difference between a test that takes a second and one that takes a minute.
watch: []const u8 = &.{},
said: bool = false,
/// Somewhere else the bytes go, beside the sink. What a guest says is part of the account of a
/// run, and a caller writing that account down wants it in the same place as everything else.
echo: ?@import("../mirage-device.zig").Echo = null,
/// The last bytes the guest said, as many as the thing being watched for is long. Compared whole
/// each time rather than carried as a position: a match that can begin again inside itself is
/// easy to get wrong that way, and `aab` really is inside `aaab`.
recent: [@import("../mirage-device.zig").max_watch]u8 = @splat(0),
heard: usize = 0,
/// Bytes the sink would not take. A byte lost in silence is a bug that hides itself.
dropped: u64 = 0,
/// What the guest asked to be interrupted for. The transmitter is never busy, so the
/// transmit bit is the whole of what matters here.
ier: u8 = 0,
/// Set in the scratch register, read back unchanged. The driver's probe writes a byte here
/// and reads it to decide the port exists, so a port that forgets it looks absent.
scratch: u8 = 0,
/// The line control register. Its top bit swaps the first two registers for the two halves of
/// the baud rate divisor, so a port that ignored this register would print the divisor a driver
/// writes as if it were a character. Weir sets 115200 baud and 0xd9 came out of the console.
lcr: u8 = 0,
divisor_low: u8 = 0,
divisor_high: u8 = 0,

pub fn device(self: *Uart16550, port: u64) Bus.Device {
    return .{
        .base = port,
        .len = @as(u64, len) << self.shift,
        .ctx = self,
        .vtable = &.{ .read = Uart16550.read, .write = Uart16550.write },
    };
}

/// Whether the port has an interrupt to raise. The transmitter is always free, so the only
/// question is whether the guest asked to hear about it. The run loop reads this and moves
/// the port's interrupt line to match.
pub fn signalling(self: *const Uart16550) bool {
    if (self.held > 0 and self.ier & ier_rdi != 0) return true;
    return self.empty_latched and self.ier & ier_thri != 0;
}

/// Give the port bytes somebody typed. Returns how many it took: a guest that is not reading
/// fills the port, and a caller that dropped the rest in silence would lose keystrokes.
pub fn hears(self: *Uart16550, bytes: []const u8) usize {
    const room = self.typed.len - self.held;
    const taken = @min(room, bytes.len);
    @memcpy(self.typed[self.held..][0..taken], bytes[0..taken]);
    self.held += taken;
    return taken;
}

/// The next byte the guest reads out of the receive register. A port with nothing waiting reads
/// zero, which is what a real one does with an empty receiver.
fn take(self: *Uart16550) u64 {
    if (self.held == 0) return 0;
    const byte = self.typed[0];
    std.mem.copyForwards(u8, self.typed[0 .. self.held - 1], self.typed[1..self.held]);
    self.held -= 1;
    return byte;
}

/// An adapter for the run loop's poll path. The loop raises GSI `intid` when the
/// poll returns true, and lowers it when false.
pub fn service(self: *Uart16550, intid: u32) Service {
    return .{ .ctx = self, .intid = intid, .poll = Uart16550.poll };
}

fn poll(ctx: *anyopaque, memory: *GuestMemory) Service.Error!bool {
    _ = memory;
    const self: *Uart16550 = @ptrCast(@alignCast(ctx));
    return self.signalling();
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    _ = size;
    const self: *Uart16550 = @ptrCast(@alignCast(ctx));
    return switch (offset >> self.shift) {
        reg.lsr => lsr_ready | (if (self.held > 0) lsr_data else 0),
        reg.thr => if (self.dlab()) self.divisor_low else self.take(),
        reg.ier => if (self.dlab()) self.divisor_high else self.ier,
        // Reading the identification register is how a driver's handler learns what to service
        // and clears it. A byte that arrived outranks the transmitter going free, and the
        // transmitter is free again at once, so the next read says so too.
        reg.iir_fcr => if (self.held > 0 and self.ier & ier_rdi != 0)
            iir_rdi
        else if (self.empty_latched and self.ier & ier_thri != 0) serviced: {
            // Reading this register is how a handler services the transmitter going free, and
            // servicing it is what clears it. A port that kept reporting it would be asking to
            // be interrupted again the moment the handler returned.
            self.empty_latched = false;
            break :serviced iir_thri;
        } else iir_none,
        reg.lcr => self.lcr,
        reg.scr => self.scratch,
        reg.mcr => self.mcr,
        reg.msr => self.modem(),
        else => 0,
    };
}

/// Take one byte of what the guest said and see whether it has now said the thing being watched
/// for. The match runs over the stream rather than over a line, so the thing may be split across
/// however many writes the guest made.
fn hear(self: *@This(), byte: u8) void {
    if (self.echo) |also| also.byte(also.ctx, byte);
    if (self.watch.len == 0 or self.said) return;
    if (self.watch.len > self.recent.len) return;

    const wanted = self.watch.len;
    if (self.heard < wanted) {
        self.recent[self.heard] = byte;
        self.heard += 1;
    } else {
        std.mem.copyForwards(u8, self.recent[0 .. wanted - 1], self.recent[1..wanted]);
        self.recent[wanted - 1] = byte;
    }

    if (self.heard == wanted and std.mem.eql(u8, self.recent[0..wanted], self.watch)) self.said = true;
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    _ = size;
    const self: *Uart16550 = @ptrCast(@alignCast(ctx));
    switch (offset >> self.shift) {
        reg.thr => if (self.dlab()) {
            self.divisor_low = @truncate(value);
        } else {
            self.hear(@truncate(value));
            self.sink.writeByte(@truncate(value)) catch {
                self.dropped += 1;
            };
            // The byte is gone, so the transmitter is free again and says so once.
            self.empty_latched = true;
        },
        reg.ier => if (self.dlab()) {
            self.divisor_high = @truncate(value);
        } else {
            // Asking to hear about a free transmitter, while it is already free, is answered.
            // That is how a driver starts a transmission it has nothing queued behind.
            if (value & ier_thri != 0 and self.ier & ier_thri == 0) self.empty_latched = true;
            self.ier = @truncate(value);
        },
        reg.lcr => self.lcr = @truncate(value),
        reg.scr => self.scratch = @truncate(value),
        // IIR/FCR, MCR, MSR: accepted and ignored.
        reg.mcr => self.mcr = @truncate(value),
        // IIR/FCR and MSR: accepted and ignored. The status is wiring, not a register a guest sets.
        reg.iir_fcr, reg.msr => {},
        else => {},
    }
}

test "a byte written to the 16550 transmit register reaches the sink" {
    var buf: [16]u8 = undefined;
    var sink = std.Io.Writer.fixed(&buf);
    var uart: Uart16550 = .{ .sink = &sink };
    var devices = [_]Bus.Device{uart.device(0x3f8)};
    var bus: Bus = .{ .devices = &devices };
    bus.write(0x3f8, .byte, 'M');
    try testing.expectEqualSlices(u8, "M", sink.buffered());
}

test "the line status register reports the transmitter ready" {
    // read 0x3f8+5 -> 0x60 (THRE|TEMT) so the guest never spins
    var buf: [16]u8 = undefined;
    var sink = std.Io.Writer.fixed(&buf);
    var uart: Uart16550 = .{ .sink = &sink };
    var devices = [_]Bus.Device{uart.device(0x3f8)};
    var bus: Bus = .{ .devices = &devices };
    try testing.expectEqual(@as(u64, 0x60), bus.read(0x3f8 + 5, .byte));
}

test "a register shift spreads the registers four bytes apart" {
    var buf: [16]u8 = undefined;
    var sink = std.Io.Writer.fixed(&buf);
    var uart: Uart16550 = .{ .sink = &sink, .shift = 2 };
    var devices = [_]Bus.Device{uart.device(0x1000)};
    var bus: Bus = .{ .devices = &devices };

    try testing.expectEqual(@as(u64, len * 4), devices[0].len);
    try testing.expectEqual(@as(u64, 0x60), bus.read(0x1000 + 5 * 4, .word));
    bus.write(0x1000, .word, 'W');
    try testing.expectEqualSlices(u8, "W", sink.buffered());
}

test "the uart service reports the transmit interrupt" {
    var buf: [16]u8 = undefined;
    var sink = std.Io.Writer.fixed(&buf);
    var uart: Uart16550 = .{ .sink = &sink };
    var devices = [_]Bus.Device{uart.device(0x3f8)};
    var bus: Bus = .{ .devices = &devices };

    var regions: [0]GuestMemory.Region = .{};
    var mem: GuestMemory = .{ .regions = &regions };

    var s = uart.service(4);
    try std.testing.expect(!(try s.poll(s.ctx, &mem)));

    bus.write(0x3f8 + 1, .byte, ier_thri);
    try std.testing.expect(try s.poll(s.ctx, &mem));
}

/// Whether the divisor latch is open. The driver sets it, writes both halves of the divisor and
/// clears it again, and the two registers underneath mean something else in between.
fn dlab(self: *const Uart16550) bool {
    return self.lcr & lcr_dlab != 0;
}

test "the divisor a driver writes goes to the latch and not to the console" {
    var written: [8]u8 = @splat(0);
    var writer = std.Io.Writer.fixed(&written);
    var port: Uart16550 = .{ .sink = &writer };
    var one = port.device(0);

    // 25 MHz divided by 217 is 115207 baud, which is how Weir asks for 115200 on this board.
    const divisor = 217;
    one.vtable.write(one.ctx, reg.lcr, .byte, lcr_dlab);
    one.vtable.write(one.ctx, reg.thr, .byte, divisor);
    one.vtable.write(one.ctx, reg.ier, .byte, 0);
    try testing.expectEqual(@as(u64, divisor), one.vtable.read(one.ctx, reg.thr, .byte));
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, reg.ier, .byte));
    try testing.expectEqual(@as(usize, 0), writer.end);

    // With the latch closed again the same offsets are the transmitter and the interrupt enable.
    one.vtable.write(one.ctx, reg.lcr, .byte, 3);
    one.vtable.write(one.ctx, reg.thr, .byte, 'k');
    one.vtable.write(one.ctx, reg.ier, .byte, ier_thri);
    try testing.expectEqualSlices(u8, "k", written[0..writer.end]);
    try testing.expectEqual(@as(u64, ier_thri), one.vtable.read(one.ctx, reg.ier, .byte));
    // The line control register reads back what was written, which is how a probe finds the port.
    try testing.expectEqual(@as(u64, 3), one.vtable.read(one.ctx, reg.lcr, .byte));
}

test "a byte somebody typed waits in the port until the guest reads it" {
    var written: [8]u8 = @splat(0);
    var writer = std.Io.Writer.fixed(&written);
    var port: Uart16550 = .{ .sink = &writer };
    var one = port.device(0);

    // Nothing waiting: the line status says so and the receive register reads zero.
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, reg.lsr, .byte) & lsr_data);
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, reg.thr, .byte));

    try testing.expectEqual(@as(usize, 2), port.hears("hi"));
    try testing.expectEqual(@as(u64, lsr_data), one.vtable.read(one.ctx, reg.lsr, .byte) & lsr_data);
    try testing.expectEqual(@as(u64, 'h'), one.vtable.read(one.ctx, reg.thr, .byte));
    try testing.expectEqual(@as(u64, 'i'), one.vtable.read(one.ctx, reg.thr, .byte));
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, reg.lsr, .byte) & lsr_data);

    // A guest that asked to hear about an arrival is told, and the identification register names
    // the arrival ahead of the transmitter being free.
    one.vtable.write(one.ctx, reg.ier, .byte, ier_rdi | ier_thri);
    try testing.expectEqual(@as(u64, iir_thri), one.vtable.read(one.ctx, reg.iir_fcr, .byte));
    _ = port.hears("x");
    try std.testing.expect(port.signalling());
    try testing.expectEqual(@as(u64, iir_rdi), one.vtable.read(one.ctx, reg.iir_fcr, .byte));

    // The port holds what it can and says how much, rather than losing the rest quietly.
    var flood: [input_room + 4]u8 = @splat('z');
    _ = one.vtable.read(one.ctx, reg.thr, .byte);
    try testing.expectEqual(@as(usize, input_room), port.hears(&flood));
    try testing.expectEqual(@as(usize, 0), port.hears("more"));
}

test "the transmitter going free is told once and not for as long as it is free" {
    var written: [8]u8 = @splat(0);
    var writer = std.Io.Writer.fixed(&written);
    var port: Uart16550 = .{ .sink = &writer };
    var one = port.device(0);

    // Nobody has asked, so nothing is pending however free the transmitter is.
    try std.testing.expect(!port.signalling());

    // Asking, while it is free, is answered once.
    one.vtable.write(one.ctx, reg.ier, .byte, ier_thri);
    try std.testing.expect(port.signalling());
    try testing.expectEqual(@as(u64, iir_thri), one.vtable.read(one.ctx, reg.iir_fcr, .byte));
    // Serviced, so it is quiet until something happens again. A port that stayed asserted here
    // would re-enter the handler for ever.
    try std.testing.expect(!port.signalling());
    try testing.expectEqual(@as(u64, iir_none), one.vtable.read(one.ctx, reg.iir_fcr, .byte));

    // A byte sent makes it free again, once.
    one.vtable.write(one.ctx, reg.thr, .byte, 'k');
    try std.testing.expect(port.signalling());
    try testing.expectEqual(@as(u64, iir_thri), one.vtable.read(one.ctx, reg.iir_fcr, .byte));
    try std.testing.expect(!port.signalling());
}

/// The modem status the guest reads.
///
/// A driver decides whether a port is there by setting the loopback bit with two control lines
/// raised and checking that they come back as status. A port that answered zero would be read as
/// absent, and then nothing can open it: Linux's 8250 writes `UART_MCR_LOOP | 0x0A` and requires
/// 0x90 back, which is request-to-send and the second output appearing as clear-to-send and
/// carrier. Outside loopback the lines read as a cable that is plugged in, because a console whose
/// carrier is low blocks whoever opens it.
fn modem(self: *const Uart16550) u8 {
    if (self.mcr & mcr_loop == 0) return msr_connected;
    var status: u8 = 0;
    if (self.mcr & mcr_dtr != 0) status |= msr_dsr;
    if (self.mcr & mcr_rts != 0) status |= msr_cts;
    if (self.mcr & mcr_out1 != 0) status |= msr_ring;
    if (self.mcr & mcr_out2 != 0) status |= msr_carrier;
    return status;
}

test "the port answers the existence test a driver uses to find it" {
    var written: [8]u8 = @splat(0);
    var writer = std.Io.Writer.fixed(&written);
    var port: Uart16550 = .{ .sink = &writer };
    var one = port.device(0);

    // Linux's 8250 writes this exact value and refuses the port unless the status reads 0x90:
    // request to send and the second output, looped back as clear to send and carrier.
    one.vtable.write(one.ctx, reg.mcr, .byte, mcr_loop | 0x0a);
    try testing.expectEqual(@as(u64, 0x90), one.vtable.read(one.ctx, reg.msr, .byte) & 0xf0);

    // Every control line comes back on its own status line.
    one.vtable.write(one.ctx, reg.mcr, .byte, mcr_loop | mcr_dtr | mcr_out1);
    try testing.expectEqual(@as(u64, msr_dsr | msr_ring), one.vtable.read(one.ctx, reg.msr, .byte));

    // The control register reads back what was written, which the same driver saves and restores.
    try testing.expectEqual(@as(u64, mcr_loop | mcr_dtr | mcr_out1), one.vtable.read(one.ctx, reg.mcr, .byte));

    // Outside loopback the lines read as a cable that is plugged in. A console with no carrier
    // blocks whoever opens it.
    one.vtable.write(one.ctx, reg.mcr, .byte, 0);
    try testing.expectEqual(@as(u64, msr_connected), one.vtable.read(one.ctx, reg.msr, .byte));
    try std.testing.expect(msr_connected & msr_carrier != 0);
}
