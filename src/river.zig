//! `mirage run --machine river`: the files the command line names, and the terminal.

const std = @import("std");
const device = @import("mirage-device");
const Machine = @import("mirage-machine").river;
const Options = @import("Options.zig");
const Disk = @import("Disk.zig");

const Media = Machine.Media;
const Watcher = Machine.Watcher;

const file_limit: std.Io.Limit = .limited(1 << 30);

/// `mirage run --machine river`. Whatever the guest prints goes to `out` and what this program has
/// to say goes to `say`.
pub fn run(gpa: std.mem.Allocator, io: std.Io, out: *std.Io.Writer, say: *std.Io.Writer, options: Options) !void {
    if (try options.complain(say, 1)) return;
    // The complaint above has already refused a run with no tree.
    const tree_path = options.machine.get("dtb").?;
    const blob = std.Io.Dir.cwd().readFileAlloc(io, tree_path, gpa, file_limit) catch |err| {
        try say.print("cannot read {s}: {t}\n", .{ tree_path, err });
        return;
    };
    defer gpa.free(blob);

    const spi = options.asked("spi-nor") orelse Options.Device{};
    const reader = options.asked("sdhci") orelse Options.Device{};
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
    var card: ?Disk = null;
    defer if (card) |*one| one.close();
    if (options.disk orelse reader.get("image")) |path| {
        card = try Disk.openOrSay(io, path, Machine.card_unit, say) orelse return;
    }
    var media: Media = .{ .image = loaded[0], .fsbl = loaded[1], .firmware = loaded[2], .card = if (card) |one| one.bytes else null };
    const files = [_][]const u8{ "rom", "albion-rom", "albion-tree" };
    var read: [files.len]?[]u8 = @splat(null);
    defer for (read) |one| if (one) |bytes| gpa.free(bytes);
    for (files, 0..) |key, index| {
        const path = options.machine.get(key) orelse continue;
        read[index] = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, file_limit) catch |err| {
            try say.print("cannot read {s}: {t}\n", .{ path, err });
            return;
        };
    }
    media.rom = read[0];
    if (read[1]) |rom| {
        var seed: [32]u8 = undefined;
        io.random(&seed);
        media.albion = .{
            .rom = rom,
            .tree = read[2].?,
            // The complaint above has already refused a text that is not a number.
            .boot = std.fmt.parseInt(u64, options.machine.get("albion-boot").?, 0) catch unreachable,
            .window = std.fmt.parseInt(u64, options.machine.get("albion-window").?, 0) catch unreachable,
            .seed = seed,
            .say = say,
        };
        try say.writeAll("albion: this enclave is emulated and protects nothing\n");
        try say.flush();
    }

    const machine = Machine.create(gpa, blob, media, out) catch |err| {
        try say.print("the board cannot be filled: {t}\n", .{err});
        return;
    };
    defer machine.destroy();
    machine.uart.watch = options.stop_on orelse &.{};
    const skipped = machine.layout.skipped[0..machine.layout.skipped_count];
    if (skipped.len > 0) {
        try say.writeAll("not modelled:");
        for (skipped) |name| try say.print(" {s}", .{name});
        try say.writeAll("\n");
        try say.flush();
    }

    // A person at a terminal drives the guest's console. A run under a pipe, which is every gate,
    // is left alone.
    const driven = Console.take();
    defer Console.give();

    var watcher: Watcher = .{
        .heard = &machine.uart.said,
        .out = out,
        .io = io,
        .port = if (driven) &machine.uart else null,
        .keys = Console.poll,
        .farewell = Console.farewell,
        .deadline = if (options.seconds) |limit|
            std.Io.Clock.awake.now(io).nanoseconds + @as(i96, limit) * std.time.ns_per_s
        else
            null,
    };
    if (driven) try say.writeAll("the console is yours, control and ] to leave\r\n");
    const budget = options.exits * machine.cpu.quantum;

    const reason = machine.go(budget, watcher.host()) catch |err| {
        try out.flush();
        try say.print("the guest stopped badly: {t}\n", .{err});
        try stopped(machine, say);
        return;
    };
    _ = reason;
    try out.flush();
    if (watcher.quit) return;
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
}

/// The terminal a person drives this machine from.
///
/// A console is only taken over where there is one: a run under a pipe, which is every gate, is
/// left exactly as it was. The terminal goes raw so that a keystroke reaches the guest instead of
/// the shell that started this, which also means the key that would have ended this program now
/// belongs to the guest. Control and the right bracket is the way out, as it is in a telnet.
pub const Console = struct {
    /// Control and `]`, which ends the run and is never passed on.
    pub const farewell: u8 = 0x1d;

    var saved: ?std.posix.termios = null;

    /// Take the terminal, and say whether it was taken. A terminal nobody can restore is worse
    /// than one that was never taken, so the caller must `give` it back on every path out.
    ///
    /// Asking for the terminal's settings is the test for whether there is one: a run under a
    /// pipe has none and the call fails, which is the answer without a second question.
    pub fn take() bool {
        const was = std.posix.tcgetattr(std.posix.STDIN_FILENO) catch return false;
        saved = was;
        var raw = was;
        raw.lflag.ECHO = false;
        raw.lflag.ICANON = false;
        // The guest gets the interrupt and quit keys, because a shell inside it needs them.
        raw.lflag.ISIG = false;
        raw.lflag.IEXTEN = false;
        raw.iflag.IXON = false;
        raw.iflag.ICRNL = false;
        raw.iflag.INLCR = false;
        raw.iflag.BRKINT = false;
        raw.oflag.OPOST = false;
        raw.cc[@backingInt(std.posix.V.MIN)] = 0;
        raw.cc[@backingInt(std.posix.V.TIME)] = 0;
        std.posix.tcsetattr(std.posix.STDIN_FILENO, .FLUSH, raw) catch return false;
        return true;
    }

    pub fn give() void {
        const was = saved orelse return;
        std.posix.tcsetattr(std.posix.STDIN_FILENO, .FLUSH, was) catch {};
        saved = null;
    }

    /// Whatever has been typed since the last look, which is nothing most of the time.
    pub fn poll(into: []u8) []const u8 {
        const got = std.posix.read(std.posix.STDIN_FILENO, into) catch return into[0..0];
        return into[0..got];
    }
};
