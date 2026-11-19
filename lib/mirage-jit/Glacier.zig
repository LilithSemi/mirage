//! The words of a Glacier kernel, run as native code on the machine this program is on.
//!
//! The card model holds the threads, the barrier, the counters and the registers a host reads. The
//! words are RISC-V, so running them means compiling them: Vulcan lifts the region a warp reaches
//! into its own intermediate form, compiles that for this cpu, and the result is called with the
//! warp's state. Nothing here decodes an instruction.
//!
//! A region is kept once it is compiled. One dispatch launches the same kernel for every workgroup
//! of a grid, so compiling it again for each one would cost more than running it. A host that
//! rewrites the aperture strobes flush, which is what makes the keeping safe.

const std = @import("std");
const device = @import("mirage-device");
const ir = @import("vulcan-ir");
const opt = @import("vulcan-opt");
const vulcan = @import("vulcan-target");

const Core = device.Glacier.Core;
const decode = vulcan.glacier.decode;
const lift = vulcan.glacier.lift;

const Jit = @This();

comptime {
    // Both sides count the arguments a launch carries, and a launch here is copied into a warp
    // there whole. The hardware's count is what both of them were written from.
    std.debug.assert(Core.launch_args == vulcan.glacier.encode.Csr.launch_args);
    std.debug.assert(Core.warp_registers == @typeInfo(@FieldType(lift.Warp, "x")).array.len);
}

allocator: std.mem.Allocator,
/// The card's memory and the fabric address it answers at, which is how a kernel reaches a buffer.
fabric: []u8,
fabric_at: u32,
/// The core's private scratch, one slice per warp in the order the warps are numbered, and the
/// address the first of them is reported at.
scratch: []u8,
shared: []u8 = &.{},
shared_at: u32 = 0,
scratch_at: u32,
/// The state of every warp. An engine owns this rather than the caller, because the compiled code
/// reads the shape of it and only this side knows that shape.
room: []align(@alignOf(State)) u8,

/// Whether the lifted form is tuned before it is compiled. Every scalar register starts in a stack
/// slot for the first pass to promote, so a kernel this is off for is correct and slow.
tuned: bool = true,

/// Regions already compiled, and the code a flush gave up on.
held: std.ArrayList(Region) = .empty,
spent: std.ArrayList(vulcan.native.CodeBuffer) = .empty,
/// Held while those two are read or written, because every warp runs on a thread of its own.
lock: std.Io.Mutex = .init,
/// What the locking is done through, taken from the seam. Every operation on a lock needs one, and
/// the calls the core makes carry none of their own.
io: std.Io = undefined,

/// Regions compiled, and the launches whose words this could not compile. Counted because a
/// kernel nothing could run reads to a guest like a kernel that faulted, and the difference
/// belongs to whoever is running this program.
compiled: u64 = 0,
/// How often a host rewrote a program and this let go of what it had made of the last one.
flushes: u64 = 0,
/// What the program says now, and whether it has to be read again. A rewrite only says the words
/// moved, so the stamp is taken when a region is next wanted rather than on every rewrite.
stamp: u64 = 0,
stale: bool = true,
/// How long the compiles took, in nanoseconds, so a run says whether the time went into making
/// code or into running it.
compiling: u64 = 0,
refused: u64 = 0,
/// The first word of a refused kernel that nothing decodes, and where it sits. A count alone
/// sends whoever reads it hunting through a kernel of hundreds of words, so the model says which
/// word it was: the same question took an afternoon once.
/// Lanes the card holds, which the lift compiles each region for.
lanes: u32 = 0,
refused_word: u32 = 0,
refused_at: u32 = 0,
/// Warps that were stopped where they looped rather than retiring, and the word the first of them
/// was on. A kernel that never ends reads to a host as a submission that timed out, and the pc is
/// what says which loop it was in.
stopped: u64 = 0,
stopped_at: u32 = 0,

/// What a warp reports where its words are words this cannot run.
///
/// The vector set and the float set are not lifted yet, so a kernel that holds one reaches this.
/// The hardware reports no such code, because a fault code there is whatever register an `ecall`
/// named, which is why the count above is the honest signal and this is only what the warp carries
/// back.
pub const refused_code: u32 = 0xffff_ffff;

/// How many regions this keeps before it lets go of all of them. A few programs of a few hundred
/// words each sit well inside it.
const kept_regions = 1024;

pub const Region = struct {
    /// The byte offset into the aperture the region starts at.
    entry: u32,
    code: vulcan.native.CodeBuffer,
    /// Which program this was made of. A driver that swaps between a few programs rewrites the
    /// aperture every time, and code made of one program says nothing about another.
    stamp: u64,
};

/// What one warp holds: the state the compiled code reads and writes, and whoever answers the
/// accesses that code does not serve itself. The state is first, because its address is the only
/// argument a compiled region takes.
const State = extern struct {
    warp: lift.Warp = .{},
    jit: *Jit = undefined,
};

/// A compiled region, as something to call.
const Run = *const fn (state: *lift.Warp) callconv(.c) u32;

/// What an engine needs to answer a kernel's accesses.
pub const Parts = struct {
    /// The card's memory, and the fabric address it starts at.
    fabric: []u8,
    fabric_at: u64,
    /// The private scratch of every warp, and the address the first warp's slice is reported at.
    scratch: []u8,
    scratch_at: u64,
    /// Resident warps, which is how much state there is to hold.
    warps: u8,
    /// The board's workgroup memory, and where it answers. Every warp of the core reaches the
    /// same bytes, so a kernel reads the one address from the core rather than its own slice.
    shared: []u8 = &.{},
    shared_at: u64 = 0,
    /// Lanes the card's datapath holds. The lift is given it so the loop over lanes becomes
    /// straight line code rather than four turns through memory, which is most of what a kernel
    /// of vector words costs.
    lanes: u8 = 0,
};

pub const Error = error{
    /// A run of memory the atomics could not work against. A word atomic reads and writes a whole
    /// word at once, which a host cannot do to an address it holds unaligned.
    Unaligned,
    /// An address the card answers that does not fit the thirty two bits a kernel addresses with.
    TooHigh,
} || std.mem.Allocator.Error;

pub fn init(allocator: std.mem.Allocator, parts: Parts) Error!Jit {
    if (parts.fabric_at > std.math.maxInt(u32) or parts.scratch_at > std.math.maxInt(u32)) {
        return error.TooHigh;
    }
    if (@intFromPtr(parts.fabric.ptr) % 4 != 0 or @intFromPtr(parts.scratch.ptr) % 4 != 0) {
        return error.Unaligned;
    }
    return .{
        .allocator = allocator,
        .fabric = parts.fabric,
        .fabric_at = @intCast(parts.fabric_at),
        .scratch = parts.scratch,
        .scratch_at = @intCast(parts.scratch_at),
        .shared = parts.shared,
        .shared_at = @intCast(parts.shared_at),
        .lanes = parts.lanes,
        .room = try allocator.alignedAlloc(u8, .of(State), @as(usize, parts.warps) * @sizeOf(State)),
    };
}

pub fn deinit(self: *Jit) void {
    for (self.held.items) |*each| each.code.deinit();
    for (self.spent.items) |*each| each.deinit();
    self.held.deinit(self.allocator);
    self.spent.deinit(self.allocator);
    self.allocator.free(self.room);
    self.* = undefined;
}

/// The seam the core drives this through.
pub fn engine(self: *Jit, io: std.Io) Core.Engine {
    self.io = io;
    return .{
        .ctx = self,
        .io = io,
        .room = @sizeOf(State),
        .begin = begin,
        .carry = carry,
        .halt = halt,
        .peek = peek,
        .where = where,
        .flush = flush,
    };
}

fn of(state: []u8) *State {
    return @ptrCast(@alignCast(state.ptr));
}

fn stateHeld(state: []const u8) *const State {
    return @ptrCast(@alignCast(state.ptr));
}

fn begin(ctx: *anyopaque, state: []u8, which: u8, from: Core.Launch, shape: Core.Shape) void {
    const self: *Jit = @ptrCast(@alignCast(ctx));
    const one = of(state);
    one.* = .{
        .jit = self,
        .warp = .{
            .pc = from.pc,
            .hart_id = which,
            .hart_count = shape.warps,
            // The core adds a warp's own number to the base it was launched with, so one dispatch
            // covers a run of workgroups and a kernel reads which of them it is.
            .workgroup_id = from.workgroup_base + which,
            // Zero asks for the resident warps instead, which is the answer the core's own
            // register gives.
            .grid_dim = if (from.grid_dim == 0) shape.warps else from.grid_dim,
            .args = from.args,
            // Compiled code reads both rather than having them baked in, so one engine serves
            // every profile. The count is the datapath the card was built with, the mask is the
            // lanes this launch asked for.
            .lane_count = shape.lanes,
            .lane_mask = from.lanes,
            .fabric = self.fabric.ptr,
            .fabric_at = self.fabric_at,
            .shared_at = self.shared_at,
            .shared_size = @intCast(self.shared.len),
            .fabric_size = @intCast(self.fabric.len),
            .away = answer,
            .away_ctx = one,
        },
    };

    const per = shape.scratch_per_warp;
    const at = @as(usize, which) * per;
    if (per != 0 and at + per <= self.scratch.len) {
        one.warp.scratch = self.scratch[at..].ptr;
        one.warp.scratch_at = self.scratch_at + @as(u32, @intCast(at));
        one.warp.scratch_size = per;
        // A kernel starts its stack at one past the top of its own slice and spills downwards,
        // which is what the hardware answers `mscratch` with.
        one.warp.scratch_top = one.warp.scratch_at + per;
    }
}

fn carry(ctx: *anyopaque, state: []u8, program: []const u32) Core.Stop {
    const self: *Jit = @ptrCast(@alignCast(ctx));
    const one = of(state);

    const run = self.regionFor(one.warp.pc, program) catch {
        // Words this cannot run are a limit of this model and not a kernel being wrong, so the
        // warp carries a code of its own back and the count says how often it happened.
        one.warp.fault_code = refused_code;
        return .faulted;
    };

    return switch (run(&one.warp)) {
        @backingInt(lift.Exit.retired) => .retired,
        @backingInt(lift.Exit.faulted) => .faulted,
        @backingInt(lift.Exit.parked) => .parked,
        @backingInt(lift.Exit.jumped) => .jumped,
        @backingInt(lift.Exit.stopped) => blk: {
            self.stopped += 1;
            if (self.stopped_at == 0) self.stopped_at = one.warp.pc;
            break :blk .stopped;
        },
        // A compiled region answers with one of the five. Anything else is this side having
        // compiled something other than what it lifted.
        else => unreachable,
    };
}

fn halt(ctx: *anyopaque, state: []u8, asked: bool) void {
    _ = ctx;
    // The compiled code reads this where control flows backwards. One thread writes it and another
    // reads it, so it goes as one whole access.
    @atomicStore(u32, &of(state).warp.stop, @intFromBool(asked), .release);
}

fn peek(ctx: *anyopaque, state: []const u8, which: u5) u32 {
    _ = ctx;
    return stateHeld(state).warp.x[which];
}

fn where(ctx: *anyopaque, state: []const u8) Core.Where {
    _ = ctx;
    const one = stateHeld(state);
    return .{
        .pc = one.warp.pc,
        .fault_code = one.warp.fault_code,
        .fault_at = one.warp.fault_at,
        .fault_pc = one.warp.fault_pc,
        .bus_error = one.warp.bus_error != 0,
    };
}

fn flush(ctx: *anyopaque) void {
    const self: *Jit = @ptrCast(@alignCast(ctx));
    self.lock.lockUncancelable(self.io);
    defer self.lock.unlock(self.io);
    self.flushes += 1;

    // Nothing is thrown away here. A driver swaps between a few programs and rewrites the aperture
    // for each one, so code made earlier is wanted again within the same draw, and compiling it
    // once a rewrite costs more than every other thing this model does. What a region was made of
    // is what says whether it still answers, so the words are read again when one is next wanted.
    self.stale = true;

    // A guest that uploads program after program would otherwise keep every one of them. Letting
    // go of the lot at a bound is a cost paid once, and the pages wait for the engine to go
    // because a warp may be inside one of them.
    if (self.held.items.len >= kept_regions) {
        for (self.held.items) |each| self.spent.appendAssumeCapacity(each.code);
        self.held.clearRetainingCapacity();
    }
}

/// The compiled region a warp at this program counter runs, compiling it where this is the first
/// warp to reach it.
/// Name the first word of a program that nothing decodes, for a kernel that was refused. The
/// lift says a region cannot be compiled without saying which word stopped it, so this walks the
/// words the same way and keeps the first one that is not a word of this core.
fn blame(self: *Jit, program: []const u32) void {
    for (program, 0..) |word, at| {
        _ = decode.one(word) catch {
            self.refused_word = word;
            self.refused_at = @intCast(at);
            return;
        };
    }
}
fn regionFor(self: *Jit, pc: u32, program: []const u32) !Run {
    self.lock.lockUncancelable(self.io);
    defer self.lock.unlock(self.io);
    // What the words say now. Reading them again costs a pass over a few hundred of them, once a
    // rewrite, against compiling a region of them, which is a thousand times that.
    if (self.stale) {
        self.stamp = std.hash.Wyhash.hash(0, std.mem.sliceAsBytes(program));
        self.stale = false;
    }

    for (self.held.items) |*each| {
        if (each.entry == pc and each.stamp == self.stamp) return each.code.entry(Run, 0);
    }

    var func = ir.function.Function.init(self.allocator);
    var began: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &began);
    defer func.deinit();

    lift.region(self.allocator, &func, program, pc, self.lanes) catch {
        self.refused += 1;
        self.blame(program);
        return error.Refused;
    };
    if (self.tuned) _ = opt.optimize(self.allocator, &func) catch false;

    var code = vulcan.native.jitFunction(self.allocator, &func) catch {
        self.refused += 1;
        return error.Refused;
    };
    errdefer code.deinit();

    // Room for every region held, not for this one alone: a flush lets go of all of them at once
    // and cannot ask for memory, so what it will need is taken here.
    try self.spent.ensureUnusedCapacity(self.allocator, self.held.items.len + 1);
    try self.held.append(self.allocator, .{ .entry = pc, .code = code, .stamp = self.stamp });
    var ended: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ended);
    self.compiling += @intCast((ended.sec - began.sec) * std.time.ns_per_s + (ended.nsec - began.nsec));
    self.compiled += 1;
    return self.held.items[self.held.items.len - 1].code.entry(Run, 0);
}

/// What the compiled code does not serve itself: every atomic, because neither host backend lowers
/// one yet, and every address no run of memory holds.
///
/// An access that reached nothing is reported by its address alone. The word that sent it is known
/// where a region is lifted and is not carried this far, so the card answers the fault pc with
/// zero where the hardware answers with the word.
fn answer(ctx: ?*anyopaque, at: u32, value: u32, kind: u32) callconv(.c) u64 {
    const one: *State = @ptrCast(@alignCast(ctx.?));
    const self = one.jit;

    if (kind & lift.away.atomic != 0) {
        if (self.cell(at)) |place| {
            const old = switch (@as(decode.Atomic, @fromBackingInt(@intCast((kind >> lift.away.atomic_shift) & 0b11)))) {
                .add => @atomicRmw(u32, place, .Add, value, .seq_cst),
                .swap => @atomicRmw(u32, place, .Xchg, value, .seq_cst),
                .@"and" => @atomicRmw(u32, place, .And, value, .seq_cst),
                .@"or" => @atomicRmw(u32, place, .Or, value, .seq_cst),
            };
            return lift.away.answered | old;
        }
    }

    // Nothing claimed the address. The access retires with no writeback, and the first one of
    // these explains the run, so a later access does not overwrite what it says.
    if (one.warp.bus_error == 0) {
        one.warp.bus_error = 1;
        one.warp.fault_at = at;
    }
    return 0;
}

/// The word of host memory an address names, for an access that works against a whole word.
fn cell(self: *Jit, at: u32) ?*u32 {
    if (at % 4 != 0) return null;
    if (self.fabric.len >= 4 and at >= self.fabric_at and at - self.fabric_at <= self.fabric.len - 4) {
        return @ptrCast(@alignCast(&self.fabric[at - self.fabric_at]));
    }
    if (self.scratch.len >= 4 and at >= self.scratch_at and at - self.scratch_at <= self.scratch.len - 4) {
        return @ptrCast(@alignCast(&self.scratch[at - self.scratch_at]));
    }
    return null;
}

const GuestMemory = @import("mirage-memory").GuestMemory;
const Card = device.Glacier;
const encode = vulcan.glacier.encode;
const rv = encode.rv;

/// A card with a core, an engine behind it, and the memory all three need. Driven through the
/// core's own window, which is what a transfer into the core window reaches.
const Fixture = struct {
    gpa: std.mem.Allocator,
    threads: std.Io.Threaded = undefined,
    fabric: []align(4) u8 = &.{},
    program: []u32 = &.{},
    scratch: []align(4) u8 = &.{},
    memory: GuestMemory = .{ .regions = &.{} },
    jit: Jit = undefined,
    card: Card = undefined,

    /// A card as small as one can be and still hold a core: a window of sixteen kilobytes, the
    /// smallest mode that fits it, and the profile both Chenega boards carry.
    const asked = "windowsize=16K,res=64x32,core=gc1.mi";

    fn open(self: *Fixture) !void {
        const shape = try Card.Build.parse(asked);
        self.threads = .init(self.gpa, .{});
        self.fabric = try self.gpa.alignedAlloc(u8, .fromByteUnits(4), @intCast(shape.fabricSize()));
        @memset(self.fabric, 0);
        self.program = try self.gpa.alloc(u32, shape.programWords());
        @memset(self.program, 0);
        self.scratch = try self.gpa.alignedAlloc(u8, .fromByteUnits(4), shape.scratchBytes());
        @memset(self.scratch, 0);
        self.jit = try Jit.init(self.gpa, .{
            .fabric = self.fabric,
            .fabric_at = shape.window.at,
            .scratch = self.scratch,
            .scratch_at = shape.scratchAt(),
            .warps = shape.core.?.warps,
            .lanes = shape.core.?.lanes,
        });
        self.card = shape.card(.{
            .memory = &self.memory,
            .fabric = self.fabric,
            .program = self.program,
            .scratch = self.scratch,
            .engine = self.jit.engine(self.threads.io()),
            .room = self.jit.room,
        });
    }

    fn close(self: *Fixture) void {
        self.card.core.?.quiet();
        self.jit.deinit();
        self.gpa.free(self.scratch);
        self.gpa.free(self.program);
        self.gpa.free(self.fabric);
        self.threads.deinit();
    }

    fn core(self: *Fixture) *Core {
        return &self.card.core.?;
    }

    /// The words of a kernel, written into the aperture the way a transfer into the core window
    /// writes them.
    fn load(self: *Fixture, words: []const u32) void {
        for (words, 0..) |each, which| {
            self.core().write(Core.program_at + which * 4, each);
        }
    }

    /// Launch one warp, which is the sequence a host driver uses: the registers, then the run bit
    /// and the strobe in one write.
    fn launch(self: *Fixture, which: u32) void {
        const one = self.core();
        one.write(Core.reg.launch_warp, which);
        one.write(Core.reg.launch_pc, 0);
        one.write(Core.reg.launch_mask, 0xf);
        one.write(Core.reg.control, Core.control_run | Core.control_launch);
    }

    /// Wait for every warp to end by itself, the way a host does: by reading status until it says
    /// the core issued and nothing of it is live. Bounded, so a kernel that never ends fails a
    /// test rather than holding the suite.
    fn settle(self: *Fixture) !void {
        var left: usize = 100_000_000;
        while (left > 0) : (left -= 1) {
            const status = self.core().read(Core.reg.status);
            if (status & Core.status_issued != 0 and status & Core.status_idle != 0) return;
            std.atomic.spinLoopHint();
        }
        return error.TestUnexpectedResult;
    }

    fn word(self: *Fixture, which: usize) u32 {
        return std.mem.readInt(u32, self.fabric[which * 4 ..][0..4], .little);
    }
};

/// What every program here starts with: the base of the window in a register, because a kernel
/// reaches memory by absolute address.
fn windowHigh() u20 {
    const shape = Card.Build.parse(Fixture.asked) catch unreachable;
    return @intCast(shape.window.at >> 12);
}

test "a kernel runs, and writes what the warp it is on was told" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    const csr = encode.Csr;
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.csrrs(.x2, csr.mhartid, .x0),
        // A word for each warp, so what every one of them did stands on its own.
        rv.slli(.x3, .x2, 2),
        rv.add(.x1, .x1, .x3),
        rv.sw(.x2, .x1, 0),
        encode.ebreak,
    });

    const warps = fixture.card.core.?.shape.warps;
    for (0..warps) |which| fixture.launch(@intCast(which));
    try fixture.settle();

    for (0..warps) |which| {
        try std.testing.expectEqual(@as(u32, @intCast(which)), fixture.word(which));
    }
    // Nothing went anywhere it should not have, and the region was compiled once however many
    // warps ran it.
    try std.testing.expectEqual(@as(u32, 0), fixture.core().read(Core.reg.status) & Core.status_bus_error);
    try std.testing.expectEqual(@as(u64, 1), fixture.jit.compiled);
}

test "a kernel reads what its host staged for it" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    const csr = encode.Csr;
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.csrrs(.x2, csr.launchArg(0).?, .x0),
        rv.csrrs(.x3, csr.workgroup_id, .x0),
        rv.csrrs(.x4, csr.grid_dim, .x0),
        rv.sw(.x2, .x1, 0),
        rv.sw(.x3, .x1, 4),
        rv.sw(.x4, .x1, 8),
        encode.ebreak,
    });

    const one = fixture.core();
    one.write(Core.reg.launch_arg0, 0xfeed);
    one.write(Core.reg.workgroup_base, 20);
    one.write(Core.reg.grid_dim, 64);
    fixture.launch(3);
    try fixture.settle();

    try std.testing.expectEqual(@as(u32, 0xfeed), fixture.word(0));
    // The core adds the warp's own number to the base it was launched with.
    try std.testing.expectEqual(@as(u32, 23), fixture.word(1));
    try std.testing.expectEqual(@as(u32, 64), fixture.word(2));
}

test "a kernel rewritten in the aperture is the one that runs" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 11),
        rv.sw(.x2, .x1, 0),
        encode.ebreak,
    });
    fixture.launch(1);
    try fixture.settle();
    try std.testing.expectEqual(@as(u32, 11), fixture.word(0));

    // Another kernel at the same entry. A host rewrites the aperture between kernels and strobes
    // no flush for it, because the hardware has no cache for a rewrite to make stale, so whoever
    // keeps what it compiled has to notice the words changed. A model that keeps the first one
    // runs the wrong kernel and faults nothing, which is the worst way to be wrong.
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 22),
        rv.sw(.x2, .x1, 0),
        encode.ebreak,
    });
    fixture.launch(1);
    try fixture.settle();
    try std.testing.expectEqual(@as(u32, 22), fixture.word(0));
    try std.testing.expectEqual(@as(u64, 2), fixture.jit.compiled);
}

test "every launch argument reaches the kernel that was launched with it" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // A kernel is told where its buffers are and how large they are through these, so an argument
    // that reads as another argument's value, or as zero, is a kernel working on the wrong memory
    // with nothing to say it is.
    const csr = encode.Csr;
    var words: [encode.Csr.launch_args * 2 + 2]u32 = undefined;
    words[0] = rv.lui(.x1, windowHigh());
    for (0..encode.Csr.launch_args) |which| {
        words[1 + which * 2] = rv.csrrs(.x2, csr.launchArg(which).?, .x0);
        words[2 + which * 2] = rv.sw(.x2, .x1, @intCast(which * 4));
    }
    words[words.len - 1] = encode.ebreak;
    fixture.load(&words);

    const one = fixture.core();
    for (0..encode.Csr.launch_args) |which| {
        one.write(Core.reg.launch_arg0 + which * 4, 0x1000 + @as(u32, @intCast(which)));
    }
    fixture.launch(0);
    try fixture.settle();

    for (0..encode.Csr.launch_args) |which| {
        try std.testing.expectEqual(@as(u32, 0x1000 + @as(u32, @intCast(which))), fixture.word(which));
    }
}

/// One float lane word. The target library has no encoder for the vector set, so the forms these
/// tests need are written here: `funct6` and the lane registers, unmasked.
fn opfvv(funct6: u32, vd: u32, vs2: u32, vs1: u32) u32 {
    return (funct6 << 26) | (1 << 25) | (vs2 << 20) | (vs1 << 15) | (1 << 12) | (vd << 7) | 0x57;
}

fn vle32(vd: u32, rs1: u32) u32 {
    return 0x0200_0007 | (rs1 << 15) | (6 << 12) | (vd << 7);
}

fn vse32(vs3: u32, rs1: u32) u32 {
    return 0x0200_0027 | (rs1 << 15) | (6 << 12) | (vs3 << 7);
}

/// How many lanes a mask holds, into a scalar register.
fn vcpop(rd: u32, vs2: u32) u32 {
    return (0x10 << 26) | (1 << 25) | (vs2 << 20) | (16 << 15) | (2 << 12) | (rd << 7) | 0x57;
}

/// A float whose low twelve bits are zero, which every value these tests use is, so one word
/// loads it.
fn float(reg: anytype, value: f32) u32 {
    const bits: u32 = @bitCast(value);
    std.debug.assert(bits & 0xfff == 0);
    return rv.lui(reg, @intCast(bits >> 12));
}

test "a kernel turns its pixel numbers into the floats an edge test needs" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // The convert a rasteriser kernel starts every edge function with: a widening convert of a
    // signed integer to a float, selector eleven of the float unary group.
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 1),
        rv.sw(.x2, .x1, 0),
        rv.addi(.x2, .x0, 2),
        rv.sw(.x2, .x1, 4),
        rv.addi(.x2, .x0, 64),
        rv.sw(.x2, .x1, 8),
        rv.addi(.x2, .x0, -5),
        rv.sw(.x2, .x1, 12),
        rv.addi(.x3, .x1, 64),
        vle32(1, 1),
        opfvv(0x12, 2, 1, 0b01011),
        vse32(2, 3),
        encode.ebreak,
    });
    fixture.launch(0);
    try fixture.settle();

    try std.testing.expectEqual(@as(u64, 0), fixture.jit.refused);
    const want = [_]f32{ 1.0, 2.0, 64.0, -5.0 };
    for (0..fixture.card.core.?.shape.lanes) |lane| {
        try std.testing.expectEqual(@as(u32, @bitCast(want[lane])), fixture.word(16 + lane));
    }
}

test "the float lanes add, subtract, multiply and divide" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        float(.x5, 1.5),
        rv.sw(.x5, .x1, 0),
        float(.x5, 3.0),
        rv.sw(.x5, .x1, 4),
        float(.x5, 8.0),
        rv.sw(.x5, .x1, 8),
        float(.x5, 7.0),
        rv.sw(.x5, .x1, 12),
        float(.x5, 0.5),
        rv.sw(.x5, .x1, 16),
        float(.x5, 1.0),
        rv.sw(.x5, .x1, 20),
        float(.x5, 4.0),
        rv.sw(.x5, .x1, 24),
        float(.x5, 2.0),
        rv.sw(.x5, .x1, 28),

        rv.addi(.x2, .x1, 16),
        vle32(1, 1),
        vle32(2, 2),

        // Each answer goes a block further up the window. A subtract and a divide take the lane
        // named first as the left side, which is the order a kernel is compiled for.
        rv.addi(.x3, .x1, 64),
        opfvv(0x00, 3, 1, 2),
        vse32(3, 3),
        rv.addi(.x3, .x1, 80),
        opfvv(0x02, 4, 1, 2),
        vse32(4, 3),
        rv.addi(.x3, .x1, 96),
        opfvv(0x24, 5, 1, 2),
        vse32(5, 3),
        rv.addi(.x3, .x1, 112),
        opfvv(0x20, 6, 1, 2),
        vse32(6, 3),
        encode.ebreak,
    });
    fixture.launch(0);
    try fixture.settle();

    try std.testing.expectEqual(@as(u64, 0), fixture.jit.refused);
    const want = [_][4]f32{
        .{ 2.0, 4.0, 12.0, 9.0 },
        .{ 1.0, 2.0, 4.0, 5.0 },
        .{ 0.75, 3.0, 32.0, 14.0 },
        .{ 3.0, 3.0, 2.0, 3.5 },
    };
    for (want, 0..) |each, block| {
        for (0..fixture.card.core.?.shape.lanes) |lane| {
            try std.testing.expectEqual(
                @as(u32, @bitCast(each[lane])),
                fixture.word(16 + block * 4 + lane),
            );
        }
    }
}

/// A lane word whose second operand is another lane register.
fn opivv(funct6: u32, vd: u32, vs2: u32, vs1: u32, every: bool) u32 {
    const vm: u32 = if (every) 1 else 0;
    return (funct6 << 26) | (vm << 25) | (vs2 << 20) | (vs1 << 15) | (vd << 7) | 0x57;
}

/// A lane word that reads the mask set or reduces across lanes, which is how a kernel turns what
/// its lanes found into a branch it can take.
fn opmvv(funct6: u32, vd: u32, vs2: u32, vs1: u32) u32 {
    return (funct6 << 26) | (1 << 25) | (vs2 << 20) | (vs1 << 15) | (2 << 12) | (vd << 7) | 0x57;
}

/// A lane word whose second operand is a five bit immediate.
fn opivi(funct6: u32, vd: u32, vs2: u32, imm: u32, every: bool) u32 {
    const vm: u32 = if (every) 1 else 0;
    return (funct6 << 26) | (vm << 25) | (vs2 << 20) | (imm << 15) | (3 << 12) | (vd << 7) | 0x57;
}

test "a merge takes the lane the mask names, and a masked add leaves the rest alone" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // How a predicated loop carries a counter: the lanes still working take the new value and the
    // lanes that have left keep the old one. A merge with its two sides the other way round, or a
    // masked add that writes every lane, gives a counter that never advances for the lanes that
    // matter, and a loop that tests it never ends.
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 5),
        rv.sw(.x2, .x1, 0),
        rv.sw(.x2, .x1, 4),
        rv.sw(.x2, .x1, 8),
        rv.sw(.x2, .x1, 12),
        rv.addi(.x2, .x0, 9),
        rv.sw(.x2, .x1, 16),
        rv.sw(.x2, .x1, 20),
        rv.sw(.x2, .x1, 24),
        rv.sw(.x2, .x1, 28),
        rv.addi(.x3, .x1, 16),
        vle32(1, 1),
        vle32(2, 3),

        // A mask of the even lanes: each lane's own number, its low bit, then the lanes whose low
        // bit is clear.
        opmvv(0x14, 3, 0, 17),
        opivi(0x09, 3, 3, 1, true),
        opivi(0x18, 0, 3, 0, true),

        // The mask picks v1, the lanes it does not name keep v2.
        opivv(0x17, 5, 2, 1, false),
        rv.addi(.x3, .x1, 64),
        vse32(5, 3),

        // One added to v2 under the same mask, into a register that holds nothing yet, so a lane
        // the mask leaves out reads as the nothing it started with.
        opivi(0x00, 6, 2, 1, false),
        rv.addi(.x3, .x1, 80),
        vse32(6, 3),
        encode.ebreak,
    });
    fixture.launch(0);
    try fixture.settle();

    try std.testing.expectEqual(@as(u64, 0), fixture.jit.refused);
    const merged = [_]u32{ 5, 9, 5, 9 };
    const added = [_]u32{ 10, 0, 10, 0 };
    for (0..fixture.card.core.?.shape.lanes) |lane| {
        try std.testing.expectEqual(merged[lane], fixture.word(16 + lane));
        try std.testing.expectEqual(added[lane], fixture.word(20 + lane));
    }
}
test "a kernel takes what its lanes found back to the scalar side" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // A loop ends when the lanes agree that there is nothing left, so the words that carry a lane
    // answer back to a branch decide whether a loop ever ends at all.
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 0),
        rv.sw(.x2, .x1, 0),
        rv.addi(.x2, .x0, 0),
        rv.sw(.x2, .x1, 4),
        rv.addi(.x2, .x0, 5),
        rv.sw(.x2, .x1, 8),
        rv.addi(.x2, .x0, 0),
        rv.sw(.x2, .x1, 12),
        vle32(1, 1),

        // Every lane ored together, into lane zero.
        opmvv(0x0a, 2, 1, 0),
        rv.addi(.x3, .x1, 64),
        vse32(2, 3),
        // Lane zero to a scalar register.
        opmvv(0x10, 6, 1, 0),
        rv.sw(.x6, .x1, 80),
        // Which lanes are not zero, then the first of them and how many.
        opivv(0x19, 0, 1, 3, true),
        opmvv(0x10, 7, 0, 17),
        rv.sw(.x7, .x1, 84),
        opmvv(0x10, 8, 0, 16),
        rv.sw(.x8, .x1, 88),
        encode.ebreak,
    });
    fixture.launch(0);
    try fixture.settle();

    try std.testing.expectEqual(@as(u64, 0), fixture.jit.refused);
    // Five is the only lane that holds anything, so the or across the lanes is five and lane zero
    // on its own is nothing.
    try std.testing.expectEqual(@as(u32, 5), fixture.word(16));
    try std.testing.expectEqual(@as(u32, 0), fixture.word(20));
    // The first lane that differs from lane three, which holds zero, is lane two, and it is the
    // only one.
    try std.testing.expectEqual(@as(u32, 2), fixture.word(21));
    try std.testing.expectEqual(@as(u32, 1), fixture.word(22));
}
test "a float compare writes a mask, and a NaN is in no relation at all" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // Lane two holds a NaN on both sides, so an ordered compare answers false for it however the
    // other lanes come out, its own equality included.
    const nan: f32 = @bitCast(@as(u32, 0x7fc0_0000));
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        float(.x5, 1.0),
        rv.sw(.x5, .x1, 0),
        float(.x5, 2.0),
        rv.sw(.x5, .x1, 4),
        float(.x5, nan),
        rv.sw(.x5, .x1, 8),
        float(.x5, 4.0),
        rv.sw(.x5, .x1, 12),
        float(.x5, 2.0),
        rv.sw(.x5, .x1, 16),
        float(.x5, 2.0),
        rv.sw(.x5, .x1, 20),
        float(.x5, nan),
        rv.sw(.x5, .x1, 24),
        float(.x5, 2.0),
        rv.sw(.x5, .x1, 28),

        rv.addi(.x2, .x1, 16),
        vle32(1, 1),
        vle32(2, 2),

        opfvv(0x1b, 0, 1, 2),
        vcpop(6, 0),
        rv.sw(.x6, .x1, 64),
        opfvv(0x19, 0, 1, 2),
        vcpop(6, 0),
        rv.sw(.x6, .x1, 68),
        opfvv(0x18, 0, 1, 2),
        vcpop(6, 0),
        rv.sw(.x6, .x1, 72),
        encode.ebreak,
    });
    fixture.launch(0);
    try fixture.settle();

    try std.testing.expectEqual(@as(u64, 0), fixture.jit.refused);
    // Less than: only the first lane. Less or equal: the first two. Equal: the second alone,
    // because the NaN lane is not even equal to itself.
    try std.testing.expectEqual(@as(u32, 1), fixture.word(16));
    try std.testing.expectEqual(@as(u32, 2), fixture.word(17));
    try std.testing.expectEqual(@as(u32, 1), fixture.word(18));
}
test "a vector load and store carry one word for every lane" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // The vector unit is most of what a rasteriser kernel is: of the 770 words of the one Glacier
    // compiles, 435 are vector. These two are the plainest pair it uses, an unmasked unit stride
    // load and store of thirty two bit elements, which is how a kernel reads and writes one word
    // for each of its lanes. Written out rather than encoded by a helper, because the target
    // library has none for the vector set.
    const vle32_v1_x1: u32 = 0x0200_e087;
    const vse32_v1_x3: u32 = 0x0201_e0a7;

    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 11),
        rv.sw(.x2, .x1, 0),
        rv.addi(.x2, .x0, 22),
        rv.sw(.x2, .x1, 4),
        rv.addi(.x2, .x0, 33),
        rv.sw(.x2, .x1, 8),
        rv.addi(.x2, .x0, 44),
        rv.sw(.x2, .x1, 12),
        rv.addi(.x3, .x1, 64),
        vle32_v1_x1,
        vse32_v1_x3,
        encode.ebreak,
    });
    fixture.launch(0);
    try fixture.settle();

    // One word for each lane, in order. A model that carries only the first lane writes one of
    // these and leaves the rest, which is a kernel that fills a quarter of what it was asked to.
    const lanes = fixture.card.core.?.shape.lanes;
    const want = [_]u32{ 11, 22, 33, 44 };
    for (0..lanes) |lane| try std.testing.expectEqual(want[lane], fixture.word(16 + lane));
}
test "a kernel divides and takes a remainder the way a rasteriser needs" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // The four sums a rasteriser kernel does before it walks anything: the buffer split between
    // lanes, the steps across a row, and the lane offset, which takes the remainder of a negative
    // number twice. A divide that answers zero makes a kernel walk nothing and write nothing,
    // which looks exactly like coverage rejecting every pixel.
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.lui(.x2, 8),
        rv.addi(.x3, .x0, 4),
        rv.divu(.x4, .x2, .x3),
        rv.sw(.x4, .x1, 0),
        rv.addi(.x5, .x0, -5),
        rv.rem(.x6, .x5, .x3),
        rv.sw(.x6, .x1, 4),
        rv.div(.x7, .x5, .x3),
        rv.sw(.x7, .x1, 8),
        rv.add(.x8, .x6, .x3),
        rv.rem(.x9, .x8, .x3),
        rv.sw(.x9, .x1, 12),
        rv.addi(.x10, .x0, 136),
        rv.div(.x11, .x10, .x3),
        rv.sw(.x11, .x1, 16),
        encode.ebreak,
    });
    fixture.launch(0);
    try fixture.settle();

    // Thirty two thousand seven hundred and sixty eight bytes between four lanes.
    try std.testing.expectEqual(@as(u32, 8192), fixture.word(0));
    // A remainder takes the sign of the number it came from, so this one is negative.
    try std.testing.expectEqual(@as(u32, 0xffff_ffff), fixture.word(1));
    try std.testing.expectEqual(@as(u32, 0xffff_ffff), fixture.word(2));
    // Which is why a kernel adds the divisor and takes the remainder again, to land in range.
    try std.testing.expectEqual(@as(u32, 3), fixture.word(3));
    // The steps across a row of a hundred and twenty nine pixels with four lanes.
    try std.testing.expectEqual(@as(u32, 34), fixture.word(4));
}
test "an atomic answers the value that was there before it" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // Every warp claims a slot the way a kernel claims one: bump a word the warps share, and keep
    // what was there before the bump, because that number is the slot. A model that answers zero
    // to every warp sends them all to the same slot, and one whose bump does not land leaves the
    // count at zero with no fault to say so.
    const warps = 8;
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 1),
        rv.amo(.add, .x4, .x1, .x2, false, false),
        rv.csrrs(.x5, encode.Csr.mhartid, .x0),
        rv.slli(.x6, .x5, 2),
        rv.add(.x7, .x1, .x6),
        rv.sw(.x4, .x7, 64),
        encode.ebreak,
    });
    for (0..warps) |which| fixture.launch(@intCast(which));
    try fixture.settle();

    try std.testing.expectEqual(@as(u32, warps), fixture.word(0));

    // Each warp was answered a different number. Added together rather than in order, because
    // which warp claims which slot is the host scheduler's business and not the card's.
    var seen: u32 = 0;
    for (0..warps) |which| seen += fixture.word(16 + which);
    try std.testing.expectEqual(@as(u32, warps * (warps - 1) / 2), seen);
}
test "warps add to one word of the fabric without losing a count" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // An atomic is never compiled inline, so every one of these is an access this side answers.
    fixture.load(&.{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 1),
        rv.addi(.x3, .x0, 10),
        rv.amo(.add, .x0, .x1, .x2, false, false),
        rv.addi(.x3, .x3, -1),
        rv.bne(.x3, .x0, -8),
        encode.ebreak,
    });

    const warps = fixture.card.core.?.shape.warps;
    for (0..warps) |which| fixture.launch(@intCast(which));
    try fixture.settle();

    try std.testing.expectEqual(@as(u32, 10 * @as(u32, warps)), fixture.word(0));
}

test "a kernel that reaches an address nothing claims says where it went" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    const nowhere: u32 = 0x5000_0000;
    fixture.load(&.{
        rv.lui(.x1, @intCast(nowhere >> 12)),
        rv.addi(.x2, .x0, 7),
        rv.sw(.x2, .x1, 0),
        encode.ebreak,
    });

    fixture.launch(0);
    try fixture.settle();

    const one = fixture.core();
    try std.testing.expect(one.read(Core.reg.status) & Core.status_bus_error != 0);
    try std.testing.expectEqual(nowhere, one.read(Core.reg.fault_at));
}

test "a kernel this cannot compile faults the warp rather than running something else" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // A word outside the set the core decodes. The vector and float sets are refused the same way,
    // which is what a kernel from a driver will meet first.
    fixture.load(&.{ 0xffff_ffff, encode.ebreak });

    fixture.launch(0);
    try fixture.settle();

    const one = fixture.core();
    try std.testing.expect(one.read(Core.reg.status) & Core.status_fault != 0);
    try std.testing.expectEqual(refused_code, one.read(Core.reg.fault));
    try std.testing.expectEqual(@as(u64, 1), fixture.jit.refused);
}

test "a kernel answers the same whether the lifted form was tuned or not" {
    const program = [_]u32{
        rv.lui(.x1, windowHigh()),
        rv.addi(.x2, .x0, 6),
        rv.addi(.x3, .x0, 7),
        rv.mul(.x4, .x2, .x3),
        rv.slli(.x5, .x4, 2),
        rv.sub(.x6, .x5, .x2),
        rv.sw(.x6, .x1, 0),
        encode.ebreak,
    };

    var answers: [2]u32 = @splat(0);
    for (&answers, 0..) |*answer_at, pass| {
        var fixture: Fixture = .{ .gpa = std.testing.allocator };
        try fixture.open();
        defer fixture.close();

        fixture.jit.tuned = pass == 0;
        fixture.load(&program);
        fixture.launch(0);
        try fixture.settle();
        answer_at.* = fixture.word(0);
    }

    try std.testing.expectEqual(@as(u32, 6 * 7 * 4 - 6), answers[0]);
    try std.testing.expectEqual(answers[0], answers[1]);
}

test "a kernel of several regions makes room for every one of them" {
    var fixture: Fixture = .{ .gpa = std.testing.allocator };
    try fixture.open();
    defer fixture.close();

    // Longer than one region covers, so the kernel is compiled as several. A host that writes the
    // next kernel over this one has to let go of all of them at once, and the room for that is
    // taken while they are compiled.
    var program: [lift.region_words * 12 + 1]u32 = undefined;
    for (program[0 .. program.len - 1]) |*word| word.* = rv.addi(.x1, .x1, 1);
    program[program.len - 1] = encode.ebreak;
    fixture.load(&program);
    fixture.launch(0);
    try fixture.settle();
    try std.testing.expect(fixture.jit.compiled > 8);

    // The next kernel, which the engine forgets the last one for.
    for (program[0 .. program.len - 1]) |*word| word.* = rv.addi(.x2, .x2, 2);
    fixture.load(&program);
    fixture.launch(0);
    try fixture.settle();

    try std.testing.expect(fixture.core().read(Core.reg.status) & Core.status_fault == 0);
}
