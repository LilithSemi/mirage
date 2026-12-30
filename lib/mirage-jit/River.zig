//! A River hart run as native code, one basic block at a time.
//!
//! Every word is compiled. Integer, branch, load and store words become host instructions. The
//! rest call the hart to do their work, and loads and stores call it too, so paging, traps and
//! devices stay in one place.
//!
//! A block agrees with the interpreter at every block boundary. A block that a timer would fall
//! due inside is cut to one word, a block ends after an access that leaves memory, and a block is
//! compared with the bytes it was made from each time it is entered.

const std = @import("std");
const testing = @import("mirage-testing");
const river = @import("mirage-river");
const riscv64 = @import("mirage-riscv64");
const device = @import("mirage-device");
const ir = @import("vulcan-ir");
const opt = @import("vulcan-opt");
const vulcan = @import("vulcan-target");

const Hart = river.Hart;
const Clock = river.Clock;
const decode = vulcan.riscv64.decode;
const Bus = device.Bus;
const Function = ir.function.Function;
const Value = ir.function.Value;
const Block = ir.function.Block;
const Type = ir.types.Type;
const BinOp = ir.function.BinOp;

const Jit = @This();

/// Host memory a hart can read with no side effect, and the guest address it starts at.
pub const Window = struct {
    base: u64,
    bytes: []u8,
    writable: bool = true,
};

pub const max_block = 16;
const page = 4096;
const kept_blocks = 1 << 16;

allocator: std.mem.Allocator,
windows: []const Window,
blocks: std.AutoHashMapUnmanaged(Key, Made) = .empty,
compiled: u64 = 0,
ran: u64 = 0,
/// Blocks the compiler could not make.
failed: u64 = 0,

/// `word` is set for a block made of one fetched instruction, which no window holds whole.
const Key = struct { pc: u64, phys: u64, single: bool, word: u32 = 0 };

const Made = struct {
    code: vulcan.native.CodeBuffer,
    bytes: []u8,
    words: []Hart.Fetched,
    count: u32,
    /// The pc of each instruction and the cycles spent before it, then both for the end.
    pcs: [max_block + 1]u64,
    cycles: [max_block + 1]u64,

    fn deinit(self: *Made, allocator: std.mem.Allocator) void {
        self.code.deinit();
        allocator.free(self.bytes);
        allocator.free(self.words);
    }
};

const Stop = enum(u64) { none = 0, trapped = 1, device = 2, done = 3 };

/// What compiled code reads and writes.
const State = extern struct {
    x: *[32]u64,
    stop: Stop = .none,
    next: u64 = 0,
    load: *const fn (*State, u64, u64) callconv(.c) u64 = loadFrom,
    store: *const fn (*State, u64, u64, u64) callconv(.c) u64 = storeTo,
    helper: *const fn (*State, u64) callconv(.c) u64 = help,
    idle: bool = false,

    jit: *Jit,
    hart: *Hart,
    made: *const Made,
    /// The instruction that called the hart, and the counters at the start of the block.
    index: u32 = 0,
    instret: u64,
    cycles: u64,
};

const Run = *const fn (state: *State) callconv(.c) void;

/// The kind of a memory access: its width in bytes, whether a load extends a sign, the register a
/// load writes and the instruction that made it.
const kind_width = 0xf;
const kind_signed = 0x10;
const kind_register = 8;
const kind_index = 16;

pub fn deinit(self: *Jit) void {
    self.clear();
    self.blocks.deinit(self.allocator);
    self.* = undefined;
}

fn clear(self: *Jit) void {
    var each = self.blocks.valueIterator();
    while (each.next()) |made| made.deinit(self.allocator);
    self.blocks.clearRetainingCapacity();
}

pub fn engine(self: *Jit) river.River.Engine {
    return .{ .ctx = self, .run = runErased };
}

fn runErased(ctx: *anyopaque, hart: *Hart, quiet: u64, most: u32) river.River.Engine.Ran {
    const self: *Jit = @ptrCast(@alignCast(ctx));
    return self.run(hart, quiet, most);
}

/// Run the block at the hart's pc. No interrupt may be pending. `quiet` is the cycle count no
/// timer falls due before, and `most` the instructions the caller can take.
pub fn run(self: *Jit, hart: *Hart, quiet: u64, most: u32) river.River.Engine.Ran {
    var made = self.find(hart, false) orelse return self.unmade(hart);
    // Every word of a block must start before the next timer does.
    if (made.count > most or hart.cycles + made.cycles[made.count - 1] >= quiet) {
        made = self.find(hart, true) orelse return self.unmade(hart);
    }

    var state: State = .{
        .x = &hart.x,
        .jit = self,
        .hart = hart,
        .made = made,
        .instret = hart.instret,
        .cycles = hart.cycles,
    };
    made.code.entry(Run, 0)(&state);
    self.ran += 1;

    const done: u32 = switch (state.stop) {
        .none => made.count,
        .trapped => state.index,
        .device => state.index + 1,
        // The word that ended the block left the hart where it belongs.
        .done => return .{ .spent = state.index + 1, .idle = state.idle },
    };
    hart.instret = state.instret + done;
    hart.cycles = state.cycles + made.cycles[done];
    hart.pc = if (state.stop == .none) state.next else made.pcs[done];
    if (state.stop == .trapped) {
        _ = river.execute.take(hart);
        return .{ .spent = done + 1 };
    }
    return .{ .spent = done };
}

/// Where no block came back: the fetch faults, or the compiler could not make the block.
fn unmade(self: *Jit, hart: *Hart) river.River.Engine.Ran {
    _ = self;
    return .{ .spent = 1, .idle = river.execute.step(hart) == .idle };
}

fn find(self: *Jit, hart: *Hart, single: bool) ?*const Made {
    if (hart.pc & 1 != 0) return null;
    const phys = hart.translate(hart.pc, .fetch) catch return null;
    if (self.blocks.count() >= kept_blocks) self.clear();

    var key: Key = .{ .pc = hart.pc, .phys = phys, .single = single };
    var fetched: [4]u8 = undefined;
    var bytes: []const u8 = self.within(phys) orelse &.{};
    // A word that runs over the end of its page, or out of no memory at all, is fetched the way
    // the interpreter fetches it, and its block holds it alone.
    if (bytes.len < 2 or bytes.len < decode.length(std.mem.readInt(u16, bytes[0..2], .little))) {
        const one = hart.fetch() catch return null;
        std.mem.writeInt(u32, &fetched, one.word, .little);
        bytes = fetched[0..one.decoded.len];
        key.single = true;
        key.word = one.word;
    }

    if (self.blocks.getPtr(key)) |made| {
        if (std.mem.startsWith(u8, bytes, made.bytes)) return made;
        made.deinit(self.allocator);
        _ = self.blocks.remove(key);
    }
    self.blocks.ensureUnusedCapacity(self.allocator, 1) catch return null;
    const made = self.compile(hart.pc, bytes, if (key.single) 1 else max_block) catch null;
    if (made == null) {
        self.failed += 1;
        return null;
    }
    const slot = self.blocks.getOrPutAssumeCapacity(key);
    slot.value_ptr.* = made.?;
    return slot.value_ptr;
}

/// The bytes from `phys` to the end of its page, where it is memory.
fn within(self: *const Jit, phys: u64) ?[]u8 {
    for (self.windows) |window| {
        if (phys < window.base or phys - window.base >= window.bytes.len) continue;
        const at: usize = @intCast(phys - window.base);
        const left: usize = @intCast(page - phys % page);
        return window.bytes[at..@min(window.bytes.len, at + left)];
    }
    return null;
}

fn isMemory(self: *const Jit, phys: u64, write: bool) bool {
    for (self.windows) |window| {
        if (phys >= window.base and phys - window.base < window.bytes.len) return !write or window.writable;
    }
    return false;
}

fn size(kind: u64) Bus.Size {
    return @fromBackingInt(@intCast(kind & kind_width));
}

/// Put the hart where the interpreter would have it when this instruction reaches memory, so a
/// device that reads the time and a trap both see the right state.
fn settle(state: *State, kind: u64) void {
    const index: u32 = @intCast(kind >> kind_index);
    state.index = index;
    state.hart.pc = state.made.pcs[index];
    state.hart.instret = state.instret + index;
    state.hart.cycles = state.cycles + state.made.cycles[index];
}

fn loadFrom(state: *State, addr: u64, kind: u64) callconv(.c) u64 {
    settle(state, kind);
    const value = state.hart.load(addr, size(kind), kind & kind_signed != 0) catch {
        state.stop = .trapped;
        return @backingInt(Stop.trapped);
    };
    const phys = state.hart.translate(addr, .load) catch 0;
    if (!state.jit.isMemory(phys, false)) state.stop = .device;
    // Written here, because an access that leaves memory returns before the block goes on.
    state.hart.set(@truncate(kind >> kind_register), value);
    return @backingInt(state.stop);
}

fn storeTo(state: *State, addr: u64, value: u64, kind: u64) callconv(.c) u64 {
    settle(state, kind);
    state.hart.store(addr, size(kind), value) catch {
        state.stop = .trapped;
        return @backingInt(Stop.trapped);
    };
    const phys = state.hart.translate(addr, .store) catch 0;
    if (!state.jit.isMemory(phys, true)) state.stop = .device;
    return @backingInt(state.stop);
}

/// Do the work of a word that has no host form.
fn help(state: *State, index: u64) callconv(.c) u64 {
    settle(state, index << kind_index);
    const fetched = state.made.words[@intCast(index)];
    const outcome = river.execute.apply(state.hart, fetched) catch {
        state.stop = .trapped;
        return @backingInt(Stop.trapped);
    };
    if (ends(fetched.decoded.op)) {
        state.stop = .done;
        state.idle = outcome == .idle;
    }
    return @backingInt(state.stop);
}

/// Words that may change how the next one is fetched or run, or that reach memory. A block ends
/// after one.
fn ends(op: decode.Op) bool {
    return switch (op) {
        .unknown, .ecall, .ebreak, .mret, .sret, .wfi, .fence_i, .sfence_vma => true,
        .csrrw, .csrrs, .csrrc, .csrrwi, .csrrsi, .csrrci => true,
        .lr_w, .sc_w, .amoswap_w, .amoadd_w, .amoxor_w, .amoand_w, .amoor_w => true,
        .amomin_w, .amomax_w, .amominu_w, .amomaxu_w => true,
        .lr_d, .sc_d, .amoswap_d, .amoadd_d, .amoxor_d, .amoand_d, .amoor_d => true,
        .amomin_d, .amomax_d, .amominu_d, .amomaxu_d => true,
        .flw, .fld, .fsw, .fsd => true,
        else => false,
    };
}

/// Words that have a host form.
fn lifts(op: decode.Op) bool {
    return switch (op) {
        .lui, .auipc, .jal, .jalr, .beq, .bne, .blt, .bge, .bltu, .bgeu => true,
        .lb, .lh, .lw, .ld, .lbu, .lhu, .lwu, .sb, .sh, .sw, .sd => true,
        .addi, .slti, .sltiu, .xori, .ori, .andi, .slli, .srli, .srai => true,
        .add, .sub, .sll, .slt, .sltu, .xor, .srl, .sra, .@"or", .@"and" => true,
        .addiw, .slliw, .srliw, .sraiw, .addw, .subw, .sllw, .srlw, .sraw => true,
        .mul, .mulw => true,
        else => false,
    };
}

fn leaves(op: decode.Op) bool {
    return switch (op) {
        .jal, .jalr, .beq, .bne, .blt, .bge, .bltu, .bgeu => true,
        else => false,
    };
}

const Lifter = struct {
    func: *Function,
    at: Block,
    state: Value,
    x: Value,
    out: Block,
    u32_t: Type,
    i32_t: Type,
    u64_t: Type,
    i64_t: Type,
    bool_t: Type,
    ptr_t: Type,

    const Error = std.mem.Allocator.Error;

    fn constant(self: *Lifter, value: u64) Error!Value {
        return self.func.appendInst(self.at, self.u64_t, .{ .iconst = @bitCast(value) });
    }

    fn field(self: *Lifter, comptime name: []const u8) Error!Value {
        return self.func.appendArithImm(self.at, self.ptr_t, .add, self.state, @offsetOf(State, name));
    }

    fn get(self: *Lifter, which: u5) Error!Value {
        if (which == 0) return self.constant(0);
        const at = try self.func.appendArithImm(self.at, self.ptr_t, .add, self.x, @as(i64, which) * 8);
        return self.func.appendInst(self.at, self.u64_t, .{ .load = .{ .ptr = at } });
    }

    fn set(self: *Lifter, which: u5, value: Value) Error!void {
        if (which == 0) return;
        const at = try self.func.appendArithImm(self.at, self.ptr_t, .add, self.x, @as(i64, which) * 8);
        try self.func.appendStore(self.at, value, at);
    }

    fn arith(self: *Lifter, ty: Type, op: BinOp, a: Value, b: Value) Error!Value {
        return self.func.appendInst(self.at, ty, .{ .arith = .{ .op = op, .lhs = a, .rhs = b } });
    }

    fn convert(self: *Lifter, ty: Type, value: Value) Error!Value {
        return self.func.appendInst(self.at, ty, .{ .convert = .{ .value = value } });
    }

    fn reinterpret(self: *Lifter, ty: Type, value: Value) Error!Value {
        return self.func.appendInst(self.at, ty, .{ .unary = .{ .op = .reinterpret, .value = value } });
    }

    fn signed(self: *Lifter, value: Value) Error!Value {
        return self.reinterpret(self.i64_t, value);
    }

    fn low(self: *Lifter, value: Value) Error!Value {
        return self.convert(self.u32_t, value);
    }

    /// A thirty two bit result, extended from its sign to the whole register.
    fn extend(self: *Lifter, value: Value) Error!Value {
        const as_signed = try self.reinterpret(self.i32_t, value);
        return self.reinterpret(self.u64_t, try self.convert(self.i64_t, as_signed));
    }

    fn less(self: *Lifter, a: Value, b: Value) Error!Value {
        return self.func.appendInst(self.at, self.bool_t, .{ .icmp = .{ .op = .lt, .lhs = a, .rhs = b } });
    }

    fn shift(self: *Lifter, ty: Type, op: BinOp, a: Value, amount: Value, mask: i64) Error!Value {
        const masked = try self.func.appendArithImm(self.at, ty, .bit_and, amount, mask);
        return self.arith(ty, op, a, masked);
    }

    fn arithmeticShift(self: *Lifter, a: Value, amount: Value) Error!Value {
        const answer = try self.shift(self.i64_t, .shr, try self.signed(a), try self.signed(amount), 63);
        return self.reinterpret(self.u64_t, answer);
    }

    fn arithmeticShiftWord(self: *Lifter, a: Value, amount: Value) Error!Value {
        const value = try self.reinterpret(self.i32_t, try self.low(a));
        const by = try self.reinterpret(self.i32_t, try self.low(amount));
        const answer = try self.shift(self.i32_t, .shr, value, by, 31);
        return self.extend(try self.reinterpret(self.u32_t, answer));
    }

    fn word(self: *Lifter, op: BinOp, a: Value, b: Value) Error!Value {
        return self.extend(try self.arith(self.u32_t, op, try self.low(a), try self.low(b)));
    }

    fn wordShift(self: *Lifter, op: BinOp, a: Value, b: Value) Error!Value {
        return self.extend(try self.shift(self.u32_t, op, try self.low(a), try self.low(b), 31));
    }

    /// Call out to the hart, and leave the block where the call says to.
    fn call(self: *Lifter, comptime name: []const u8, args: []const Value) Error!void {
        const f = self.func;
        const target = try f.appendInst(self.at, self.ptr_t, .{ .load = .{ .ptr = try self.field(name) } });
        const answer = try f.appendCallIndirect(self.at, self.u64_t, target, args);
        const stopped = try f.appendInst(self.at, self.bool_t, .{ .icmp = .{ .op = .ne, .lhs = answer, .rhs = try self.constant(0) } });
        const on = try f.appendBlock();
        try f.appendIf(self.at, stopped, .{ .target = self.out }, .{ .target = on });
        self.at = on;
    }

    fn goTo(self: *Lifter, next: Value) Error!void {
        try self.func.appendStore(self.at, next, try self.field("next"));
    }

    fn emit(self: *Lifter, d: decode.Decoded, pc: u64, index: u32) Error!void {
        const f = self.func;
        const imm: u64 = @bitCast(d.imm);
        const after = pc +% d.len;
        const u = self.u64_t;
        switch (d.op) {
            .lui => try self.set(d.rd, try self.constant(imm)),
            .auipc => try self.set(d.rd, try self.constant(pc +% imm)),
            .jal => {
                try self.set(d.rd, try self.constant(after));
                try self.goTo(try self.constant(pc +% imm));
            },
            .jalr => {
                const sum = try self.arith(u, .add, try self.get(d.rs1), try self.constant(imm));
                const to = try self.arith(u, .bit_and, sum, try self.constant(~@as(u64, 1)));
                try self.goTo(to);
                try self.set(d.rd, try self.constant(after));
            },
            .beq, .bne, .blt, .bge, .bltu, .bgeu => {
                var a = try self.get(d.rs1);
                var b = try self.get(d.rs2);
                if (d.op == .blt or d.op == .bge) {
                    a = try self.signed(a);
                    b = try self.signed(b);
                }
                const cond = try f.appendInst(self.at, self.bool_t, .{ .icmp = .{ .op = switch (d.op) {
                    .beq => .eq,
                    .bne => .ne,
                    .blt, .bltu => .lt,
                    else => .ge,
                }, .lhs = a, .rhs = b } });
                const to = try self.constant(pc +% imm);
                const past = try self.constant(after);
                try self.goTo(try f.appendInst(self.at, u, .{ .select = .{ .cond = cond, .then = to, .@"else" = past } }));
            },
            .lb, .lh, .lw, .ld, .lbu, .lhu, .lwu => {
                const width: u64 = switch (d.op) {
                    .lb, .lbu => 1,
                    .lh, .lhu => 2,
                    .lw, .lwu => 4,
                    else => 8,
                };
                const is_signed: u64 = switch (d.op) {
                    .lb, .lh, .lw, .ld => kind_signed,
                    else => 0,
                };
                const addr = try self.arith(u, .add, try self.get(d.rs1), try self.constant(imm));
                const rd = @as(u64, d.rd) << kind_register;
                const kind = try self.constant(width | is_signed | rd | (@as(u64, index) << kind_index));
                try self.call("load", &.{ self.state, addr, kind });
            },
            .sb, .sh, .sw, .sd => {
                const width: u64 = switch (d.op) {
                    .sb => 1,
                    .sh => 2,
                    .sw => 4,
                    else => 8,
                };
                const addr = try self.arith(u, .add, try self.get(d.rs1), try self.constant(imm));
                const kind = try self.constant(width | (@as(u64, index) << kind_index));
                try self.call("store", &.{ self.state, addr, try self.get(d.rs2), kind });
            },
            else => if (lifts(d.op)) {
                try self.set(d.rd, try self.compute(d));
            } else {
                try self.call("helper", &.{ self.state, try self.constant(index) });
            },
        }
    }

    fn compute(self: *Lifter, d: decode.Decoded) Error!Value {
        const u = self.u64_t;
        const a = try self.get(d.rs1);
        const immediate = switch (d.op) {
            .addi, .slti, .sltiu, .xori, .ori, .andi, .slli, .srli, .srai => true,
            .addiw, .slliw, .srliw, .sraiw => true,
            else => false,
        };
        const b = if (immediate) try self.constant(@bitCast(d.imm)) else try self.get(d.rs2);
        return switch (d.op) {
            .addi, .add => self.arith(u, .add, a, b),
            .sub => self.arith(u, .sub, a, b),
            .xori, .xor => self.arith(u, .bit_xor, a, b),
            .ori, .@"or" => self.arith(u, .bit_or, a, b),
            .andi, .@"and" => self.arith(u, .bit_and, a, b),
            .slli, .sll => self.shift(u, .shl, a, b, 63),
            .srli, .srl => self.shift(u, .shr, a, b, 63),
            .srai, .sra => self.arithmeticShift(a, b),
            .slti, .slt => self.convert(u, try self.less(try self.signed(a), try self.signed(b))),
            .sltiu, .sltu => self.convert(u, try self.less(a, b)),
            .addiw, .addw => self.word(.add, a, b),
            .subw => self.word(.sub, a, b),
            .mul => self.arith(u, .mul, a, b),
            .mulw => self.word(.mul, a, b),
            .slliw, .sllw => self.wordShift(.shl, a, b),
            .srliw, .srlw => self.wordShift(.shr, a, b),
            .sraiw, .sraw => self.arithmeticShiftWord(a, b),
            else => unreachable,
        };
    }
};

fn compile(self: *Jit, start: u64, bytes: []const u8, most: u32) !?Made {
    var words: [max_block]Hart.Fetched = undefined;
    var pcs: [max_block + 1]u64 = undefined;
    var cycles: [max_block + 1]u64 = undefined;
    var count: u32 = 0;
    var used: usize = 0;
    var spent: u64 = 0;
    while (count < most) {
        const rest = bytes[used..];
        if (rest.len < 2 or rest.len < decode.length(std.mem.readInt(u16, rest[0..2], .little))) break;
        const d = decode.decode(rest) catch break;
        var raw: u32 = std.mem.readInt(u16, rest[0..2], .little);
        if (d.len == 4) raw = std.mem.readInt(u32, rest[0..4], .little);
        words[count] = .{ .decoded = d, .word = raw };
        pcs[count] = start + used;
        cycles[count] = spent;
        pcs[count] = start + used;
        count += 1;
        used += d.len;
        spent += Clock.cost(d.op);
        if (leaves(d.op) or ends(d.op)) break;
    }
    if (count == 0) return null;
    cycles[count] = spent;
    pcs[count] = start + used;

    var func = Function.init(self.allocator);
    defer func.deinit();
    const entry = try func.appendBlock();
    var lifter: Lifter = .{
        .func = &func,
        .at = entry,
        .state = undefined,
        .x = undefined,
        .out = undefined,
        .u32_t = try func.types.intern(.{ .int = .{ .signedness = .unsigned, .bits = 32 } }),
        .i32_t = try func.types.intern(.{ .int = .{ .signedness = .signed, .bits = 32 } }),
        .u64_t = try func.types.intern(.{ .int = .{ .signedness = .unsigned, .bits = 64 } }),
        .i64_t = try func.types.intern(.{ .int = .{ .signedness = .signed, .bits = 64 } }),
        .bool_t = try func.types.intern(.bool),
        .ptr_t = try func.types.ptrGlobal(),
    };
    lifter.state = try func.appendBlockParam(entry, lifter.ptr_t);
    lifter.x = try func.appendInst(entry, lifter.ptr_t, .{ .load = .{ .ptr = try lifter.field("x") } });
    lifter.out = try func.appendBlock();
    func.setTerminator(lifter.out, .{ .ret = .none() });

    for (words[0..count], 0..) |each, index| try lifter.emit(each.decoded, pcs[index], @intCast(index));
    const final = words[count - 1].decoded.op;
    if (!leaves(final) and !ends(final)) try lifter.goTo(try lifter.constant(start + used));
    func.setTerminator(lifter.at, .{ .ret = .none() });

    _ = opt.optimize(self.allocator, &func) catch false;
    var code = try vulcan.native.jitFunction(self.allocator, &func);
    errdefer code.deinit();
    const kept = try self.allocator.dupe(u8, bytes[0..used]);
    errdefer self.allocator.free(kept);
    const held = try self.allocator.dupe(Hart.Fetched, words[0..count]);
    self.compiled += 1;
    return .{ .code = code, .bytes = kept, .words = held, .count = count, .pcs = pcs, .cycles = cycles };
}

const scratch_at = river.Hart.Rig.base + 0x8000;
const scratch_len = 0x1000;

const Twin = struct {
    interpreted: Hart.Rig = .{},
    compiled: Hart.Rig = .{},
    windows: [1]Window = undefined,
    jit: Jit = undefined,

    fn init(self: *Twin) void {
        self.interpreted.init();
        self.compiled.init();
        self.windows = .{.{ .base = river.Hart.Rig.base, .bytes = &self.compiled.bytes }};
        self.jit = .{ .allocator = testing.allocator(), .windows = &self.windows };
        for ([_]*Hart{ &self.interpreted.hart, &self.compiled.hart }) |hart| hart.mstatus = Hart.status.fs;
    }

    fn put(self: *Twin, at: u64, word: u32) void {
        self.interpreted.bus.write(at, .word, word);
        self.compiled.bus.write(at, .word, word);
    }

    fn seed(self: *Twin, reg: u5, value: u64) void {
        self.interpreted.hart.set(reg, value);
        self.compiled.hart.set(reg, value);
    }

    /// Run a block, step the interpreter as far, and hold the two to the same state.
    fn agree(self: *Twin) !u32 {
        const hart = &self.compiled.hart;
        const done = self.jit.run(hart, std.math.maxInt(u64), max_block).spent;
        for (0..done) |_| _ = self.interpreted.hart.step();

        const want = &self.interpreted.hart;
        try testing.expectEqual(want.pc, hart.pc);
        try testing.expectEqualSlices(u64, &want.x, &hart.x);
        try testing.expectEqual(want.instret, hart.instret);
        try testing.expectEqual(want.cycles, hart.cycles);
        try testing.expectEqual(want.mcause, hart.mcause);
        try testing.expectEqual(want.mepc, hart.mepc);
        try testing.expectEqual(want.mtval, hart.mtval);
        try testing.expectEqualSlices(u64, &want.f, &hart.f);
        try testing.expectEqual(want.fcsr, hart.fcsr);
        try testing.expectEqual(want.mscratch, hart.mscratch);
        try testing.expectEqualSlices(u8, &self.interpreted.bytes, &self.compiled.bytes);
        return done;
    }
};

const Shape = enum { r, i, shift, word_shift, load, store, upper, float, atomic, csr };
const Form = struct { opcode: u32, funct3: u32 = 0, funct7: u32 = 0, shape: Shape };

const forms = blk: {
    var list: []const Form = &.{};
    for (0..8) |f3| list = list ++ [_]Form{.{ .opcode = 0x33, .funct3 = f3, .shape = .r }};
    for ([_]u32{ 0, 5 }) |f3| list = list ++ [_]Form{.{ .opcode = 0x33, .funct3 = f3, .funct7 = 0x20, .shape = .r }};
    list = list ++ [_]Form{.{ .opcode = 0x33, .funct7 = 1, .shape = .r }};
    for ([_]u32{ 0, 1, 5 }) |f3| list = list ++ [_]Form{.{ .opcode = 0x3b, .funct3 = f3, .shape = .r }};
    for ([_]u32{ 0, 5 }) |f3| list = list ++ [_]Form{.{ .opcode = 0x3b, .funct3 = f3, .funct7 = 0x20, .shape = .r }};
    list = list ++ [_]Form{.{ .opcode = 0x3b, .funct7 = 1, .shape = .r }};
    for ([_]u32{ 0, 2, 3, 4, 6, 7 }) |f3| list = list ++ [_]Form{.{ .opcode = 0x13, .funct3 = f3, .shape = .i }};
    for ([_]Form{ .{ .opcode = 0x13, .funct3 = 1, .shape = .shift }, .{ .opcode = 0x13, .funct3 = 5, .shape = .shift }, .{ .opcode = 0x13, .funct3 = 5, .funct7 = 0x20, .shape = .shift } }) |form| list = list ++ [_]Form{form};
    list = list ++ [_]Form{.{ .opcode = 0x1b, .shape = .i }};
    for ([_]Form{ .{ .opcode = 0x1b, .funct3 = 1, .shape = .word_shift }, .{ .opcode = 0x1b, .funct3 = 5, .shape = .word_shift }, .{ .opcode = 0x1b, .funct3 = 5, .funct7 = 0x20, .shape = .word_shift } }) |form| list = list ++ [_]Form{form};
    for (0..7) |f3| list = list ++ [_]Form{.{ .opcode = 0x03, .funct3 = f3, .shape = .load }};
    for (0..4) |f3| list = list ++ [_]Form{.{ .opcode = 0x23, .funct3 = f3, .shape = .store }};
    for ([_]u32{ 0x37, 0x17 }) |opcode| list = list ++ [_]Form{.{ .opcode = opcode, .shape = .upper }};
    for (1..8) |f3| list = list ++ [_]Form{.{ .opcode = 0x33, .funct3 = f3, .funct7 = 1, .shape = .r }};
    for (4..8) |f3| list = list ++ [_]Form{.{ .opcode = 0x3b, .funct3 = f3, .funct7 = 1, .shape = .r }};
    // fadd.d, fmul.d and fmv.d.x, then fld and fsd.
    for ([_]u32{ 0x01, 0x09, 0x79 }) |funct7| list = list ++ [_]Form{.{ .opcode = 0x53, .funct7 = funct7, .shape = .float }};
    list = list ++ [_]Form{ .{ .opcode = 0x07, .funct3 = 3, .shape = .load }, .{ .opcode = 0x27, .funct3 = 3, .shape = .store } };
    // amoadd and amoswap of both widths, and csrrw and csrrs of mscratch.
    for ([_]u32{ 2, 3 }) |f3| list = list ++ [_]Form{ .{ .opcode = 0x2f, .funct3 = f3, .shape = .atomic }, .{ .opcode = 0x2f, .funct3 = f3, .funct7 = 4, .shape = .atomic } };
    for ([_]u32{ 1, 2 }) |f3| list = list ++ [_]Form{.{ .opcode = 0x73, .funct3 = f3, .shape = .csr }};
    break :blk list;
};

/// The register that holds the address of the scratch memory, which no word writes.
const base_reg = 5;

fn randomWord(random: std.Random) u32 {
    const form = forms[random.uintLessThan(usize, forms.len)];
    var rd: u32 = random.int(u5);
    if (rd == base_reg) rd = 0;
    const rs1: u32 = random.int(u5);
    const rs2: u32 = random.int(u5);
    const common = form.opcode | form.funct3 << 12;
    return switch (form.shape) {
        .r => common | rd << 7 | rs1 << 15 | rs2 << 20 | form.funct7 << 25,
        .i => common | rd << 7 | rs1 << 15 | @as(u32, random.int(u12)) << 20,
        .shift => common | rd << 7 | rs1 << 15 | @as(u32, random.int(u6)) << 20 | form.funct7 << 25,
        .word_shift => common | rd << 7 | rs1 << 15 | rs2 << 20 | form.funct7 << 25,
        // Mostly aligned and inside the scratch memory, sometimes off by a byte so it traps.
        .load => common | rd << 7 | base_reg << 15 | offset(random) << 20,
        .store => blk: {
            const at = offset(random);
            break :blk common | (at & 31) << 7 | base_reg << 15 | rs2 << 20 | (at >> 5) << 25;
        },
        .upper => form.opcode | rd << 7 | @as(u32, random.int(u20)) << 12,
        // fmv.d.x has no second operand, and the others round to nearest.
        .float => form.opcode | rd << 7 | rs1 << 15 | (if (form.funct7 == 0x79) 0 else rs2 << 20) | form.funct7 << 25,
        .atomic => common | rd << 7 | base_reg << 15 | rs2 << 20 | form.funct7 << 25,
        .csr => common | rd << 7 | rs1 << 15 | @as(u32, 0x340) << 20,
    };
}

fn offset(random: std.Random) u32 {
    const at: u32 = @as(u32, random.uintLessThan(u8, 64)) * 8;
    return if (random.uintLessThan(u8, 16) == 0) at + 1 else at;
}

test "random straight line code leaves a block and the interpreter in the same state" {
    var prng: std.Random.DefaultPrng = .init(0x52_69_76_65_72);
    const random = prng.random();
    const edges = [_]u64{ 0, 1, std.math.maxInt(u64), 1 << 63, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff };

    const twin = try testing.allocator().create(Twin);
    defer testing.allocator().destroy(twin);

    for (0..64) |_| {
        twin.* = .{};
        twin.init();
        defer twin.jit.deinit();

        for (1..32) |reg| twin.seed(@intCast(reg), if (random.boolean()) random.int(u64) else edges[random.uintLessThan(usize, edges.len)]);
        twin.seed(base_reg, scratch_at);
        var at: u64 = river.Hart.Rig.base;
        for (0..40) |_| {
            twin.put(at, randomWord(random));
            at += 4;
        }
        // Falling off the end and a trap both land on an ecall that traps to itself.
        twin.put(at, 0x0000_0073);
        twin.interpreted.hart.mtvec = at;
        twin.compiled.hart.mtvec = at;

        while (twin.compiled.hart.pc != at) _ = try twin.agree();
        try std.testing.expect(twin.jit.ran > 0);
        try testing.expectEqual(@as(u64, 0), twin.jit.failed);
    }
}

test "every branch and jump agrees, taken and not" {
    const twin = try testing.allocator().create(Twin);
    defer testing.allocator().destroy(twin);

    const values = [_][2]u64{ .{ 1, 1 }, .{ 1, 2 }, .{ std.math.maxInt(u64), 1 }, .{ 1, std.math.maxInt(u64) } };
    for ([_]u32{ 0, 1, 4, 5, 6, 7 }) |funct3| for (values) |pair| {
        twin.* = .{};
        twin.init();
        defer twin.jit.deinit();
        twin.seed(1, pair[0]);
        twin.seed(2, pair[1]);
        // beq x1, x2, +16 with the funct3 of each branch.
        twin.put(river.Hart.Rig.base, 0x0020_8863 | funct3 << 12);
        _ = try twin.agree();
    };

    // jal x1, +16 and jalr x1, 3(x1), which clears bit 0 and reads x1 before writing it.
    for ([_]u32{ 0x0100_00ef, 0x0030_80e7 }) |word| {
        twin.* = .{};
        twin.init();
        defer twin.jit.deinit();
        twin.seed(1, scratch_at);
        twin.put(river.Hart.Rig.base, word);
        _ = try twin.agree();
    }
}

test "a block is made again when the bytes under it change" {
    const twin = try testing.allocator().create(Twin);
    defer testing.allocator().destroy(twin);
    twin.* = .{};
    twin.init();
    defer twin.jit.deinit();

    // addi x1, x1, 1 then wfi.
    twin.put(river.Hart.Rig.base, 0x0010_8093);
    twin.put(river.Hart.Rig.base + 4, 0x1050_0073);
    _ = try twin.agree();

    twin.put(river.Hart.Rig.base, 0x0020_8093);
    twin.compiled.hart.pc = river.Hart.Rig.base;
    twin.interpreted.hart.pc = river.Hart.Rig.base;
    _ = try twin.agree();
    try testing.expectEqual(@as(u64, 3), twin.compiled.hart.x[1]);
}

test "a block does not run where a timer falls due inside it" {
    const twin = try testing.allocator().create(Twin);
    defer testing.allocator().destroy(twin);
    twin.* = .{};
    twin.init();
    defer twin.jit.deinit();

    twin.put(river.Hart.Rig.base, 0x0010_8093);
    twin.put(river.Hart.Rig.base + 4, 0x1050_0073);
    try testing.expectEqual(@as(u32, 1), twin.jit.run(&twin.compiled.hart, Clock.cycles.simple, max_block).spent);
    twin.compiled.hart.pc = river.Hart.Rig.base;
    twin.compiled.hart.cycles = 0;
    try testing.expectEqual(@as(u32, 2), twin.jit.run(&twin.compiled.hart, Clock.cycles.simple + 1, max_block).spent);
}

test "a load from outside memory writes its register and ends the block" {
    const twin = try testing.allocator().create(Twin);
    defer testing.allocator().destroy(twin);
    twin.* = .{};
    twin.init();
    defer twin.jit.deinit();
    // Memory ends before the scratch words, so the compiled side takes them for a device.
    twin.windows[0].bytes = twin.compiled.bytes[0..0x8000];
    twin.compiled.bus.write(scratch_at, .double, 0x1234);
    twin.interpreted.bus.write(scratch_at, .double, 0x1234);
    twin.seed(base_reg, scratch_at);

    // ld x1, 0(x5), addi x2, x1, 1 then wfi.
    twin.put(river.Hart.Rig.base, 0x0002_b083);
    twin.put(river.Hart.Rig.base + 4, 0x0010_8113);
    twin.put(river.Hart.Rig.base + 8, 0x1050_0073);
    try std.testing.expectEqual(@as(u32, 1), try twin.agree());
    try testing.expectEqual(@as(u64, 0x1234), twin.compiled.hart.x[1]);
}

test "the AIA registers agree between a block and the interpreter" {
    const twin = try testing.allocator().create(Twin);
    defer testing.allocator().destroy(twin);
    twin.* = .{};
    twin.init();
    defer twin.jit.deinit();

    var files: [2]device.Imsic = .{ .{}, .{} };
    for ([_]*Hart{ &twin.interpreted.hart, &twin.compiled.hart }, &files) |hart, *imsic| {
        imsic.supervisor.receive(5);
        imsic.supervisor.enabled = 1 << 5;
        hart.ssaia = true;
        hart.imsic = imsic;
    }
    // `csrrwi siselect, 0x10` then `csrrwi x0, mvien, 0`, `csrrw a0, stopei, x0` and `csrr a1, stopei`.
    for ([_]u32{ 0x1508_5073, 0x3080_5073, 0x15c0_1573, 0x15c0_25f3 }, 0..) |word, index| {
        twin.put(river.Hart.Rig.base + 4 * index, word);
    }
    for (0..4) |_| _ = try twin.agree();
    try testing.expectEqual(@as(u64, 0x5_0005), twin.compiled.hart.get(10));
    try testing.expectEqual(@as(u64, 0), twin.compiled.hart.get(11));
    try testing.expectEqual(files[0].supervisor.pending, files[1].supervisor.pending);
}
