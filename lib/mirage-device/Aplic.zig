//! The platform level interrupt controller of the RISC-V AIA in MSI delivery mode: a machine root
//! domain and one supervisor child, in front of one hart. It follows Harbor's `HarborAplic`.
//!
//! A device drives a wire. A source that is pending and enabled goes to the IMSIC file of the
//! domain that owns it.

const std = @import("std");
const testing = @import("mirage-testing");
const Bus = @import("Bus.zig");
const Imsic = @import("Imsic.zig");

const Aplic = @This();

/// Source numbers, zero included and never usable.
pub const max_sources = 32;

/// The window of one domain.
pub const len = 0x4000;

pub const reg = struct {
    pub const domaincfg = 0x0000;
    pub const mmsiaddrcfg = 0x1bc0;
    pub const mmsiaddrcfgh = 0x1bc4;
    pub const smsiaddrcfg = 0x1bc8;
    pub const smsiaddrcfgh = 0x1bcc;
    pub const setip = 0x1c00;
    pub const setipnum = 0x1cdc;
    pub const in_clrip = 0x1d00;
    pub const clripnum = 0x1ddc;
    pub const setie = 0x1e00;
    pub const setienum = 0x1edc;
    pub const clrie = 0x1f00;
    pub const clrienum = 0x1fdc;
    pub const setipnum_le = 0x2000;
    pub const genmsi = 0x3000;

    pub fn sourcecfg(source: u32) u64 {
        return 4 * source;
    }
    pub fn target(source: u32) u64 {
        return genmsi + 4 * @as(u64, source);
    }
};

pub const Mode = struct {
    pub const inactive = 0;
    pub const detached = 1;
    pub const edge_rise = 4;
    pub const edge_fall = 5;
    pub const level_high = 6;
    pub const level_low = 7;
};

/// The `D` bit of `sourcecfg`.
const delegate = 1 << 10;
const domaincfg_fixed = 0x8000_0000 | msi_mode;
const msi_mode = 1 << 2;
const domaincfg_ie = 1 << 8;
/// The `L` bit: the MSI addresses are locked from reset.
const locked = 1 << 31;

const Domain = Imsic.Level;

const Source = struct {
    mode: u3 = Mode.inactive,
    delegated: bool = true,
    wire: bool = false,
    pending: bool = false,
    enabled: bool = false,
    eiid: u6 = 0,

    fn isLevel(self: Source) bool {
        return self.mode == Mode.level_high or self.mode == Mode.level_low;
    }

    fn inverted(self: Source) bool {
        return self.mode == Mode.edge_fall or self.mode == Mode.level_low;
    }

    /// The wire as the source mode reads it.
    fn rectified(self: Source) bool {
        return self.mode >= Mode.edge_rise and self.wire != self.inverted();
    }

    fn owner(self: Source) Domain {
        return if (self.delegated) .supervisor else .machine;
    }
};

/// Sources this controller has, numbered from one.
sources: u32,
imsic: *Imsic,
/// Where the IMSIC files are. Only the MSI address registers give these out.
machine_files: u64 = 0,
supervisor_files: u64 = 0,
ie: std.EnumArray(Domain, bool) = .initFill(false),
genmsi: std.EnumArray(Domain, u6) = .initFill(0),
source: [max_sources]Source = @splat(.{}),

/// The registers of one domain, which the machine places on the bus.
pub const Window = struct {
    aplic: *Aplic,
    domain: Domain,

    pub fn device(self: *Window, base: u64) Bus.Device {
        return .{
            .base = base,
            .len = len,
            .ctx = self,
            .vtable = &.{ .read = read, .write = write },
        };
    }
};

pub fn setWire(self: *Aplic, number: u32, level: bool) void {
    if (number == 0 or number > self.sources) return;
    const one = &self.source[number];
    const before = one.wire != one.inverted();
    one.wire = level;
    const now = one.rectified();
    if (one.mode >= Mode.edge_rise and now and !before) one.pending = true;
    if (one.isLevel() and !now) one.pending = false;
    self.deliver();
}

/// Send each source that is ready. An MSI takes the pending bit.
fn deliver(self: *Aplic) void {
    for (self.source[1 .. self.sources + 1]) |*one| {
        if (!one.pending or !one.enabled or !self.ie.get(one.owner())) continue;
        one.pending = false;
        self.imsic.file(one.owner()).receive(one.eiid);
    }
}

fn owned(self: *Aplic, domain: Domain, number: u64) ?*Source {
    if (number == 0 or number > self.sources) return null;
    const one = &self.source[@intCast(number)];
    return if (one.owner() == domain) one else null;
}

const Bit = enum { pending, enabled, rectified };

fn word(self: *Aplic, domain: Domain, which: Bit) u64 {
    var all: u64 = 0;
    for (1..self.sources + 1) |number| {
        const one = self.owned(domain, number) orelse continue;
        const set = switch (which) {
            .pending => one.pending,
            .enabled => one.enabled,
            .rectified => one.rectified(),
        };
        if (set) all |= @as(u64, 1) << @intCast(number);
    }
    return all;
}

fn setPending(self: *Aplic, domain: Domain, number: u64) void {
    const one = self.owned(domain, number) orelse return;
    // A level source takes the bit only while its rectified input is high.
    if (one.mode == Mode.inactive or (one.isLevel() and !one.rectified())) return;
    one.pending = true;
}

fn clearPending(self: *Aplic, domain: Domain, number: u64) void {
    const one = self.owned(domain, number) orelse return;
    one.pending = false;
}

fn setEnabled(self: *Aplic, domain: Domain, number: u64, on: bool) void {
    const one = self.owned(domain, number) orelse return;
    one.enabled = on and one.mode != Mode.inactive;
}

fn each(self: *Aplic, domain: Domain, value: u32, apply: *const fn (*Aplic, Domain, u64) void) void {
    for (1..max_sources) |number| {
        if (value >> @intCast(number) & 1 != 0) apply(self, domain, number);
    }
}

fn enable(self: *Aplic, domain: Domain, number: u64) void {
    self.setEnabled(domain, number, true);
}

fn disable(self: *Aplic, domain: Domain, number: u64) void {
    self.setEnabled(domain, number, false);
}

fn readSourcecfg(self: *Aplic, domain: Domain, number: u64) u64 {
    const one = self.source[@intCast(number)];
    return switch (domain) {
        .machine => if (one.delegated) delegate else one.mode,
        .supervisor => if (one.delegated) one.mode else 0,
    };
}

fn writeSourcecfg(self: *Aplic, domain: Domain, number: u64, value: u32) void {
    const one = &self.source[@intCast(number)];
    if (domain == .supervisor and !one.delegated) return;
    const down = value & delegate != 0;
    const asked: u3 = @truncate(value);
    // Modes 2 and 3 are reserved, and the child has no child to delegate to.
    const legal: u3 = if (!down and (asked == Mode.detached or asked >= Mode.edge_rise)) asked else Mode.inactive;

    if (domain == .machine) {
        const moves = down != one.delegated;
        if (!(down and one.delegated)) one.mode = legal;
        one.delegated = down;
        if (moves) {
            one.pending = false;
            one.enabled = false;
        }
    } else {
        one.mode = legal;
    }
    if (one.mode == Mode.inactive) {
        one.pending = false;
        one.enabled = false;
    }
    if (one.isLevel() and !one.rectified()) one.pending = false;
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    _ = size;
    const window: *Window = @ptrCast(@alignCast(ctx));
    const self = window.aplic;
    const domain = window.domain;
    const root = domain == .machine;

    if (offset > reg.domaincfg and offset <= reg.sourcecfg(self.sources)) {
        return if (offset % 4 == 0) self.readSourcecfg(domain, offset / 4) else 0;
    }
    if (offset > reg.genmsi and offset <= reg.target(self.sources)) {
        if (offset % 4 != 0) return 0;
        const one = self.owned(domain, (offset - reg.genmsi) / 4) orelse return 0;
        return if (one.mode == Mode.inactive) 0 else one.eiid;
    }
    return switch (offset) {
        reg.domaincfg => domaincfg_fixed | @as(u64, if (self.ie.get(domain)) domaincfg_ie else 0),
        reg.mmsiaddrcfg => if (root) @as(u32, @truncate(self.machine_files >> 12)) else 0,
        reg.mmsiaddrcfgh => if (root) locked else 0,
        reg.smsiaddrcfg => if (root) @as(u32, @truncate(self.supervisor_files >> 12)) else 0,
        reg.setip => self.word(domain, .pending),
        reg.in_clrip => self.word(domain, .rectified),
        reg.setie => self.word(domain, .enabled),
        reg.genmsi => self.genmsi.get(domain),
        else => 0,
    };
}

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    _ = size;
    const window: *Window = @ptrCast(@alignCast(ctx));
    const self = window.aplic;
    const domain = window.domain;
    const bits: u32 = @truncate(value);

    if (offset > reg.domaincfg and offset <= reg.sourcecfg(self.sources)) {
        if (offset % 4 == 0) self.writeSourcecfg(domain, offset / 4, bits);
    } else if (offset > reg.genmsi and offset <= reg.target(self.sources)) {
        if (offset % 4 != 0) return;
        const one = self.owned(domain, (offset - reg.genmsi) / 4) orelse return;
        if (one.mode != Mode.inactive) one.eiid = @truncate(bits);
    } else switch (offset) {
        reg.domaincfg => self.ie.set(domain, bits & domaincfg_ie != 0),
        reg.setip => self.each(domain, bits, setPending),
        reg.setipnum, reg.setipnum_le => self.setPending(domain, bits),
        reg.in_clrip => self.each(domain, bits, clearPending),
        reg.clripnum => self.clearPending(domain, bits),
        reg.setie => self.each(domain, bits, enable),
        reg.setienum => self.enable(domain, bits),
        reg.clrie => self.each(domain, bits, disable),
        reg.clrienum => self.disable(domain, bits),
        reg.genmsi => {
            self.genmsi.set(domain, @truncate(bits));
            self.imsic.file(domain).receive(self.genmsi.get(domain));
        },
        else => {},
    }
    self.deliver();
}

const Rig = struct {
    imsic: Imsic = .{},
    aplic: Aplic = undefined,
    root: Window = undefined,
    child: Window = undefined,
    devices: [2]Bus.Device = undefined,
    bus: Bus = undefined,

    const m = 0xc00_0000;
    const s = 0xc00_4000;

    fn init(self: *Rig) void {
        self.imsic = .{};
        self.aplic = .{ .sources = 8, .imsic = &self.imsic, .machine_files = 0x2400_0000, .supervisor_files = 0x2800_0000 };
        self.root = .{ .aplic = &self.aplic, .domain = .machine };
        self.child = .{ .aplic = &self.aplic, .domain = .supervisor };
        self.devices = .{ self.root.device(m), self.child.device(s) };
        self.bus = .{ .devices = &self.devices };
    }

    fn put(self: *Rig, at: u64, value: u64) void {
        self.bus.write(at, .word, value);
    }

    fn take(self: *Rig, at: u64) u64 {
        return self.bus.read(at, .word);
    }

    /// Set one source up in the supervisor domain, as an operating system does.
    fn arm(self: *Rig, number: u32, mode: u32, eiid: u32) void {
        self.put(s + reg.domaincfg, domaincfg_ie);
        self.put(s + reg.sourcecfg(number), mode);
        self.put(s + reg.target(number), eiid);
        self.put(s + reg.setienum, number);
    }
};

test "a wire reaches the supervisor file with the identity of its target" {
    var rig: Rig = .{};
    rig.init();
    rig.arm(1, Mode.level_high, 5);

    rig.aplic.setWire(1, true);
    try testing.expectEqual(@as(u64, 1 << 5), rig.imsic.supervisor.pending);
    try testing.expectEqual(@as(u64, 0), rig.imsic.machine.pending);
    try testing.expectEqual(@as(u64, 0), rig.take(Rig.s + reg.setip));
    try testing.expectEqual(@as(u64, 1 << 1), rig.take(Rig.s + reg.in_clrip));
}

test "a level source that stays high sends once until software asks again" {
    var rig: Rig = .{};
    rig.init();
    rig.arm(1, Mode.level_high, 5);
    rig.aplic.setWire(1, true);
    rig.imsic.supervisor.pending = 0;

    rig.aplic.setWire(1, true);
    try testing.expectEqual(@as(u64, 0), rig.imsic.supervisor.pending);
    rig.put(Rig.s + reg.setipnum, 1);
    try testing.expectEqual(@as(u64, 1 << 5), rig.imsic.supervisor.pending);

    rig.imsic.supervisor.pending = 0;
    rig.aplic.setWire(1, false);
    rig.put(Rig.s + reg.setipnum, 1);
    try testing.expectEqual(@as(u64, 0), rig.imsic.supervisor.pending);
}

test "a source waits for its enable and for the domain" {
    var rig: Rig = .{};
    rig.init();
    rig.put(Rig.s + reg.sourcecfg(2), Mode.edge_rise);
    rig.put(Rig.s + reg.target(2), 7);
    rig.aplic.setWire(2, true);
    try testing.expectEqual(@as(u64, 1 << 2), rig.take(Rig.s + reg.setip));

    rig.put(Rig.s + reg.setie, 1 << 2);
    try testing.expectEqual(@as(u64, 0), rig.imsic.supervisor.pending);
    rig.put(Rig.s + reg.domaincfg, domaincfg_ie);
    try testing.expectEqual(@as(u64, 1 << 7), rig.imsic.supervisor.pending);
    try testing.expectEqual(@as(u64, 0x8000_0104), rig.take(Rig.s + reg.domaincfg));
}

test "the root delegates a source and takes it back" {
    var rig: Rig = .{};
    rig.init();
    try testing.expectEqual(@as(u64, delegate), rig.take(Rig.m + reg.sourcecfg(3)));
    rig.arm(3, Mode.level_high, 3);

    // The root cannot reach a source it gave away.
    rig.put(Rig.m + reg.clrienum, 3);
    try testing.expectEqual(@as(u64, 1 << 3), rig.take(Rig.s + reg.setie));
    rig.put(Rig.m + reg.sourcecfg(3), delegate);
    try testing.expectEqual(@as(u64, Mode.level_high), rig.take(Rig.s + reg.sourcecfg(3)));

    rig.put(Rig.m + reg.sourcecfg(3), Mode.level_high);
    try testing.expectEqual(@as(u64, 0), rig.take(Rig.s + reg.sourcecfg(3)));
    try testing.expectEqual(@as(u64, 0), rig.take(Rig.s + reg.setie));
    rig.put(Rig.m + reg.domaincfg, domaincfg_ie);
    rig.put(Rig.m + reg.target(3), 9);
    rig.put(Rig.m + reg.setienum, 3);
    rig.aplic.setWire(3, true);
    try testing.expectEqual(@as(u64, 1 << 9), rig.imsic.machine.pending);
}

test "genmsi and the MSI address registers" {
    var rig: Rig = .{};
    rig.init();
    rig.put(Rig.s + reg.genmsi, 11);
    try testing.expectEqual(@as(u64, 1 << 11), rig.imsic.supervisor.pending);
    try testing.expectEqual(@as(u64, 0x24000), rig.take(Rig.m + reg.mmsiaddrcfg));
    try testing.expectEqual(@as(u64, 0x28000), rig.take(Rig.m + reg.smsiaddrcfg));
    try testing.expectEqual(@as(u64, locked), rig.take(Rig.m + reg.mmsiaddrcfgh));
    try testing.expectEqual(@as(u64, 0), rig.take(Rig.s + reg.mmsiaddrcfg));
}
