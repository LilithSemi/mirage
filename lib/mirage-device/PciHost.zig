//! A PCI host bridge the guest reaches through a memory mapped config space.
//!
//! Config space is one window in guest memory. An address inside it names a bus, a device, a
//! function and a register, so a read of the vendor id is an ordinary load and the guest needs no
//! port instructions. That is the arrangement a device tree describes, and it is the simplest one
//! an endpoint can live behind.
//!
//! The guest picks every address and every width, so a request that names no function answers all
//! ones rather than faulting. All ones is how enumeration learns a slot is empty, which makes the
//! usual case and the refusal the same answer.

const std = @import("std");
const Bus = @import("Bus.zig");
const testing = @import("mirage-testing");

const PciHost = @This();

/// How many functions one bridge holds. One bus is thirty two devices of eight functions, and a
/// machine built here has a handful, so the table is small and flat.
pub const max_functions = 8;

/// How many base address registers a function has.
pub const max_regions = 6;

/// Bytes of config space per function, and how much window one bus needs.
pub const function_size = 0x1000;
pub const bus_size = 32 * 8 * function_size;

/// A register a guest reads that names nothing. Enumeration takes this for an empty slot.
const absent: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Where a function sits.
pub const Address = struct {
    device: u5,
    function: u3 = 0,
};

/// One addressable region of a function.
///
/// A wide region takes two registers, because the high half of its address lives in the next one.
/// The register after a wide region therefore belongs to it and cannot hold a region of its own.
pub const Region = struct {
    /// Size in bytes, or zero where the function has no such region. A power of two and at least
    /// sixteen, because the sizing protocol cannot describe anything smaller.
    size: u64 = 0,
    /// Whether the address is sixty four bits wide. Firmware may place a wide region above four
    /// gigabytes, which is the only way to give a guest an aperture larger than the low window.
    wide: bool = false,
    /// Whether reads may be prefetched. A frame buffer says yes, a register block says no.
    prefetchable: bool = false,
};

/// What a function reports in its config space. The identity is the caller's to state, and the
/// sizes are what the guest's firmware reads when it asks how much room each region needs.
pub const Function = struct {
    at: Address,
    vendor: u16,
    device: u16,
    class: u8,
    subclass: u8,
    prog_if: u8 = 0,
    revision: u8 = 0,
    subsystem_vendor: u16 = 0,
    subsystem_device: u16 = 0,
    regions: [max_regions]Region = @splat(.{}),
    /// Size of the expansion rom, or zero for none.
    rom_size: u32 = 0,
    /// Who answers reads and writes inside this function's regions. A function with none is declared
    /// but answers nothing, which is useful for proving enumeration alone.
    handler: ?Regions = null,
    /// The expansion rom image, served inside the rom region. May be shorter than `rom_size`.
    rom: []const u8 = &.{},
    /// Which capabilities the function reports, and what the hardware fixes inside them.
    capabilities: Capabilities = .{},
};

/// The capability chain a function reports.
///
/// The offsets are the hardware's, so this says which links are in the chain rather than where
/// they sit. Each one points at the next that is there, and the last points at nothing.
pub const Capabilities = struct {
    power_management: bool = false,
    /// Message signalled interrupts. The card this was built for advertises them while every
    /// interrupt line is tied off, so a guest can enable them and nothing will ever arrive. The
    /// model carries that rather than hiding it, because a model kinder than the hardware lets a
    /// guest enable it, wait, and pass where the real card hangs.
    msi: bool = false,
    /// What the hard block reports for the link, or nothing for a function with no pci express
    /// capability. A driver reads the negotiated payload size out of this one, and an engine that
    /// sizes its transfers by it has nothing to size them by without it.
    express: ?Express = null,
    msix: ?Msix = null,
    /// Vendor capabilities, each given as the bytes that follow the id and next bytes. The first
    /// of them is the length of the whole capability.
    vendor: []const []const u8 = &.{},
};

/// Where the message table and its pending bits sit. Both are offsets into one region.
pub const Msix = struct {
    vectors: u11,
    bar: u3,
    table: u32,
    pending: u32,
};

/// The message control bits a guest may set.
pub const msix_enable: u16 = 0x8000;
pub const msix_function_mask: u16 = 0x4000;

/// What the pci express capability says about the function and its link.
pub const Express = struct {
    /// The largest payload the function can take, as the capability codes it: zero is a hundred
    /// and twenty eight bytes and each step doubles.
    max_payload: u3 = 0,
    /// The link, as the hardware reports it. One is two and a half gigatransfers a second and each
    /// step doubles, and the width is in lanes.
    speed: u4 = 1,
    width: u6 = 1,
    /// Which low power link states the hardware supports: one is L0s, two is L1, three is both.
    aspm: u2 = 0,
};

/// Where each capability sits in config space. The hard block fixes these, and the chain is walked
/// from the pointer at register 0x34.
const pm_cap_at: u64 = 0x40;
const msi_cap_at: u64 = 0x48;
const express_cap_at: u64 = 0x60;
const msix_cap_at: u64 = 0x74;
const vendor_cap_at: u64 = 0x80;

/// How long each one is, which is what bounds the registers a guest may read inside it.
const pm_cap_len: u64 = 0x08;
const msi_cap_len: u64 = 0x10;
const express_cap_len: u64 = 0x14;
const msix_cap_len: u64 = 0x0c;

functions: [max_functions]?Function = @splat(null),
/// What the guest has written that the bridge keeps: the command word, where firmware put each
/// region, and where it put the rom. Held beside the function rather than inside it, so what the
/// caller declared stays separate from what the guest decided.
state: [max_functions]State = @splat(.{}),
/// Reads and writes that named no function. A guest is allowed to be wrong, so these are counted
/// rather than refused loudly.
unclaimed: u64 = 0,
/// Accesses that found a region whose function declared nobody to answer them.
unanswered: u64 = 0,
/// Reads of an expansion rom. Firmware reads one only when it means to run it, so this is how a
/// run says whether the image was dispatched at all.
rom_reads: u64 = 0,
/// Accesses that fell inside a region of a function whose memory decoding is off. Counted apart
/// from `unclaimed` because the address belongs to a card and the card is not listening: firmware
/// that gives an operating system an address and then switches the card off reads as a card with
/// no such address until these two are apart.
refused: u64 = 0,
watching: ?Watcher = null,
/// How many stray accesses have been reported, by space and reason.
told: [2][3]u8 = @splat(@splat(0)),

pub const State = struct {
    command: u16 = 0,
    /// One entry per register rather than per region, because a wide region's address arrives in
    /// two writes and the guest may make them in either order.
    bases: [max_regions]u32 = @splat(0),
    rom_base: u32 = 0,
    /// How many times each base address register was read. A driver reads one to learn where
    /// firmware put its region, so this says which regions anything went looking for.
    base_reads: [max_regions]u64 = @splat(0),
    /// What the guest wrote to the message signalled interrupt capability, kept so a read gives
    /// back what was written. Nothing here ever sends a message, and the address is where one
    /// would go when something does.
    msi_control: u16 = 0,
    msi_address: u64 = 0,
    msi_data: u16 = 0,
    msix_control: u16 = 0,
    /// Which power state the guest put the function in. Nothing changes with it.
    power_state: u2 = 0,
    /// The device control word, which is where the payload size a link negotiated ends up. The
    /// reset value is the largest read request the specification asks for and the smallest
    /// payload, so a guest that negotiates nothing still reads something sane.
    device_control: u16 = mrrs_default,
    link_control: u16 = 0,
};

/// Five hundred and twelve bytes, in the bits of the device control word that hold the largest
/// read request a function will make.
const mrrs_default: u16 = 0x2000;

/// Whether a register holds a region, the high half of one, or nothing.
const Role = union(enum) {
    none,
    low: usize,
    high: usize,
};

fn roleOf(one: Function, index: usize) Role {
    var at: usize = 0;
    while (at < max_regions) : (at += 1) {
        const each = one.regions[at];
        if (each.size == 0) {
            if (at == index) return .none;
            continue;
        }
        if (at == index) return .{ .low = at };
        if (each.wide) {
            if (at + 1 == index) return .{ .high = at };
            at += 1;
        }
    }
    return .none;
}

/// Whether a function's regions fit the registers they claim. A wide region in the last register
/// has nowhere to put its high half, and a region declared in a register another one already took
/// would be read as part of an address.
pub fn describes(one: Function) bool {
    var at: usize = 0;
    while (at < max_regions) : (at += 1) {
        const each = one.regions[at];
        if (each.size == 0) continue;
        if (!std.math.isPowerOfTwo(each.size)) return false;
        if (each.size < 16) return false;
        if (!each.wide and each.size > 0xFFFF_FFFF) return false;
        if (each.wide) {
            if (at + 1 >= max_regions) return false;
            if (one.regions[at + 1].size != 0) return false;
            at += 1;
        }
    }
    return true;
}

/// Offer a function at the address it names. Returns false when the table is full, when something
/// already sits there, or when the regions do not fit the registers.
pub fn add(self: *PciHost, one: Function) bool {
    if (!describes(one)) return false;
    var free: ?usize = null;
    for (self.functions, 0..) |each, index| {
        if (each) |held| {
            if (held.at.device == one.at.device and held.at.function == one.at.function) return false;
        } else if (free == null) free = index;
    }
    const slot = free orelse return false;
    self.functions[slot] = one;
    self.state[slot] = .{};
    return true;
}

/// Which slot the function at this address took, or nothing.
pub fn slotAt(self: *const PciHost, at: Address) ?usize {
    return self.slotOf(0, at.device, at.function);
}

/// Where firmware placed a region, or nothing when it has not placed one yet.
pub fn baseOf(self: *const PciHost, slot: usize, region: usize) ?u64 {
    const one = self.functions[slot] orelse return null;
    if (region >= max_regions) return null;
    const each = one.regions[region];
    if (each.size == 0) return null;

    const held = self.state[slot];
    const low: u64 = held.bases[region] & ~@as(u32, kindBits(each));
    const base = if (each.wide) low | (@as(u64, held.bases[region + 1]) << 32) else low;
    if (base == 0) return null;
    return base;
}

/// The window a bridge claims, anchored where the device tree says it is.
pub fn device(self: *PciHost, at: u64) Bus.Device {
    return .{
        .base = at,
        .len = bus_size,
        .ctx = self,
        .vtable = &.{ .read = PciHost.read, .write = PciHost.write },
    };
}

fn tell(self: *PciHost, one: Stray) void {
    const watcher = self.watching orelse return;
    const space = @backingInt(one.space);
    const why = @backingInt(one.why);
    if (self.told[space][why] == max_told) return;
    self.told[space][why] += 1;
    watcher.saw(watcher.ctx, .{ .stray = one });
}

fn slotOf(self: *const PciHost, bus: u8, dev: u5, fun: u3) ?usize {
    if (bus != 0) return null;
    for (self.functions, 0..) |each, index| {
        const held = each orelse continue;
        if (held.at.device == dev and held.at.function == fun) return index;
    }
    return null;
}

fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
    const self: *PciHost = @ptrCast(@alignCast(ctx));
    const bytes: u64 = @backingInt(size);

    const bus: u8 = @truncate(offset >> 20);
    const dev: u5 = @truncate(offset >> 15);
    const fun: u3 = @truncate(offset >> 12);
    const reg: u64 = offset & (function_size - 1);

    const slot = self.slotOf(bus, dev, fun) orelse {
        self.unclaimed += 1;
        self.tell(.{ .at = offset, .bytes = bytes, .write = false, .value = 0, .space = .config, .why = .nobody });
        return absent >> @intCast(64 - bytes * 8);
    };

    // Config space is dword shaped, so a narrower read takes its bytes out of the word that holds
    // them. A read that crosses a word boundary is answered word by word.
    var value: u64 = 0;
    var taken: u64 = 0;
    while (taken < bytes) : (taken += 4) {
        const dword = self.word(slot, (reg + taken) & ~@as(u64, 3));
        const shift = ((reg + taken) & 3) * 8;
        value |= @as(u64, dword >> @intCast(shift)) << @intCast(taken * 8);
    }
    if (bytes == 8) return value;
    return value & ((@as(u64, 1) << @intCast(bytes * 8)) - 1);
}

/// The low bits of a region's register, which say what kind of region it is rather than where it
/// sits. Firmware keeps them and reads them back, so they are part of every answer.
fn kindBits(each: Region) u32 {
    var bits: u32 = 0;
    if (each.wide) bits |= 0b10 << 1;
    if (each.prefetchable) bits |= 1 << 3;
    return bits;
}

/// One dword of a function's config space.
fn word(self: *PciHost, slot: usize, reg: u64) u32 {
    const one = self.functions[slot].?;
    const held = self.state[slot];

    if (reg >= 0x10 and reg < 0x10 + max_regions * 4) {
        const index = (reg - 0x10) / 4;
        self.state[slot].base_reads[index] += 1;
        return switch (roleOf(one, index)) {
            .none => 0,
            .low => |owner| held.bases[index] | kindBits(one.regions[owner]),
            .high => held.bases[index],
        };
    }
    if (capabilityWord(one, held, reg)) |value| return value;

    return switch (reg) {
        0x00 => @as(u32, one.device) << 16 | one.vendor,
        0x04 => @as(u32, statusWord(one)) << 16 | held.command,
        0x08 => @as(u32, one.class) << 24 | @as(u32, one.subclass) << 16 |
            @as(u32, one.prog_if) << 8 | one.revision,
        // Header type zero, no multi function bit, and a cache line size nothing here uses.
        0x0c => 0,
        0x2c => @as(u32, one.subsystem_device) << 16 | one.subsystem_vendor,
        0x30 => held.rom_base,
        0x34 => firstCapability(one.capabilities) orelse 0,
        // No interrupt pin, because nothing here raises one.
        0x3c => 0,
        else => 0,
    };
}

/// Where the capability list starts, when there is one. Anywhere above the header and below the
/// first extended register will do, and this leaves the header alone.
/// Where the chain starts, or nothing for a function with no capabilities at all.
fn firstCapability(which: Capabilities) ?u32 {
    if (which.power_management) return pm_cap_at;
    const next = nextCapability(which, 0);
    return if (next == 0) null else next;
}

/// What the capability at this offset points at: the next one that is there, or nothing where the
/// chain ends. A pointer to a capability the function does not report is a chain a driver walks
/// into and reads an identifier out of thin air.
fn nextCapability(which: Capabilities, from: u64) u32 {
    if (from < msi_cap_at and which.msi) return msi_cap_at;
    if (from < express_cap_at and which.express != null) return express_cap_at;
    if (from < msix_cap_at and which.msix != null) return msix_cap_at;
    var at: u64 = vendor_cap_at;
    for (which.vendor) |body| {
        if (from < at) return @intCast(at);
        at += vendorLen(body);
    }
    return 0;
}

fn vendorLen(body: []const u8) u64 {
    return std.mem.alignForward(u64, 2 + body.len, 4);
}

fn vendorWord(which: Capabilities, reg: u64) ?u32 {
    var at: u64 = vendor_cap_at;
    for (which.vendor) |body| {
        const length = vendorLen(body);
        if (reg >= at and reg < at + length) {
            var value: u32 = 0;
            for (0..4) |index| {
                const offset = reg - at + index;
                const byte: u8 = switch (offset) {
                    0 => 0x09,
                    1 => @intCast(nextCapability(which, at)),
                    else => if (offset - 2 < body.len) body[@intCast(offset - 2)] else 0,
                };
                value |= @as(u32, byte) << @intCast(index * 8);
            }
            return value;
        }
        at += length;
    }
    return null;
}

/// One dword of a capability, or nothing where the register belongs to no capability.
fn capabilityWord(one: Function, held: State, reg: u64) ?u32 {
    const which = one.capabilities;

    if (which.power_management and reg >= pm_cap_at and reg < pm_cap_at + pm_cap_len) {
        return switch (reg - pm_cap_at) {
            // Version three, and no power management event from anywhere, because nothing here
            // signals one.
            0x00 => 0x0003 << 16 | nextCapability(which, pm_cap_at) << 8 | 0x01,
            0x04 => held.power_state,
            else => 0,
        };
    }

    if (which.msi and reg >= msi_cap_at and reg < msi_cap_at + msi_cap_len) {
        return switch (reg - msi_cap_at) {
            0x00 => @as(u32, held.msi_control | msi_control_fixed) << 16 |
                nextCapability(which, msi_cap_at) << 8 | 0x05,
            0x04 => @truncate(held.msi_address),
            0x08 => @truncate(held.msi_address >> 32),
            0x0c => held.msi_data,
            else => 0,
        };
    }

    if (which.express) |link| {
        if (reg >= express_cap_at and reg < express_cap_at + express_cap_len) {
            return switch (reg - express_cap_at) {
                // Version two, and an endpoint rather than a port, which is what the type bits
                // above the version say by being zero.
                0x00 => 0x0002 << 16 | nextCapability(which, express_cap_at) << 8 | 0x10,
                0x04 => link.max_payload,
                // The status half is clear: nothing here reports an error or a pending
                // transaction.
                0x08 => held.device_control,
                0x0c => @as(u32, link.aspm) << 10 | @as(u32, link.width) << 4 | link.speed,
                // The link is up and running at what the hardware reports, because a guest that
                // reads a link as down stops looking at the function.
                0x10 => (link_active | @as(u32, link.width) << 4 | link.speed) << 16 |
                    held.link_control,
                else => 0,
            };
        }
    }

    if (which.msix) |msix| {
        if (reg >= msix_cap_at and reg < msix_cap_at + msix_cap_len) {
            return switch (reg - msix_cap_at) {
                0x00 => @as(u32, held.msix_control | (msix.vectors - 1)) << 16 |
                    nextCapability(which, msix_cap_at) << 8 | 0x11,
                0x04 => msix.table | msix.bar,
                else => msix.pending | msix.bar,
            };
        }
    }

    return vendorWord(which, reg);
}

/// Link status bit thirteen, the data link layer saying the link is up.
const link_active: u32 = 1 << 13;

/// The one bit of the message control word the hardware holds set: the function can take a sixty
/// four bit message address. The card reports it whether or not anything ever sends a message.
const msi_control_fixed: u16 = 0x0080;

/// The status word a function reports. Nothing here sets an error bit, so the only thing in it is
/// whether there is a capability list, and a pointer at register 0x34 that the status word does not
/// announce is one no driver reads.
fn statusWord(one: Function) u16 {
    return if (firstCapability(one.capabilities) != null) capability_list else 0;
}

/// Status bit four, which says the pointer at 0x34 leads somewhere.
const capability_list: u16 = 0x0010;

fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
    const self: *PciHost = @ptrCast(@alignCast(ctx));

    const bus: u8 = @truncate(offset >> 20);
    const dev: u5 = @truncate(offset >> 15);
    const fun: u3 = @truncate(offset >> 12);
    const reg: u64 = offset & (function_size - 1);

    const slot = self.slotOf(bus, dev, fun) orelse {
        self.unclaimed += 1;
        self.tell(.{
            .at = offset,
            .bytes = @backingInt(size),
            .write = true,
            .value = value,
            .space = .config,
            .why = .nobody,
        });
        return;
    };

    const one = self.functions[slot].?;
    const held = &self.state[slot];
    const narrow: u32 = @truncate(value);
    const aligned = reg & ~@as(u64, 3);

    if (aligned >= 0x10 and aligned < 0x10 + max_regions * 4) {
        const index = (aligned - 0x10) / 4;
        switch (roleOf(one, index)) {
            .none => {},
            .low => |owner| {
                const each = one.regions[owner];
                const mask: u32 = @truncate(~(each.size - 1));
                held.bases[index] = (narrow & mask) | kindBits(each);
            },
            .high => |owner| {
                const each = one.regions[owner];
                held.bases[index] = narrow & @as(u32, @truncate(~(each.size - 1) >> 32));
            },
        }
        return;
    }
    if (capabilityWrite(one, held, aligned, merged(one, held.*, reg, size, narrow))) {
        if (one.capabilities.msix != null and aligned == msix_cap_at) configured(one);
        return;
    }

    switch (aligned) {
        // Only the bits a guest is allowed to set. The rest of the word is status, which is read
        // only here.
        0x04 => {
            held.command = @truncate(narrow & command_writable);
            configured(one);
        },
        0x30 => {
            if (one.rom_size == 0) return;
            const mask: u32 = @truncate(~(@as(u64, one.rom_size) - 1));
            held.rom_base = (narrow & mask) | (narrow & rom_enable);
        },
        else => {},
    }
}

/// A guest may write part of a capability register, and the rest of it stays as it was.
fn merged(one: Function, held: State, reg: u64, size: Bus.Size, value: u32) u32 {
    const bytes: u64 = @backingInt(size);
    if (bytes >= 4) return value;
    const old = capabilityWord(one, held, reg & ~@as(u64, 3)) orelse return value;
    const shift: u5 = @intCast((reg & 3) * 8);
    const mask = ((@as(u32, 1) << @intCast(bytes * 8)) - 1) << shift;
    return (old & ~mask) | ((value << shift) & mask);
}

fn configured(one: Function) void {
    const handler = one.handler orelse return;
    if (handler.vtable.configured) |tell_it| tell_it(handler.ctx);
}

/// Which command bits a guest may set: memory space, bus master, and interrupt disable.
const command_writable: u32 = 0x0002 | 0x0004 | 0x0400;

/// The rom's only low bit is the enable, which the guest owns.
const rom_enable: u32 = 1;

/// The one bit of the message control word a guest may set here, which is the enable. The rest of
/// the word says what the function can do and is not the guest's to change.
const msi_control_writable: u32 = 1;

/// Returns whether the write belonged to a capability. The registers a guest may change are the
/// ones a driver writes: the power state, where a message would go, and the payload sizes a link
/// negotiated.
fn capabilityWrite(one: Function, held: *State, aligned: u64, narrow: u32) bool {
    const which = one.capabilities;

    if (which.power_management and aligned >= pm_cap_at and aligned < pm_cap_at + pm_cap_len) {
        if (aligned - pm_cap_at == 0x04) held.power_state = @truncate(narrow);
        return true;
    }

    if (which.msi and aligned >= msi_cap_at and aligned < msi_cap_at + msi_cap_len) {
        switch (aligned - msi_cap_at) {
            0x00 => held.msi_control = @truncate((narrow >> 16) & msi_control_writable),
            // The low two bits of a message address are not part of it.
            0x04 => held.msi_address = (held.msi_address & 0xFFFF_FFFF_0000_0000) |
                (narrow & ~@as(u32, 3)),
            0x08 => held.msi_address = (@as(u64, narrow) << 32) |
                (held.msi_address & 0xFFFF_FFFF),
            0x0c => held.msi_data = @truncate(narrow),
            else => {},
        }
        return true;
    }

    if (which.msix != null and aligned == msix_cap_at) {
        held.msix_control = @truncate((narrow >> 16) & (msix_enable | msix_function_mask));
        return true;
    }

    if (which.express != null and aligned >= express_cap_at and
        aligned < express_cap_at + express_cap_len)
    {
        switch (aligned - express_cap_at) {
            0x08 => held.device_control = @truncate(narrow),
            0x10 => held.link_control = @truncate(narrow),
            else => {},
        }
        return true;
    }

    return false;
}

/// Whoever answers reads and writes inside a function's regions.
///
/// The bridge decodes which region an address fell in and hands on the offset within it, so a
/// device models its registers and never learns where firmware put them.
pub const Regions = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        read: *const fn (ctx: *anyopaque, region: usize, offset: u64, size: Bus.Size) u64,
        write: *const fn (ctx: *anyopaque, region: usize, offset: u64, size: Bus.Size, value: u64) void,
        /// The guest changed the command word or the message control word.
        configured: ?*const fn (ctx: *anyopaque) void = null,
    };
};

/// An access the bridge could not hand to a device, and why.
///
/// A guest picks every address, so an access that lands nowhere is ordinary and is reported rather
/// than refused loudly. The reason is what makes a report worth reading: an address no card owns
/// and an address whose card is switched off read the same to a guest and are different faults.
pub const Stray = struct {
    /// For the memory window, the guest address. For config space, the offset inside the window,
    /// which names a bus, a device, a function and a register.
    at: u64,
    bytes: u64,
    write: bool,
    value: u64,
    space: Space,
    why: Reason,

    pub const Space = enum { config, memory };

    pub const Reason = enum {
        /// No function owns the address.
        nobody,
        /// A function owns it and its guest has not set memory space enable.
        decoding_off,
        /// A function owns it and declared nobody to answer for it.
        unanswered,
    };
};

pub const Event = union(enum) {
    stray: Stray,
};

/// Who to tell about an access nothing answered.
pub const Watcher = struct {
    ctx: *anyopaque,
    saw: *const fn (ctx: *anyopaque, what: Event) void,
};

/// How many of each kind of stray access are reported. A guest that paints a whole frame into an
/// address nothing answers makes a million of them, and the first few say as much as all of them.
/// The counters keep the whole total.
const max_told = 16;

/// Command bit one, memory space enable. A function whose guest has not set it does not answer in
/// the memory window at all, which is what lets firmware size a region without the half placed
/// region replying from wherever it used to sit.
const memory_enable: u16 = 1 << 1;

/// One memory window the bridge decodes, anchored where the device tree says it is.
///
/// Separate from the config window because they are different spaces: config says where a region
/// is, and this is the region. A machine has a window below four gigabytes and may have a second
/// above it, so the base belongs to the window while the functions belong to the bridge.
pub const Window = struct {
    host: *PciHost,
    /// The guest address the window starts at. An access arrives as an offset, so this is what
    /// turns one back into the address firmware placed a region at.
    at: u64,

    pub fn device(self: *Window, len: u64) Bus.Device {
        return .{
            .base = self.at,
            .len = len,
            .ctx = self,
            .vtable = &.{ .read = Window.read, .write = Window.write },
        };
    }

    fn read(ctx: *anyopaque, offset: u64, size: Bus.Size) u64 {
        const self: *Window = @ptrCast(@alignCast(ctx));
        return self.host.windowRead(self.at + offset, size);
    }

    fn write(ctx: *anyopaque, offset: u64, size: Bus.Size, value: u64) void {
        const self: *Window = @ptrCast(@alignCast(ctx));
        self.host.windowWrite(self.at + offset, size, value);
    }
};

/// Which function and region owns an address, and how far into it the address is.
const Hit = struct {
    slot: usize,
    region: usize,
    within: u64,
    /// Whether the function's guest has set memory space enable. A hit on a function that has not
    /// is answered the way a miss is, and counted its own way.
    enabled: bool,
    /// Set when the address fell in the expansion rom rather than a region.
    rom: bool = false,
};

fn decode(self: *const PciHost, address: u64, size: Bus.Size) ?Hit {
    const bytes: u64 = @backingInt(size);
    const end = std.math.add(u64, address, bytes) catch return null;

    for (self.functions, 0..) |each, slot| {
        const one = each orelse continue;
        const enabled = self.state[slot].command & memory_enable != 0;

        var region: usize = 0;
        while (region < max_regions) : (region += 1) {
            if (one.regions[region].size == 0) continue;
            const base = self.baseOf(slot, region) orelse continue;
            if (address < base) continue;
            if (end > base + one.regions[region].size) continue;
            return .{ .slot = slot, .region = region, .within = address - base, .enabled = enabled };
        }

        if (one.rom_size != 0 and self.state[slot].rom_base & rom_enable != 0) {
            const base = self.state[slot].rom_base & ~@as(u32, rom_enable);
            if (base != 0 and address >= base and end <= @as(u64, base) + one.rom_size) {
                return .{
                    .slot = slot,
                    .region = 0,
                    .within = address - base,
                    .enabled = enabled,
                    .rom = true,
                };
            }
        }
    }
    return null;
}

fn windowRead(self: *PciHost, address: u64, size: Bus.Size) u64 {
    const bytes: u64 = @backingInt(size);

    const hit = self.decode(address, size) orelse {
        self.unclaimed += 1;
        self.tell(.{ .at = address, .bytes = bytes, .write = false, .value = 0, .space = .memory, .why = .nobody });
        return absent >> @intCast(64 - bytes * 8);
    };
    if (!hit.enabled) {
        self.refused += 1;
        self.tell(.{ .at = address, .bytes = bytes, .write = false, .value = 0, .space = .memory, .why = .decoding_off });
        return absent >> @intCast(64 - bytes * 8);
    }

    if (hit.rom) {
        self.rom_reads += 1;
        return self.romRead(hit.slot, hit.within, size);
    }

    const one = self.functions[hit.slot].?;
    const answers = one.handler orelse {
        self.unanswered += 1;
        self.tell(.{ .at = address, .bytes = bytes, .write = false, .value = 0, .space = .memory, .why = .unanswered });
        return 0;
    };
    return answers.vtable.read(answers.ctx, hit.region, hit.within, size);
}

/// Bytes of the expansion rom, or zero past the end of the image.
///
/// A rom region is as large as the function declared and the image inside it may be shorter, so the
/// tail reads as zero rather than as whatever is next in host memory.
fn romRead(self: *const PciHost, slot: usize, within: u64, size: Bus.Size) u64 {
    const image = self.functions[slot].?.rom;
    const bytes: u64 = @backingInt(size);

    var value: u64 = 0;
    var taken: u64 = 0;
    while (taken < bytes) : (taken += 1) {
        const at = within + taken;
        const byte: u64 = if (at < image.len) image[@intCast(at)] else 0;
        value |= byte << @intCast(taken * 8);
    }
    return value;
}

fn windowWrite(self: *PciHost, address: u64, size: Bus.Size, value: u64) void {
    const bytes: u64 = @backingInt(size);

    const hit = self.decode(address, size) orelse {
        self.unclaimed += 1;
        self.tell(.{ .at = address, .bytes = bytes, .write = true, .value = value, .space = .memory, .why = .nobody });
        return;
    };
    if (!hit.enabled) {
        self.refused += 1;
        self.tell(.{ .at = address, .bytes = bytes, .write = true, .value = value, .space = .memory, .why = .decoding_off });
        return;
    }
    // A rom is read only. A guest writing into one is allowed to be wrong.
    if (hit.rom) return;

    const one = self.functions[hit.slot].?;
    const answers = one.handler orelse {
        self.unanswered += 1;
        self.tell(.{ .at = address, .bytes = bytes, .write = true, .value = value, .space = .memory, .why = .unanswered });
        return;
    };
    answers.vtable.write(answers.ctx, hit.region, hit.within, size, value);
}
/// The identity and region sizes of the card this bridge was first built for, taken from the
/// generated hardware rather than chosen here. The two sizing answers below are the values that
/// appear in the generated register transfer level for `chenega_v1_ax7203`, so a change to the
/// arithmetic above has to disagree with real hardware before it can pass.
const glacier: Function = .{
    .at = .{ .device = 1 },
    .vendor = 0x10ee,
    .device = 0x7203,
    .class = 0x03,
    .subclass = 0x80,
    .subsystem_vendor = 0x10ee,
    .subsystem_device = 0x7203,
    .regions = .{ .{ .size = 0x1000 }, .{}, .{}, .{}, .{}, .{} },
    .rom_size = 0x4_0000,
};

fn ecam(dev: u5, fun: u3, reg: u64) u64 {
    return (@as(u64, dev) << 15) | (@as(u64, fun) << 12) | reg;
}

test "a function lists msix and its vendor capabilities" {
    var host: PciHost = .{};
    const body = [_]u8{ 16, 1, 0, 0, 0, 0, 0x10, 0, 0, 0, 0x38, 0, 0, 0 };
    var one = glacier;
    one.capabilities = .{
        .msix = .{ .vectors = 3, .bar = 0, .table = 0x800, .pending = 0xc00 },
        .vendor = &.{&body},
    };
    try std.testing.expect(host.add(one));
    var devices = [_]Bus.Device{host.device(0)};
    var bus: Bus = .{ .devices = &devices };

    const msix = bus.read(ecam(1, 0, 0x34), .byte);
    try testing.expectEqual(@as(u64, 0x11), bus.read(ecam(1, 0, msix), .byte));
    try testing.expectEqual(@as(u64, 2), bus.read(ecam(1, 0, msix + 2), .half));
    try testing.expectEqual(@as(u64, 0x800), bus.read(ecam(1, 0, msix + 4), .word));
    bus.write(ecam(1, 0, msix + 2), .half, 0x8000);
    try testing.expectEqual(@as(u64, 0x8002), bus.read(ecam(1, 0, msix + 2), .half));
    bus.write(ecam(1, 0, msix + 3), .byte, 0x40);
    try testing.expectEqual(@as(u64, 0x4002), bus.read(ecam(1, 0, msix + 2), .half));

    const vendor = bus.read(ecam(1, 0, msix + 1), .byte);
    try testing.expectEqual(@as(u64, 0x09), bus.read(ecam(1, 0, vendor), .byte));
    try testing.expectEqual(@as(u64, 0), bus.read(ecam(1, 0, vendor + 1), .byte));
    try testing.expectEqual(@as(u64, 16), bus.read(ecam(1, 0, vendor + 2), .byte));
}

test "a slot with nothing in it reads all ones" {
    var host: PciHost = .{};
    var one = host.device(0);

    // How enumeration learns a slot is empty. Answering zero would read as a real function whose
    // vendor is zero, and firmware would try to configure it.
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), one.vtable.read(one.ctx, ecam(0, 0, 0x00), .word));
    try testing.expectEqual(@as(u64, 0xFFFF), one.vtable.read(one.ctx, ecam(5, 2, 0x00), .half));
    try testing.expectEqual(@as(u64, 2), host.unclaimed);
}

test "a function reports the identity it was declared with" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(glacier));
    var one = host.device(0);

    try testing.expectEqual(@as(u64, 0x10ee), one.vtable.read(one.ctx, ecam(1, 0, 0x00), .half));
    try testing.expectEqual(@as(u64, 0x7203), one.vtable.read(one.ctx, ecam(1, 0, 0x02), .half));
    // Class, subclass and interface together, which is how a display controller says so.
    try testing.expectEqual(@as(u64, 0x03_80_00), one.vtable.read(one.ctx, ecam(1, 0, 0x09), .word) & 0xFF_FFFF);
    try testing.expectEqual(@as(u64, 0x7203_10ee), one.vtable.read(one.ctx, ecam(1, 0, 0x2c), .word));
}

test "the sizing protocol answers what the real card answers" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(glacier));
    var one = host.device(0);

    // Firmware writes all ones and reads back the bits it may change. These two numbers come from
    // the generated hardware, so the arithmetic is checked against the card and not against itself.
    one.vtable.write(one.ctx, ecam(1, 0, 0x10), .word, 0xFFFF_FFFF);
    try testing.expectEqual(@as(u64, 0xFFFF_F000), one.vtable.read(one.ctx, ecam(1, 0, 0x10), .word));

    one.vtable.write(one.ctx, ecam(1, 0, 0x30), .word, 0xFFFF_FFFF);
    try testing.expectEqual(@as(u64, 0xFFFC_0001), one.vtable.read(one.ctx, ecam(1, 0, 0x30), .word));

    // A region the card does not have stays absent however hard firmware asks.
    one.vtable.write(one.ctx, ecam(1, 0, 0x14), .word, 0xFFFF_FFFF);
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, ecam(1, 0, 0x14), .word));
}

test "firmware places a region where it chose to" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(glacier));
    var one = host.device(0);

    one.vtable.write(one.ctx, ecam(1, 0, 0x10), .word, 0x4000_0000);
    try testing.expectEqual(@as(u64, 0x4000_0000), one.vtable.read(one.ctx, ecam(1, 0, 0x10), .word));

    // The low bits belong to the region's kind and stay clear whatever is written over them.
    one.vtable.write(one.ctx, ecam(1, 0, 0x10), .word, 0x4000_0FFF);
    try testing.expectEqual(@as(u64, 0x4000_0000), one.vtable.read(one.ctx, ecam(1, 0, 0x10), .word));
}

test "the command word keeps only the bits a guest may set" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(glacier));
    var one = host.device(0);

    one.vtable.write(one.ctx, ecam(1, 0, 0x04), .word, 0xFFFF_FFFF);
    const back = one.vtable.read(one.ctx, ecam(1, 0, 0x04), .half);
    try testing.expectEqual(@as(u64, 0x0406), back);
    // Status sits in the top half of the same word and no write reaches it.
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, ecam(1, 0, 0x06), .half));
}

test "two functions cannot claim one address" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(glacier));
    try testing.expectEqual(false, host.add(glacier));

    var moved = glacier;
    moved.at = .{ .device = 2 };
    try testing.expectEqual(true, host.add(moved));
}

test "a bus this bridge does not have answers nothing" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(glacier));
    var one = host.device(0);

    // The window is one bus wide, so anything above it names no function.
    const second_bus = ecam(1, 0, 0x00) + (1 << 20);
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), one.vtable.read(one.ctx, second_bus, .word));
    try testing.expectEqual(@as(u64, 1), host.unclaimed);
}

/// A card with a wide aperture beside its register block, which is the shape a frame buffer wants:
/// a small register region, then a large prefetchable one firmware may put above four gigabytes.
const wide_card: Function = .{
    .at = .{ .device = 1 },
    .vendor = 0x10ee,
    .device = 0x7203,
    .class = 0x03,
    .subclass = 0x80,
    .regions = .{
        .{ .size = 0x1000 },
        .{},
        .{ .size = 0x20_0000, .wide = true, .prefetchable = true },
        .{},
        .{},
        .{},
    },
};

test "a wide region says so and claims the register after it" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(wide_card));
    var one = host.device(0);

    // Type bits ten in binary for sixty four, and the prefetchable bit above them. Firmware reads
    // these to learn it has to write two halves and may place them high.
    one.vtable.write(one.ctx, ecam(1, 0, 0x18), .word, 0xFFFF_FFFF);
    try testing.expectEqual(@as(u64, 0xFFE0_000C), one.vtable.read(one.ctx, ecam(1, 0, 0x18), .word));

    // The register after it is the high half, so it sizes as the top of the same region rather
    // than reading as a region of its own.
    one.vtable.write(one.ctx, ecam(1, 0, 0x1c), .word, 0xFFFF_FFFF);
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), one.vtable.read(one.ctx, ecam(1, 0, 0x1c), .word));
}

test "firmware places a wide region above four gigabytes" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(wide_card));
    var one = host.device(0);

    // Thirty two gigabytes up, which no thirty two bit register could name.
    one.vtable.write(one.ctx, ecam(1, 0, 0x18), .word, 0x0000_0000);
    one.vtable.write(one.ctx, ecam(1, 0, 0x1c), .word, 0x0000_0008);
    try testing.expectEqual(@as(?u64, 0x8_0000_0000), host.baseOf(0, 2));

    // The narrow region beside it is still read with one register.
    one.vtable.write(one.ctx, ecam(1, 0, 0x10), .word, 0x4000_0000);
    try testing.expectEqual(@as(?u64, 0x4000_0000), host.baseOf(0, 0));
}

test "a region that cannot fit its registers is refused" {
    var host: PciHost = .{};

    // A wide region in the last register has nowhere to put its high half.
    var last = wide_card;
    last.regions = @splat(.{});
    last.regions[5] = .{ .size = 0x1000, .wide = true };
    try testing.expectEqual(false, host.add(last));

    // A region in the register a wide one already took would be read as part of an address.
    var overlapping = wide_card;
    overlapping.regions[3] = .{ .size = 0x1000 };
    try testing.expectEqual(false, host.add(overlapping));

    // A size that is not a power of two cannot be described by the sizing protocol at all.
    var odd = wide_card;
    odd.regions[0] = .{ .size = 0x1800 };
    try testing.expectEqual(false, host.add(odd));

    // And a narrow region cannot be larger than the register that holds it.
    var too_big = wide_card;
    too_big.regions[0] = .{ .size = 0x1_0000_0000 };
    try testing.expectEqual(false, host.add(too_big));
}

test "a function with no capabilities says so, and a guest walks no list" {
    var host: PciHost = .{};
    var quiet = wide_card;
    quiet.at = .{ .device = 1 };
    try testing.expectEqual(true, host.add(quiet));

    var one = host.device(0);

    // A driver reads the status bit before the pointer, so a capability the status word hides is
    // one nothing finds, and a pointer leading nowhere is what says there is nothing to walk.
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, ecam(1, 0, 0x06), .half));
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, ecam(1, 0, 0x34), .byte));
}

test "each capability points at the next one that is there" {
    var host: PciHost = .{};

    // Message signalled interrupts alone. The chain starts where that capability sits rather than
    // where the first one would, because a pointer to a capability the function does not report
    // is a chain a driver walks into and reads an identifier out of thin air.
    var alone = wide_card;
    alone.at = .{ .device = 1 };
    alone.capabilities = .{ .msi = true };
    try testing.expectEqual(true, host.add(alone));

    // And the chain the card answers: power management, then messages, then pci express.
    var whole = wide_card;
    whole.at = .{ .device = 2 };
    whole.capabilities = .{ .power_management = true, .msi = true, .express = .{} };
    try testing.expectEqual(true, host.add(whole));

    var one = host.device(0);

    try testing.expectEqual(@as(u64, capability_list), one.vtable.read(one.ctx, ecam(1, 0, 0x06), .half));
    try testing.expectEqual(msi_cap_at, one.vtable.read(one.ctx, ecam(1, 0, 0x34), .byte));
    try testing.expectEqual(@as(u64, 0x05), one.vtable.read(one.ctx, ecam(1, 0, msi_cap_at), .byte));
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, ecam(1, 0, msi_cap_at + 1), .byte));

    try testing.expectEqual(pm_cap_at, one.vtable.read(one.ctx, ecam(2, 0, 0x34), .byte));
    try testing.expectEqual(@as(u64, 0x01), one.vtable.read(one.ctx, ecam(2, 0, pm_cap_at), .byte));
    try testing.expectEqual(msi_cap_at, one.vtable.read(one.ctx, ecam(2, 0, pm_cap_at + 1), .byte));
    try testing.expectEqual(@as(u64, 0x05), one.vtable.read(one.ctx, ecam(2, 0, msi_cap_at), .byte));
    try testing.expectEqual(express_cap_at, one.vtable.read(one.ctx, ecam(2, 0, msi_cap_at + 1), .byte));
    try testing.expectEqual(@as(u64, 0x10), one.vtable.read(one.ctx, ecam(2, 0, express_cap_at), .byte));
    try testing.expectEqual(@as(u64, 0), one.vtable.read(one.ctx, ecam(2, 0, express_cap_at + 1), .byte));
}

test "a guest enables messages and says where one would go" {
    var host: PciHost = .{};
    var card = wide_card;
    card.at = .{ .device = 2 };
    card.capabilities = .{ .power_management = true, .msi = true, .express = .{} };
    try testing.expectEqual(true, host.add(card));

    var one = host.device(0);

    // The enable, beside the bit the hardware holds set to say it can take a sixty four bit
    // message address. A guest cannot clear that one. Nothing here ever sends a message, which is
    // what the card does today: a capability it advertises and does not honour.
    one.vtable.write(one.ctx, ecam(2, 0, msi_cap_at), .word, 0x0001_0000);
    try testing.expectEqual(@as(u64, 0x0081), one.vtable.read(one.ctx, ecam(2, 0, msi_cap_at + 2), .half));
    one.vtable.write(one.ctx, ecam(2, 0, msi_cap_at), .word, 0);
    try testing.expectEqual(@as(u64, 0x0080), one.vtable.read(one.ctx, ecam(2, 0, msi_cap_at + 2), .half));

    // Where a message would go, in two halves because the address is sixty four bits wide. The
    // low two bits are not part of it.
    one.vtable.write(one.ctx, ecam(2, 0, msi_cap_at + 4), .word, 0x0800_1003);
    one.vtable.write(one.ctx, ecam(2, 0, msi_cap_at + 8), .word, 0x0000_0001);
    one.vtable.write(one.ctx, ecam(2, 0, msi_cap_at + 12), .word, 0x1234);
    try testing.expectEqual(@as(u64, 0x0800_1000), one.vtable.read(one.ctx, ecam(2, 0, msi_cap_at + 4), .word));
    try testing.expectEqual(@as(u64, 1), one.vtable.read(one.ctx, ecam(2, 0, msi_cap_at + 8), .word));
    try testing.expectEqual(@as(u64, 0x1234), one.vtable.read(one.ctx, ecam(2, 0, msi_cap_at + 12), .half));
}

test "the express capability carries the payload size a link negotiated" {
    var host: PciHost = .{};
    var card = wide_card;
    card.at = .{ .device = 2 };
    // Two hundred and fifty six bytes supported, one lane at five gigatransfers a second, and the
    // L0s low power state.
    card.capabilities = .{ .express = .{ .max_payload = 1, .speed = 2, .width = 1, .aspm = 1 } };
    try testing.expectEqual(true, host.add(card));

    var one = host.device(0);

    // What the function can take is the hardware's to say, and so is what its link can do.
    const capabilities = one.vtable.read(one.ctx, ecam(2, 0, express_cap_at + 4), .word);
    try testing.expectEqual(@as(u64, 1), capabilities & 7);

    // And what it cannot do is said by the bits that stay clear: five bit tags only, and no
    // function level reset, which are both absent on the hardware this answers for. A guest that
    // reads either as present asks for something nothing implements.
    try testing.expectEqual(@as(u64, 0), capabilities & (1 << 5));
    try testing.expectEqual(@as(u64, 0), capabilities & (1 << 28));
    const capable = one.vtable.read(one.ctx, ecam(2, 0, express_cap_at + 0x0c), .word);
    try testing.expectEqual(@as(u64, 2), capable & 0xf);
    try testing.expectEqual(@as(u64, 1), (capable >> 4) & 0x3f);
    try testing.expectEqual(@as(u64, 1), (capable >> 10) & 0x3);

    // What it will use is written by whoever enumerated it, and read back by an engine that sizes
    // its transfers from it. The reset value is the largest read request and the smallest payload,
    // so an engine that reads before anything negotiates still reads something sane.
    try testing.expectEqual(mrrs_default, one.vtable.read(one.ctx, ecam(2, 0, express_cap_at + 8), .half));
    one.vtable.write(one.ctx, ecam(2, 0, express_cap_at + 8), .half, 0x2020);
    try testing.expectEqual(@as(u64, 0x2020), one.vtable.read(one.ctx, ecam(2, 0, express_cap_at + 8), .half));

    // And the link is up at the width and speed the hardware reports, because a guest that reads a
    // link as down stops looking at the function.
    const link = one.vtable.read(one.ctx, ecam(2, 0, express_cap_at + 0x12), .half);
    try testing.expectEqual(@as(u64, 2), link & 0xf);
    try testing.expectEqual(@as(u64, 1), (link >> 4) & 0x3f);
    try testing.expectEqual(@as(u64, link_active), link & link_active);
}

/// A device that remembers the last access it was given, so a test can say which region the bridge
/// decoded and how far into it the address fell.
const Spy = struct {
    region: usize = 0,
    offset: u64 = 0,
    wrote: u64 = 0,
    reads: usize = 0,
    writes: usize = 0,

    fn regions(self: *Spy) Regions {
        return .{ .ctx = self, .vtable = &.{ .read = Spy.read, .write = Spy.write } };
    }

    fn read(ctx: *anyopaque, region: usize, offset: u64, _: Bus.Size) u64 {
        const self: *Spy = @ptrCast(@alignCast(ctx));
        self.region = region;
        self.offset = offset;
        self.reads += 1;
        return 0x48444d41;
    }

    fn write(ctx: *anyopaque, region: usize, offset: u64, _: Bus.Size, value: u64) void {
        const self: *Spy = @ptrCast(@alignCast(ctx));
        self.region = region;
        self.offset = offset;
        self.wrote = value;
        self.writes += 1;
    }
};

const window_base: u64 = 0x1000_0000;

test "a region answers nothing until the guest enables memory space" {
    var spy: Spy = .{};
    var host: PciHost = .{};
    var card = glacier;
    card.handler = spy.regions();
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));

    // Placed but not enabled. Firmware sizes regions with decode off, so a region that answered
    // here would reply from wherever it last sat.
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), memory.vtable.read(memory.ctx, 0, .word));
    try testing.expectEqual(@as(usize, 0), spy.reads);

    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);
    try testing.expectEqual(@as(u64, 0x48444d41), memory.vtable.read(memory.ctx, 0, .word));
    try testing.expectEqual(@as(usize, 1), spy.reads);
}

test "the bridge says which region an address fell in and how far into it" {
    var spy: Spy = .{};
    var host: PciHost = .{};
    var card = wide_card;
    card.handler = spy.regions();
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);

    // Region zero at the bottom of the window, region two a megabyte up.
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));
    config.vtable.write(config.ctx, ecam(1, 0, 0x18), .word, @intCast(window_base + 0x40_0000));
    config.vtable.write(config.ctx, ecam(1, 0, 0x1c), .word, 0);
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);

    _ = memory.vtable.read(memory.ctx, 0x24, .word);
    try testing.expectEqual(@as(usize, 0), spy.region);
    try testing.expectEqual(@as(u64, 0x24), spy.offset);

    _ = memory.vtable.read(memory.ctx, 0x40_0000 + 0x1000, .word);
    try testing.expectEqual(@as(usize, 2), spy.region);
    try testing.expectEqual(@as(u64, 0x1000), spy.offset);

    memory.vtable.write(memory.ctx, 0x08, .word, 0xdeadbeef);
    try testing.expectEqual(@as(usize, 0), spy.region);
    try testing.expectEqual(@as(u64, 0xdeadbeef), spy.wrote);
}

test "an address inside the window that no region covers reads all ones" {
    var spy: Spy = .{};
    var host: PciHost = .{};
    var card = glacier;
    card.handler = spy.regions();
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);

    // Past the end of the four kilobyte region, so nothing owns it.
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), memory.vtable.read(memory.ctx, 0x1_0000, .word));
    try testing.expectEqual(@as(usize, 0), spy.reads);
    try testing.expectEqual(@as(u64, 1), host.unclaimed);

    // And an access that would run off the end of a region is not half served.
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF_FFFF_FFFF), memory.vtable.read(memory.ctx, 0xFFC, .double));
}

test "the rom answers only when both enables are set, and its tail is zero" {
    const image = [_]u8{ 0x55, 0xaa, 0x40, 0x00 };
    var host: PciHost = .{};
    var card = glacier;
    card.rom = &image;
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);
    const rom_at: u64 = window_base + 0x80_0000;
    config.vtable.write(config.ctx, ecam(1, 0, 0x30), .word, @intCast(rom_at));
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);

    // Memory space is on but the rom's own enable is not, so firmware sees nothing yet.
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), memory.vtable.read(memory.ctx, 0x80_0000, .word));

    config.vtable.write(config.ctx, ecam(1, 0, 0x30), .word, @intCast(rom_at | rom_enable));
    // The signature a firmware looks for before it believes there is an image at all.
    try testing.expectEqual(@as(u64, 0xaa55), memory.vtable.read(memory.ctx, 0x80_0000, .half));

    // The region is as large as the card declared and the image is four bytes, so the rest reads as
    // zero rather than as whatever follows the image in host memory.
    try testing.expectEqual(@as(u64, 0), memory.vtable.read(memory.ctx, 0x80_0000 + 0x1000, .word));

    // A rom is read only, and a guest writing to one changes nothing.
    memory.vtable.write(memory.ctx, 0x80_0000, .half, 0);
    try testing.expectEqual(@as(u64, 0xaa55), memory.vtable.read(memory.ctx, 0x80_0000, .half));
}

test "a declared function with nobody to answer is counted rather than guessed at" {
    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(glacier));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);

    try testing.expectEqual(@as(u64, 0), memory.vtable.read(memory.ctx, 0, .word));
    try testing.expectEqual(@as(u64, 1), host.unanswered);
}

/// Where a machine puts the window a wide region may be placed in. Above four gigabytes, which is
/// the whole reason for having a second one.
const high_window_base: u64 = 0x80_0000_0000;

test "a machine with two windows decodes a region in either of them" {
    var spy: Spy = .{};
    var host: PciHost = .{};
    var card = wide_card;
    card.handler = spy.regions();
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var low: Window = .{ .host = &host, .at = window_base };
    var high: Window = .{ .host = &host, .at = high_window_base };
    var narrow = low.device(0x1000_0000);
    var wide = high.device(0x1_0000_0000);

    // The register block in the low window, the aperture in the high one. Firmware writes the
    // high half of a wide region to the register after it.
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));
    config.vtable.write(config.ctx, ecam(1, 0, 0x18), .word, @truncate(high_window_base));
    config.vtable.write(config.ctx, ecam(1, 0, 0x1c), .word, @intCast(high_window_base >> 32));
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);

    try testing.expectEqual(@as(u64, 0x48444d41), narrow.vtable.read(narrow.ctx, 0x20, .word));
    try testing.expectEqual(@as(usize, 0), spy.region);
    try testing.expectEqual(@as(u64, 0x20), spy.offset);

    // Two windows and one table of functions, so an access high up reaches the same card at the
    // offset inside its own region rather than at the offset inside the window.
    try testing.expectEqual(@as(u64, 0x48444d41), wide.vtable.read(wide.ctx, 0x1_0000, .word));
    try testing.expectEqual(@as(usize, 2), spy.region);
    try testing.expectEqual(@as(u64, 0x1_0000), spy.offset);

    // An address in the high window past the end of the aperture belongs to nothing.
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), wide.vtable.read(wide.ctx, 0x40_0000, .word));
    try testing.expectEqual(@as(u64, 1), host.unclaimed);
}

/// Keeps what the bridge reported, so a test can read the reason rather than a total.
const Keeper = struct {
    seen: [8]Stray = @splat(undefined),
    count: usize = 0,
    all: u64 = 0,

    fn watcher(self: *Keeper) Watcher {
        return .{ .ctx = self, .saw = Keeper.saw };
    }

    fn saw(ctx: *anyopaque, what: Event) void {
        const self: *Keeper = @ptrCast(@alignCast(ctx));
        switch (what) {
            .stray => |one| {
                self.all += 1;
                if (self.count == self.seen.len) return;
                self.seen[self.count] = one;
                self.count += 1;
            },
        }
    }
};

test "a card the guest switched off is counted apart from an address nothing owns" {
    var spy: Spy = .{};
    var host: PciHost = .{};
    var card = glacier;
    card.handler = spy.regions();
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);

    // Switched on, then off again, which is what firmware does to a card before it hands the
    // machine over. The address the guest was given still belongs to the card.
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x00);
    memory.vtable.write(memory.ctx, 0x10, .word, 0xffff_ffff);
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), memory.vtable.read(memory.ctx, 0x10, .word));

    // All ones from a card that is there and not listening reads the same as all ones from an
    // address nothing owns, so the two are counted apart.
    try testing.expectEqual(@as(u64, 2), host.refused);
    try testing.expectEqual(@as(u64, 0), host.unclaimed);
    try testing.expectEqual(@as(usize, 0), spy.reads);
    try testing.expectEqual(@as(usize, 0), spy.writes);
}

test "a stray access names the space it was in and why" {
    var keeper: Keeper = .{};
    var spy: Spy = .{};
    var host: PciHost = .{ .watching = keeper.watcher() };
    var card = glacier;
    card.handler = spy.regions();
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));

    // A slot with nothing in it, which is every enumeration there has ever been.
    _ = config.vtable.read(config.ctx, ecam(3, 0, 0x00), .word);
    // The card, placed and not switched on.
    memory.vtable.write(memory.ctx, 0x20, .word, 0xdeadbeef);
    // Switched on, and an address past the end of its one region.
    config.vtable.write(config.ctx, ecam(1, 0, 0x04), .half, 0x02);
    _ = memory.vtable.read(memory.ctx, 0x1_0000, .word);

    try testing.expectEqual(@as(usize, 3), keeper.count);

    try testing.expectEqual(Stray.Space.config, keeper.seen[0].space);
    try testing.expectEqual(Stray.Reason.nobody, keeper.seen[0].why);
    try testing.expectEqual(ecam(3, 0, 0x00), keeper.seen[0].at);

    try testing.expectEqual(Stray.Space.memory, keeper.seen[1].space);
    try testing.expectEqual(Stray.Reason.decoding_off, keeper.seen[1].why);
    try testing.expectEqual(window_base + 0x20, keeper.seen[1].at);
    try testing.expectEqual(true, keeper.seen[1].write);
    try testing.expectEqual(@as(u64, 0xdeadbeef), keeper.seen[1].value);

    try testing.expectEqual(Stray.Space.memory, keeper.seen[2].space);
    try testing.expectEqual(Stray.Reason.nobody, keeper.seen[2].why);
    try testing.expectEqual(window_base + 0x1_0000, keeper.seen[2].at);
    try testing.expectEqual(false, keeper.seen[2].write);
}

test "a guest painting into a card that is off is reported a few times and counted every time" {
    var keeper: Keeper = .{};
    var host: PciHost = .{ .watching = keeper.watcher() };
    const card = glacier;
    try testing.expectEqual(true, host.add(card));

    var config = host.device(0);
    var memory_window: Window = .{ .host = &host, .at = window_base };
    var memory = memory_window.device(0x1000_0000);
    config.vtable.write(config.ctx, ecam(1, 0, 0x10), .word, @intCast(window_base));

    // A frame buffer is painted a word at a time, and a trace of a million of them is a trace
    // nobody can read.
    for (0..1000) |each| memory.vtable.write(memory.ctx, @intCast(each * 4), .word, 0xffff_ffff);

    try testing.expectEqual(@as(u64, 1000), host.refused);
    try testing.expectEqual(@as(u64, max_told), keeper.all);
}
