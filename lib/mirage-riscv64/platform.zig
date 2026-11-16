//! Where a Delta board's devices sit, and how much memory each build of it has.
//!
//! The numbers come from the generated device tree of the board, `delta_v1.dts`, which is what
//! the gateware and the firmware are both built from. Where this file and that one disagree, that
//! one is right.

const std = @import("std");
const testing = @import("mirage-testing");
const device = @import("mirage-device");

/// Which build of the board. The two differ in the memory the fabric gives them, and the firmware
/// has to fit either.
pub const Soc = enum {
    delta_v1_ulx3s,
    delta_v1_arty_s7,
};

/// One device of a board: the name a caller writes after `--device`, where it answers, how wide
/// its window is, and the interrupt it sends. An interrupt of zero means it sends none.
pub const Entry = struct {
    name: []const u8,
    base: u64,
    len: u64,
    irq: u32 = 0,
};

/// Both the clock the hart counts at and the rate the time register advances at.
pub const timebase_hz = 25_000_000;

/// Sources the controller is built with.
pub const plic_sources = 5;

/// The interrupts the controller drives into the hart: the machine external interrupt and the
/// supervisor one, as the device tree numbers them.
pub const machine_external = 0xb;
pub const supervisor_external = 0x9;

pub const ram_base = 0x8000_0000;

/// Where the first stage and the main firmware sit inside the flash, as the flash partitions give
/// them. An address is this plus the flash window and is never written out on its own.
pub const fsbl_offset = 0x30_0000;
pub const firmware_offset = 0x40_0000;

const delta_v1 = [_]Entry{
    .{ .name = "maskrom", .base = 0x1_0000, .len = 0x800 },
    .{ .name = "clint", .base = 0x200_0000, .len = device.Clint.len },
    .{ .name = "plic", .base = 0x400_0000, .len = device.Plic.len },
    .{ .name = "sram", .base = 0x800_0000, .len = 64 * 1024 },
    .{ .name = "uart-16550", .base = 0x1000_0000, .len = 0x1000, .irq = 1 },
    .{ .name = "sdhci", .base = 0x1000_1000, .len = 0x1000, .irq = 2 },
    .{ .name = "spi-nor", .base = 0x2000_0000, .len = 16 * 1024 * 1024 },
};

/// The devices a board has, before a caller adds one or replaces one. Both builds have the same
/// devices, so the list does not depend on which one it is, and taking the board anyway keeps a
/// caller from assuming that stays true.
pub fn devices(soc: Soc) []const Entry {
    _ = soc;
    return &delta_v1;
}

pub fn find(soc: Soc, name: []const u8) ?Entry {
    for (devices(soc)) |one| {
        if (std.mem.eql(u8, one.name, name)) return one;
    }
    return null;
}

pub fn ramBytes(soc: Soc) u64 {
    return switch (soc) {
        .delta_v1_ulx3s => 32 * 1024 * 1024,
        .delta_v1_arty_s7 => 256 * 1024 * 1024,
    };
}

test "each build of the board says how much memory it has" {
    try testing.expectEqual(@as(u64, 32 * 1024 * 1024), ramBytes(.delta_v1_ulx3s));
    try testing.expectEqual(@as(u64, 256 * 1024 * 1024), ramBytes(.delta_v1_arty_s7));

    // The firmware's layout is fixed, so the smaller build is the one that finds a layout that
    // does not fit. A model with only the larger build could not show that.
    try std.testing.expect(ramBytes(.delta_v1_ulx3s) < ramBytes(.delta_v1_arty_s7));
}

test "no two device windows overlap" {
    const list = devices(.delta_v1_ulx3s);
    for (list, 0..) |one, index| {
        // A window of no width sits apart from everything, so it would pass the test below while
        // answering for no address at all.
        try std.testing.expect(one.len > 0);

        // Each pair is compared once, by index, so an entry is never compared against itself and
        // two entries that share a name are still compared.
        for (list[index + 1 ..]) |other| {
            const apart = one.base + one.len <= other.base or other.base + other.len <= one.base;
            // Two devices answering one address is a map where an access reaches whichever
            // device the bus looked at first, which is a bug that moves when the list is reordered.
            try std.testing.expect(apart);
        }
    }
}

test "the firmware is where the flash partitions say it is" {
    const flash = find(.delta_v1_ulx3s, "spi-nor").?;
    try testing.expectEqual(@as(u64, 0x2000_0000), flash.base);
    try testing.expectEqual(@as(u64, 16 * 1024 * 1024), flash.len);

    // The first stage runs from the flash window, so where it runs is the window plus its
    // partition offset and never an address written out on its own.
    try testing.expectEqual(@as(u64, 0x2030_0000), flash.base + fsbl_offset);
    try std.testing.expect(firmware_offset > fsbl_offset);
    try std.testing.expect(flash.base + firmware_offset < flash.base + flash.len);
}

test "the uart and the card reader are the two sources the firmware uses" {
    try testing.expectEqual(@as(u32, 1), find(.delta_v1_ulx3s, "uart-16550").?.irq);
    try testing.expectEqual(@as(u32, 2), find(.delta_v1_ulx3s, "sdhci").?.irq);
    // Every source the controller answers for has to be one it was built with.
    for (devices(.delta_v1_ulx3s)) |one| try std.testing.expect(one.irq <= plic_sources);
}

test "a name the board does not have is not found" {
    try std.testing.expect(find(.delta_v1_ulx3s, "virtio-net") == null);
}
