//! Where a Delta SoC's devices sit, and what each board it runs on gives it in memory and clock.
//!
//! The numbers come from the generated device tree of the board, `delta_v1.dts`, which is what
//! the gateware and the firmware are both built from. Where this file and that one disagree, that
//! one is right.

const std = @import("std");
const testing = @import("mirage-testing");
const device = @import("mirage-device");

/// The system on a chip: its core and the devices around it. One SoC runs on more than one board.
pub const Soc = enum { delta_v1 };

/// The board the SoC sits on. It decides the memory and the clock, and not the device map.
pub const Board = enum { ulx3s, arty_s7 };

/// One device of a board: the name a caller writes after `--device`, where it answers, how wide
/// its window is, and the interrupt it sends. An interrupt of zero means it sends none.
pub const Entry = struct {
    name: []const u8,
    base: u64,
    len: u64,
    irq: u32 = 0,
};

/// `reg-shift` of the uart node: its registers sit four bytes apart.
pub const uart_shift = 2;

/// Sources the controller is built with.
pub const plic_sources = 5;

/// The interrupts the controller drives into the hart: the machine external interrupt and the
/// supervisor one, as the device tree numbers them.
pub const machine_external = 0xb;
pub const supervisor_external = 0x9;

/// The controller's contexts, in the order the device tree's `interrupts-extended` lists them.
/// A machine external interrupt cannot be delegated downwards, so a supervisor guest hears a
/// device only through the second one, and a machine that drove the first alone would reach an
/// operating system with no device interrupts at all.
pub const machine_context = 0;
pub const supervisor_context = 1;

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

/// The devices a SoC has, before a caller adds one or replaces one. Every board that carries the
/// SoC has these devices at these addresses.
pub fn devices(soc: Soc) []const Entry {
    return switch (soc) {
        .delta_v1 => &delta_v1,
    };
}

pub fn find(soc: Soc, name: []const u8) ?Entry {
    for (devices(soc)) |one| {
        if (std.mem.eql(u8, one.name, name)) return one;
    }
    return null;
}

/// The main memory the board has, at `ram_base`.
pub fn ramBytes(board: Board) u64 {
    return switch (board) {
        .ulx3s => 32 * 1024 * 1024,
        .arty_s7 => 256 * 1024 * 1024,
    };
}

/// Both the clock the hart counts at and the rate the time register advances at. The SoC's timer
/// counts core clock cycles, so this is the core clock of the board.
///
/// The numbers come from each board's generated device tree, `timebase-frequency` in
/// `ulx3s-delta-v1/33mhz/river.dts` and `arty-delta-v1/delta_v1.dts`. They move: River's goal is
/// 40 MHz on the ULX3S and 50 MHz on the Arty, so these are today's builds and not constants.
pub fn timebaseHz(board: Board) u64 {
    return switch (board) {
        .ulx3s => 33_333_333,
        .arty_s7 => 40_000_000,
    };
}

test "each board says how much memory it has" {
    // From the `reg` of the memory node in each board's device tree: 0x200_0000 and 0x1000_0000.
    try testing.expectEqual(@as(u64, 0x200_0000), ramBytes(.ulx3s));
    try testing.expectEqual(@as(u64, 0x1000_0000), ramBytes(.arty_s7));

    // The firmware's layout is fixed, so the smaller board is the one that finds a layout that
    // does not fit. A model with only the larger board could not show that.
    try std.testing.expect(ramBytes(.ulx3s) < ramBytes(.arty_s7));
}

test "each board has the clock of its own device tree" {
    // From `timebase-frequency` in each board's generated tree.
    try testing.expectEqual(@as(u64, 33_333_333), timebaseHz(.ulx3s));
    try testing.expectEqual(@as(u64, 40_000_000), timebaseHz(.arty_s7));
    // The 25 MHz of the first ULX3S build is the oscillator that feeds the PLL, not a timebase.
    try std.testing.expect(timebaseHz(.ulx3s) != 25_000_000);
    try std.testing.expect(timebaseHz(.ulx3s) != timebaseHz(.arty_s7));
}

test "no two device windows overlap" {
    const list = devices(.delta_v1);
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
    const flash = find(.delta_v1, "spi-nor").?;
    try testing.expectEqual(@as(u64, 0x2000_0000), flash.base);
    try testing.expectEqual(@as(u64, 16 * 1024 * 1024), flash.len);

    // The first stage runs from the flash window, so where it runs is the window plus its
    // partition offset and never an address written out on its own.
    try testing.expectEqual(@as(u64, 0x2030_0000), flash.base + fsbl_offset);
    try std.testing.expect(firmware_offset > fsbl_offset);
    try std.testing.expect(flash.base + firmware_offset < flash.base + flash.len);
}

test "the uart and the card reader are the two sources the firmware uses" {
    try testing.expectEqual(@as(u32, 1), find(.delta_v1, "uart-16550").?.irq);
    try testing.expectEqual(@as(u32, 2), find(.delta_v1, "sdhci").?.irq);
    // Every source the controller answers for has to be one it was built with.
    for (devices(.delta_v1)) |one| try std.testing.expect(one.irq <= plic_sources);
}

test "a name the board does not have is not found" {
    try std.testing.expect(find(.delta_v1, "virtio-net") == null);
}
