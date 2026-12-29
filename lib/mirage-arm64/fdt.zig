//! The device tree Mirage hands a guest.
//!
//! A guest on real hardware is given this by firmware. A guest here has no firmware,
//! so the VMM has to describe the machine it invented: how much memory there is, where
//! the serial port sits, how many CPUs there are, and how to turn them on.
//!
//! The addresses below are the ones an aarch64 Linux guest already expects from a
//! virtual machine, so a stock kernel needs no patching to find them.

const std = @import("std");
const testing = @import("mirage-testing");
const dtree = @import("dtree");

/// Where the GIC v3 lives. The distributor is fixed and each CPU gets a
/// redistributor of its own after it.
pub const gicd_base = 0x0800_0000;
pub const gicd_size = 0x1_0000;
pub const gicr_stride = 0x2_0000;
/// Where the interrupt translation service sits, and its two 64K frames.
pub const its_base = 0x0808_0000;
pub const its_size = 0x2_0000;

/// The redistributors sit above every other device rather than just above the distributor, which is
/// where a machine with a handful of CPUs would put them. One per CPU at this stride is a window that
/// grows with the guest, and below the serial port there was room for a hundred and twenty three of
/// them: the hundred and twenty fourth overlapped it, and a guest whose redistributor is also a serial
/// port does not boot and does not say why. Up here the only thing above is memory.
pub const gicr_base = 0x0d00_0000;

/// How many CPUs the redistributors have room for before they would reach whatever is next.
///
/// A limit that follows from the address map rather than one chosen here. What is next is pci
/// config space, and memory above it. It is in the thousands, so nothing will meet it, but a guest
/// that asked for more has to be told rather than left to die in a window that overlaps another.
pub fn cpusThatFit(ram_base: u64) u64 {
    const ceiling = @min(ram_base, ecam_base);
    if (ceiling <= gicr_base) return 0;
    return (ceiling - gicr_base) / gicr_stride;
}

/// Where a GICv2 sits instead. The distributor keeps the same address, and the CPU
/// interface takes the space the redistributors would have used.
pub const gicv2_cpu_base = 0x0801_0000;
pub const gicv2_distributor_size = 0x1000;
pub const gicv2_cpu_size = 0x2000;

/// The PL011 wants a clock, and the rate only has to be one both sides agree on.
const clock_phandle = 1;
const clock_hz = 24_000_000;

/// Every interrupt in the tree is resolved against the controller, and a node can
/// only be named by a phandle. Without this the timer finds no interrupt and gives
/// up, and the guest runs with no clock at all.
const gic_phandle = 2;
const its_phandle = 3;

/// The first cell of an `interrupts` entry. A PPI is private to one CPU, an SPI is
/// shared, and the timer is always a PPI.
const ppi = 1;
const spi = 0;

/// Where the virtio devices sit. Each one gets a window and a shared interrupt of its
/// own, one after the other, which is the layout an arm64 Linux guest already expects.
pub const virtio_base = 0x0a00_0000;
pub const virtio_size = 0x200;
pub const virtio_irq = 16;
pub const virtio_intid = 32 + virtio_irq;

/// The second slot, for the channel between the guest and whoever started it.
pub const vsock_base = virtio_base + virtio_size;
pub const vsock_irq = virtio_irq + 1;
pub const vsock_intid = 32 + vsock_irq;

/// The third slot, for the balloon that decides how much of its memory a guest may use.
pub const balloon_base = vsock_base + virtio_size;
pub const balloon_irq = vsock_irq + 1;
pub const balloon_intid = 32 + balloon_irq;

/// The fourth slot, for the network the guest reaches through a helper.
pub const net_base = balloon_base + virtio_size;
pub const net_irq = balloon_irq + 1;
pub const net_intid = 32 + net_irq;

/// The fifth slot, for a directory on the host that the guest mounts.
pub const fs_base = net_base + virtio_size;
pub const fs_irq = net_irq + 1;
pub const fs_intid = 32 + fs_irq;

/// Where the security chip sits. Not a virtio device: it has a register interface of its own, and it
/// needs no interrupt because a guest waits for its answer by reading the status.
pub const tpm_base = 0x0c00_0000;
pub const tpm_size = 0x5000;

/// Where the firmware configuration device sits, at the address a machine of this shape has always
/// put it. Firmware looks for it by name in this tree and gives up on the device if the window is
/// not two eight byte quantities.
pub const fw_cfg_base = 0x0902_0000;
pub const fw_cfg_size = 0x10;

/// Where pci config space sits, and how much of it one bus needs. An address inside the window
/// names a bus, a device, a function and a register, so one bus of thirty two devices with eight
/// functions each needs a megabyte. The bridge holds one bus.
pub const ecam_base = 0x3000_0000;
pub const ecam_size = 32 * 8 * 0x1000;

/// The window a narrow region is placed in. Below four gigabytes, because that is all a thirty two
/// bit base address register can name, and below memory because everything the VMM invents is.
pub const pci_memory_base = 0x3800_0000;
pub const pci_memory_size = 0x0800_0000;

/// The window a wide region may go in instead. Above memory, where there is room for an aperture
/// larger than the whole low window and nothing else to collide with.
pub const pci_memory64_base = 0x80_0000_0000;
pub const pci_memory64_size = 0x1_0000_0000;

/// Level triggered, active low, for every CPU. This is the encoding an arm64 Linux
/// guest expects for the architected timer.
const timer_flags = 0xf08;
pub const uart_irq = 1;

/// What the controller calls it. The first 32 are private to a CPU, so a shared
/// interrupt numbered 1 in the tree is 33 to the controller.
pub const uart_intid = 32 + uart_irq;

/// Which interrupt controller the machine has. KVM emulates a GICv3 in the kernel.
/// Apple lends the guest nothing, and a GICv3 cannot be built for it, so a guest
/// there is given the GICv2 this VMM writes. See `mirage-device/Gicv2.zig`.
pub const Interrupts = union(enum) {
    gic_v3,
    gic_v2: struct { cpu_base: u64 },
};

pub const Config = struct {
    ram_base: u64,
    ram_size: u64,
    cpus: u32,
    cmdline: []const u8,
    uart_base: u64,
    /// Where the initial filesystem was placed, if there is one. The kernel finds it
    /// through these two properties and nowhere else.
    initrd: ?Range = null,
    controller: Interrupts = .gic_v3,
    /// Entropy for the guest to start its random pool with. Without one a kernel
    /// waits, sometimes for a minute or more, before anything that needs randomness
    /// can run. It has to come from the host, and a guest that is given a
    /// predictable seed has predictable randomness.
    rng_seed: ?[]const u8 = null,
    /// Whether the machine has a block device. A tree that names one the VMM did not
    /// build sends the guest to read an address that answers nothing.
    block_device: bool = true,
    /// Whether the machine has a channel to whoever started the guest.
    vsock: bool = false,
    /// Whether the machine has a balloon, which is what lets the memory the guest may use
    /// change while it runs.
    balloon: bool = false,
    /// Whether the machine has a network device.
    net: bool = false,
    /// Whether the guest is told about a directory it may mount.
    share: bool = false,
    /// Whether the machine has a security chip.
    tpm: bool = false,
    /// Whether the machine has the firmware configuration device. A kernel needs nothing from it,
    /// and firmware does not boot without it.
    fw_cfg: bool = false,
    /// The flash banks, for a machine that starts firmware. Where firmware keeps its variables is
    /// read out of this and nowhere else, so a machine with no banks has nowhere to keep them.
    flash: ?Flash = null,
    /// Whether the machine has a pci host bridge. A tree that names one the VMM did not build
    /// sends firmware to enumerate a window that answers nothing.
    pci: bool = false,
    /// Whether the machine has an interrupt translation service, which is what takes the messages
    /// a pci function sends.
    its: bool = false,
    /// Where the list of measurements is, if the guest is given one. It has to be inside memory the
    /// guest knows about, because Linux reads it through the map of ordinary memory.
    log: ?Range = null,
};

pub const Range = struct {
    start: u64,
    end: u64,
};

/// The flash a machine like this one has: the firmware's own image, and the store its variables
/// live in. Firmware disregards whichever bank holds the image it is running and takes the next
/// one for its variables, so both have to be described and in this order.
pub const Flash = struct {
    code: Range,
    vars: Range,
};

/// Which CPU a hypervisor knows by this position.
///
/// A CPU is named by its affinity, not by the order it was created in, and the levels are packed one
/// byte apart. Only sixteen fit in the lowest level, because a GICv3 addresses that many directly when
/// one CPU sends another an interrupt, so the seventeenth CPU is the first in the next level. A guest
/// told the wrong number here asks for a CPU nothing has, and is refused.
pub fn affinity(index: u32) u32 {
    return (index & 0xf) |
        (((index >> 4) & 0xff) << 8) |
        (((index >> 12) & 0xff) << 16);
}

/// One virtio mmio window. Every device on this transport is described the same way,
/// so the only difference between two of them is where they sit and what they raise.
fn virtioNode(builder: anytype, name: []u8, at: u64, irq: u32) !void {
    try builder.beginNode(try std.fmt.bufPrint(name, "virtio_mmio@{x}", .{at}));
    try builder.propString("compatible", "virtio,mmio");
    try builder.propCells("reg", &cells(at, virtio_size));
    try builder.propCells("interrupts", &.{ spi, irq, 4 });
    try builder.endNode();
}

/// The pci host bridge, and the two windows it decodes.
///
/// `ranges` is what tells firmware which guest addresses it may place a region at. The first entry
/// is thirty two bit memory space, the second is sixty four bit prefetchable memory space above
/// four gigabytes, and both are mapped one to one: the address the guest writes into a base address
/// register is the address the bridge answers at.
///
/// There is no interrupt map. No function here has an interrupt line, so a guest given a map would
/// wait for an interrupt that never comes. A function that interrupts sends a message.
fn pciNode(builder: anytype, name: []u8, its: bool) !void {
    try builder.beginNode(try std.fmt.bufPrint(name, "pcie@{x}", .{ecam_base}));
    // What Linux's generic host bridge driver binds to. A guest told any other name does not
    // enumerate the bus at all.
    try builder.propString("compatible", "pci-host-ecam-generic");
    try builder.propString("device_type", "pci");
    // Three cells for a child address, because a pci address is a space code and then sixty four
    // bits of address.
    try builder.propU32("#address-cells", 3);
    try builder.propU32("#size-cells", 2);
    try builder.propU32("#interrupt-cells", 1);
    try builder.propCells("reg", &cells(ecam_base, ecam_size));
    try builder.propCells("bus-range", &.{ 0, 0 });
    try builder.propCells("ranges", &(windowRange(memory_space, pci_memory_base, pci_memory_size) ++
        windowRange(memory_space_64 | prefetchable, pci_memory64_base, pci_memory64_size)));
    // Every requester id maps to the same device id.
    if (its) try builder.propCells("msi-map", &.{ 0, its_phandle, 0, 0x1_0000 });
    try builder.endNode();
}

/// The space code of a `ranges` entry. Two for thirty two bit memory, three for sixty four bit, and
/// the bit above them says reads may be prefetched.
const memory_space: u32 = 0x02 << 24;
const memory_space_64: u32 = 0x03 << 24;
const prefetchable: u32 = 1 << 30;

/// One `ranges` entry: where the window is in pci space, where it is in guest memory, and how long
/// it is. The two addresses are the same because the bridge decodes what firmware wrote.
fn windowRange(flags: u32, at: u64, len: u64) [7]u32 {
    const high: u32 = @truncate(at >> 32);
    const low: u32 = @truncate(at);
    return .{ flags, high, low } ++ cells(at, len);
}

fn cells(address: u64, size: u64) [4]u32 {
    return .{
        @truncate(address >> 32),
        @truncate(address),
        @truncate(size >> 32),
        @truncate(size),
    };
}

/// The caller owns the blob.
pub fn build(gpa: std.mem.Allocator, config: Config) ![]u8 {
    var builder: dtree.Builder = .init(gpa);
    defer builder.deinit();

    var name: [64]u8 = undefined;

    // The list of measurements sits in ordinary memory, so the guest has to be told not to use it
    // for anything else. Without this the kernel is free to write over it before the chip driver
    // attaches and copies it.
    if (config.log) |where| try builder.reserve(where.start, where.end - where.start);

    try builder.beginNode("");
    try builder.propU32("#address-cells", 2);
    try builder.propU32("#size-cells", 2);
    try builder.propString("compatible", "linux,dummy-virt");
    try builder.propString("model", "mirage");
    try builder.propU32("interrupt-parent", gic_phandle);

    try builder.beginNode("chosen");
    try builder.propString("bootargs", config.cmdline);
    try builder.propString("stdout-path", try std.fmt.bufPrint(&name, "/pl011@{x}", .{config.uart_base}));
    if (config.initrd) |range| {
        try builder.propU64("linux,initrd-start", range.start);
        try builder.propU64("linux,initrd-end", range.end);
    }
    if (config.rng_seed) |seed| try builder.prop("rng-seed", seed);
    try builder.endNode();

    try builder.beginNode(try std.fmt.bufPrint(&name, "memory@{x}", .{config.ram_base}));
    try builder.propString("device_type", "memory");
    try builder.propCells("reg", &cells(config.ram_base, config.ram_size));
    try builder.endNode();

    try builder.beginNode("cpus");
    try builder.propU32("#address-cells", 1);
    try builder.propU32("#size-cells", 0);
    for (0..config.cpus) |index| {
        const id = affinity(@intCast(index));
        try builder.beginNode(try std.fmt.bufPrint(&name, "cpu@{x}", .{id}));
        try builder.propString("device_type", "cpu");
        try builder.propString("compatible", "arm,armv8");
        // The guest reads this and asks the hypervisor to start that CPU by this number, so it has to
        // be the number the hypervisor knows the CPU by and not the order it was made in. The two
        // agree up to sixteen and part company after.
        try builder.propU32("reg", id);
        // The guest brings its other CPUs up with PSCI, which KVM answers itself.
        try builder.propString("enable-method", "psci");
        try builder.endNode();
    }
    try builder.endNode();

    try builder.beginNode("psci");
    try builder.propString("compatible", "arm,psci-0.2");
    // `hvc`, because the call has to reach the hypervisor and not a secure monitor
    // that does not exist here.
    try builder.propString("method", "hvc");
    try builder.endNode();

    try builder.beginNode("timer");
    try builder.propString("compatible", "arm,armv8-timer");
    try builder.propCells("interrupts", &.{
        ppi, 13, timer_flags, // secure physical
        ppi, 14, timer_flags, // non secure physical
        ppi, 11, timer_flags, // virtual
        ppi, 10, timer_flags, // hypervisor
    });
    try builder.propEmpty("always-on");
    try builder.endNode();

    try builder.beginNode(try std.fmt.bufPrint(&name, "intc@{x}", .{gicd_base}));
    try builder.propU32("#interrupt-cells", 3);
    try builder.propU32("#address-cells", 2);
    try builder.propU32("#size-cells", 2);
    try builder.propEmpty("interrupt-controller");
    switch (config.controller) {
        // A distributor and one redistributor for each CPU, and the CPU interface
        // lives in system registers rather than in memory.
        .gic_v3 => {
            try builder.propString("compatible", "arm,gic-v3");
            // One redistributor per CPU, so the window grows with the guest. A window that ran into
            // memory would leave the guest with two things at one address, so a caller that asked for
            // more CPUs than fit is refused before this is built.
            std.debug.assert(config.cpus <= cpusThatFit(config.ram_base));
            try builder.propCells("reg", &(cells(gicd_base, gicd_size) ++
                cells(gicr_base, gicr_stride * @as(u64, config.cpus))));
        },
        // A distributor and a CPU interface, both in memory, which is what makes
        // this one possible to write in a VMM at all.
        .gic_v2 => |v2| {
            try builder.propString("compatible", "arm,cortex-a15-gic");
            try builder.propCells("reg", &(cells(gicd_base, gicv2_distributor_size) ++
                cells(v2.cpu_base, gicv2_cpu_size)));
        },
    }
    try builder.propU32("phandle", gic_phandle);
    if (config.its) {
        try builder.propEmpty("ranges");
        try builder.beginNode(try std.fmt.bufPrint(&name, "msi-controller@{x}", .{its_base}));
        try builder.propString("compatible", "arm,gic-v3-its");
        try builder.propEmpty("msi-controller");
        try builder.propU32("#msi-cells", 1);
        try builder.propCells("reg", &cells(its_base, its_size));
        try builder.propU32("phandle", its_phandle);
        try builder.endNode();
    }
    try builder.endNode();

    try builder.beginNode(try std.fmt.bufPrint(&name, "pl011@{x}", .{config.uart_base}));
    try builder.propString("compatible", "arm,pl011\x00arm,primecell");
    try builder.propCells("reg", &cells(config.uart_base, 0x1000));
    try builder.propCells("interrupts", &.{ spi, uart_irq, 4 });
    try builder.propCells("clocks", &.{ clock_phandle, clock_phandle });
    try builder.propString("clock-names", "uartclk\x00apb_pclk");
    try builder.endNode();

    if (config.block_device) try virtioNode(&builder, &name, virtio_base, virtio_irq);
    if (config.vsock) try virtioNode(&builder, &name, vsock_base, vsock_irq);
    if (config.balloon) try virtioNode(&builder, &name, balloon_base, balloon_irq);
    if (config.net) try virtioNode(&builder, &name, net_base, net_irq);
    if (config.share) try virtioNode(&builder, &name, fs_base, fs_irq);

    if (config.tpm) {
        try builder.beginNode(try std.fmt.bufPrint(&name, "tpm@{x}", .{tpm_base}));
        // What Linux's memory mapped driver binds to. A guest told any other name does not attach.
        try builder.propString("compatible", "tcg,tpm-tis-mmio");
        try builder.propCells("reg", &cells(tpm_base, tpm_size));
        // Where the list of measurements is, if there is one. Linux copies it from here when the
        // driver attaches and offers it to the guest, so the guest can fold the list for itself and
        // check the answer against the chip. Both are big endian whatever the guest is, which is what
        // the driver reads them as.
        if (config.log) |where| {
            try builder.propU64("linux,sml-base", where.start);
            try builder.propU32("linux,sml-size", @intCast(where.end - where.start));
        }
        try builder.endNode();
    }

    if (config.flash) |banks| {
        try builder.beginNode(try std.fmt.bufPrint(&name, "flash@{x}", .{banks.code.start}));
        // Both banks under one node, the image first. Firmware walks them in order, passes over
        // the one its own image sits in, and keeps its variables in the one after it.
        try builder.propString("compatible", "cfi-flash");
        try builder.propCells("reg", &(cells(banks.code.start, banks.code.end - banks.code.start) ++
            cells(banks.vars.start, banks.vars.end - banks.vars.start)));
        try builder.propU32("bank-width", 4);
        try builder.endNode();
    }

    if (config.fw_cfg) {
        try builder.beginNode(try std.fmt.bufPrint(&name, "fw-cfg@{x}", .{fw_cfg_base}));
        // What firmware matches on. It reads the window as the data register at the base and the
        // selector eight bytes after it, so the length here is the whole of both and no more.
        try builder.propString("compatible", "qemu,fw-cfg-mmio");
        try builder.propCells("reg", &cells(fw_cfg_base, fw_cfg_size));
        try builder.endNode();
    }

    if (config.pci) try pciNode(&builder, &name, config.its);

    try builder.beginNode("apb-pclk");
    try builder.propString("compatible", "fixed-clock");
    try builder.propU32("#clock-cells", 0);
    try builder.propU32("clock-frequency", clock_hz);
    try builder.propU32("phandle", clock_phandle);
    try builder.endNode();

    try builder.endNode();
    return builder.finish();
}

const sample: Config = .{
    .ram_base = 0x4000_0000,
    .ram_size = 0x0800_0000,
    .cpus = 2,
    .cmdline = "console=ttyAMA0 earlycon=pl011,0x9000000",
    .uart_base = 0x0900_0000,
};

fn read(gpa: std.mem.Allocator, blob: []const u8) !dtree.Reader {
    _ = gpa;
    return dtree.Reader.initBuffer(blob);
}

test "the tree gives the guest the memory it was configured with" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // Two address cells then two size cells, big endian, as the root declares.
    const reg = try tree.find(&.{ "", "memory@40000000", "reg" });
    try testing.expectEqual(@as(usize, 16), reg.len);
    try testing.expectEqual(sample.ram_base, std.mem.readInt(u64, reg[0..8], .big));
    try testing.expectEqual(sample.ram_size, std.mem.readInt(u64, reg[8..16], .big));
}

test "the command line reaches the guest through chosen" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const args = try tree.find(&.{ "", "chosen", "bootargs" });
    try testing.expectEqualSlices(u8, sample.cmdline, args[0 .. args.len - 1]);
}

test "the serial port is described at the address the bus puts it" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const reg = try tree.find(&.{ "", "pl011@9000000", "reg" });
    try testing.expectEqual(sample.uart_base, std.mem.readInt(u64, reg[0..8], .big));

    const compatible = try tree.find(&.{ "", "pl011@9000000", "compatible" });
    try std.testing.expect(std.mem.indexOf(u8, compatible, "arm,pl011") != null);
}

test "every configured cpu is described" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    try testing.expectEqual(@as(u32, 0), try tree.findAs(u32, &.{ "", "cpus", "cpu@0", "reg" }));
    try testing.expectEqual(@as(u32, 1), try tree.findAs(u32, &.{ "", "cpus", "cpu@1", "reg" }));
}

test "psci is described as hvc, which is the call kvm services" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const method = try tree.find(&.{ "", "psci", "method" });
    try testing.expectEqualSlices(u8, "hvc\x00", method);
}

test "the interrupt controller is a gic v3" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const compatible = try tree.find(&.{ "", "intc@8000000", "compatible" });
    try testing.expectEqualSlices(u8, "arm,gic-v3\x00", compatible);
}

test "the tree names an interrupt parent so the timer can find its interrupt" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // Without this the kernel reports "arch_timer: No interrupt available, giving up"
    // and runs with no clock. The parent has to be the controller that declares it.
    const parent = try tree.findAs(u32, &.{ "", "interrupt-parent" });
    const phandle = try tree.findAs(u32, &.{ "", "intc@8000000", "phandle" });
    try testing.expectEqual(parent, phandle);
}

test "the tree describes a virtio device where the bus puts it" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const compatible = try tree.find(&.{ "", "virtio_mmio@a000000", "compatible" });
    try testing.expectEqualSlices(u8, "virtio,mmio\x00", compatible);

    const reg = try tree.find(&.{ "", "virtio_mmio@a000000", "reg" });
    try testing.expectEqual(@as(u64, virtio_base), std.mem.readInt(u64, reg[0..8], .big));

    // A shared interrupt, so the first cell is zero and the second is the number the
    // controller adds 32 to.
    const interrupts = try tree.find(&.{ "", "virtio_mmio@a000000", "interrupts" });
    try testing.expectEqual(@as(u32, spi), std.mem.readInt(u32, interrupts[0..4], .big));
    try testing.expectEqual(@as(u32, virtio_irq), std.mem.readInt(u32, interrupts[4..8], .big));
}

test "an apple machine is described with a memory mapped interrupt controller" {
    const gpa = testing.allocator();
    var apple = sample;
    apple.controller = .{ .gic_v2 = .{ .cpu_base = gicv2_cpu_base } };

    const blob = try build(gpa, apple);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // A guest on Apple Silicon is told its CPU interface is zero in
    // ID_AA64PFR0_EL1, so it will not drive a GICv3 whatever the tree claims.
    const compatible = try tree.find(&.{ "", "intc@8000000", "compatible" });
    try testing.expectEqualSlices(u8, "arm,cortex-a15-gic\x00", compatible);

    // Two windows: the distributor, then the CPU interface the guest acknowledges
    // interrupts through.
    const reg = try tree.find(&.{ "", "intc@8000000", "reg" });
    try testing.expectEqual(@as(usize, 32), reg.len);
    try testing.expectEqual(@as(u64, gicd_base), std.mem.readInt(u64, reg[0..8], .big));
    try testing.expectEqual(@as(u64, gicv2_distributor_size), std.mem.readInt(u64, reg[8..16], .big));
    try testing.expectEqual(@as(u64, gicv2_cpu_base), std.mem.readInt(u64, reg[16..24], .big));
    try testing.expectEqual(@as(u64, gicv2_cpu_size), std.mem.readInt(u64, reg[24..32], .big));
}

test "the interrupt parent is named whichever controller the machine has" {
    const gpa = testing.allocator();
    var apple = sample;
    apple.controller = .{ .gic_v2 = .{ .cpu_base = gicv2_cpu_base } };

    const blob = try build(gpa, apple);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const parent = try tree.findAs(u32, &.{ "", "interrupt-parent" });
    const phandle = try tree.findAs(u32, &.{ "", "intc@8000000", "phandle" });
    try testing.expectEqual(parent, phandle);
}

test "a seed given to the guest is described where the kernel looks for it" {
    const gpa = testing.allocator();
    var seeded = sample;
    seeded.rng_seed = "0123456789abcdef";

    const blob = try build(gpa, seeded);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // Without this a kernel waits for entropy before anything needing randomness can
    // run, which on a quiet machine can be a minute or more.
    const found = try tree.find(&.{ "", "chosen", "rng-seed" });
    try testing.expectEqualSlices(u8, "0123456789abcdef", found);
}

test "a machine given no seed says nothing about one" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    try testing.expectError(error.NotFound, tree.find(&.{ "", "chosen", "rng-seed" }));
}

test "a machine with a channel names a second virtio window" {
    const gpa = testing.allocator();
    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 128 << 20,
        .cpus = 1,
        .cmdline = "console=ttyAMA0",
        .uart_base = 0x0900_0000,
        .vsock = true,
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // Two windows, and they do not overlap. A guest given one address for two devices
    // drives whichever it probed last.
    const block = try tree.find(&.{ "", "virtio_mmio@a000000", "reg" });
    const channel = try tree.find(&.{ "", "virtio_mmio@a000200", "reg" });
    try testing.expectEqual(@as(u64, virtio_base), std.mem.readInt(u64, block[0..8], .big));
    try testing.expectEqual(@as(u64, vsock_base), std.mem.readInt(u64, channel[0..8], .big));

    // And each one raises its own interrupt, or the guest cannot tell them apart.
    const lines = try tree.find(&.{ "", "virtio_mmio@a000200", "interrupts" });
    try testing.expectEqual(@as(u32, vsock_irq), std.mem.readInt(u32, lines[4..8], .big));
}

test "a machine with a network names a fourth virtio window" {
    const gpa = testing.allocator();
    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 128 << 20,
        .cpus = 1,
        .cmdline = "console=ttyAMA0",
        .uart_base = 0x0900_0000,
        .net = true,
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // The window the guest is told to look at, and the interrupt it is told to expect. A tree
    // that names neither leaves the driver with nothing to probe.
    const window = try tree.find(&.{ "", "virtio_mmio@a000600", "reg" });
    try testing.expectEqual(@as(u64, net_base), std.mem.readInt(u64, window[0..8], .big));

    const lines = try tree.find(&.{ "", "virtio_mmio@a000600", "interrupts" });
    try testing.expectEqual(@as(u32, net_irq), std.mem.readInt(u32, lines[4..8], .big));
}

test "a machine with a security chip names where it sits" {
    const gpa = testing.allocator();
    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 128 << 20,
        .cpus = 1,
        .cmdline = "console=ttyAMA0",
        .uart_base = 0x0900_0000,
        .tpm = true,
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // The name is what a driver binds to. A guest told anything else does not attach, and then it
    // has a chip it cannot reach.
    const name = try tree.find(&.{ "", "tpm@c000000", "compatible" });
    try testing.expectEqualSlices(u8, "tcg,tpm-tis-mmio\x00", name);

    const window = try tree.find(&.{ "", "tpm@c000000", "reg" });
    try testing.expectEqual(@as(u64, tpm_base), std.mem.readInt(u64, window[0..8], .big));
    try testing.expectEqual(@as(u64, tpm_size), std.mem.readInt(u64, window[8..16], .big));
}

test "a guest is told where the list of measurements is" {
    const gpa = testing.allocator();

    const where: Range = .{ .start = 0x4160_0000, .end = 0x4160_01b6 };
    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 128 << 20,
        .cpus = 1,
        .cmdline = "console=ttyAMA0",
        .uart_base = 0x0900_0000,
        .tpm = true,
        .log = where,
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // Linux reads both of these as big endian whatever the guest is, and one is eight bytes while the
    // other is four. A driver given them the wrong way round copies the wrong memory and offers the
    // guest a list of nothing.
    const base = try tree.find(&.{ "", "tpm@c000000", "linux,sml-base" });
    try testing.expectEqual(@as(usize, 8), base.len);
    try testing.expectEqual(where.start, std.mem.readInt(u64, base[0..8], .big));

    const length = try tree.find(&.{ "", "tpm@c000000", "linux,sml-size" });
    try testing.expectEqual(@as(usize, 4), length.len);
    try testing.expectEqual(@as(u32, @intCast(where.end - where.start)), std.mem.readInt(u32, length[0..4], .big));
}

test "a guest without a list is told about none" {
    const gpa = testing.allocator();

    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 128 << 20,
        .cpus = 1,
        .cmdline = "console=ttyAMA0",
        .uart_base = 0x0900_0000,
        .tpm = true,
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // A property that is there but empty sends the driver looking at address zero. Leaving it out is
    // what makes the driver fall back rather than read nothing and believe it.
    try testing.expectError(error.NotFound, tree.find(&.{ "", "tpm@c000000", "linux,sml-base" }));
    try testing.expectError(error.NotFound, tree.find(&.{ "", "tpm@c000000", "linux,sml-size" }));
}

test "a cpu is named by its affinity, which stops agreeing with its position at sixteen" {
    // The first sixteen are the same number either way, which is why a mistake here shows up only on
    // a guest with more than sixteen CPUs and looks like the seventeenth being broken.
    try testing.expectEqual(@as(u32, 0), affinity(0));
    try testing.expectEqual(@as(u32, 15), affinity(15));

    // The seventeenth starts the next level rather than continuing this one.
    try testing.expectEqual(@as(u32, 0x100), affinity(16));
    try testing.expectEqual(@as(u32, 0x101), affinity(17));
    try testing.expectEqual(@as(u32, 0x10f), affinity(31));
    try testing.expectEqual(@as(u32, 0x200), affinity(32));

    // And the level above that, which is where a guest with more CPUs than a byte holds goes.
    try testing.expectEqual(@as(u32, 0x1_0000), affinity(4096));

    // Every one is different from every other, which is the only property a guest relies on.
    var seen: [256]u32 = undefined;
    for (0..seen.len) |index| seen[index] = affinity(@intCast(index));
    for (seen, 0..) |value, index| {
        for (seen[index + 1 ..]) |other| try std.testing.expect(value != other);
    }
}

test "the tree names each cpu by the number the hypervisor knows it by" {
    const gpa = testing.allocator();

    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 128 << 20,
        .cpus = 20,
        .cmdline = "console=ttyAMA0",
        .uart_base = 0x0900_0000,
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // The seventeenth CPU. A tree that called it 16 would send the guest to ask for a CPU nothing has,
    // and the guest would report that one as having failed to boot.
    const reg = try tree.find(&.{ "", "cpus", "cpu@100", "reg" });
    try testing.expectEqual(@as(u32, 0x100), std.mem.readInt(u32, reg[0..4], .big));

    // And the redistributor window covers every CPU, one stride each.
    const window = try tree.find(&.{ "", "intc@8000000", "reg" });
    try testing.expectEqual(gicr_base, std.mem.readInt(u64, window[16..24], .big));
    try testing.expectEqual(@as(u64, gicr_stride * 20), std.mem.readInt(u64, window[24..32], .big));
}

test "the room for cpus follows from the address map" {
    // Thousands, so nothing meets it. What matters is that it is worked out rather than chosen, and
    // that it says none when there is nowhere to put them.
    try std.testing.expect(cpusThatFit(0x4000_0000) > 1000);
    try testing.expectEqual(@as(u64, 0), cpusThatFit(gicr_base));
    try testing.expectEqual(@as(u64, 0), cpusThatFit(0));
}

test "the redistributors stop below config space rather than at memory" {
    // Both are above the redistributors, so the room for them is whichever comes first. A tree
    // that counted up to memory would put the last redistributors inside config space.
    try testing.expectEqual((ecam_base - gicr_base) / gicr_stride, cpusThatFit(0x4000_0000));
    try std.testing.expect(cpusThatFit(0x4000_0000) < (0x4000_0000 - gicr_base) / gicr_stride);
}

const with_pci: Config = .{
    .ram_base = 0x4000_0000,
    .ram_size = 0x0800_0000,
    .cpus = 1,
    .cmdline = "console=ttyAMA0",
    .uart_base = 0x0900_0000,
    .pci = true,
};

test "no bridge is described unless the machine has one" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // Firmware enumerates whatever the tree names. A bridge named here with nothing behind it
    // sends it to read a window the bus does not carry.
    try testing.expectError(error.NotFound, tree.find(&.{ "", "pcie@30000000", "compatible" }));
}

test "a translation service is described and the bridge names it, only when asked" {
    const gpa = testing.allocator();
    var config = with_pci;
    config.its = true;
    const blob = try build(gpa, config);
    defer gpa.free(blob);
    const tree = try read(gpa, blob);
    defer tree.deinit();

    const service = &.{ "", "intc@8000000", "msi-controller@8080000", "compatible" };
    try testing.expectEqualSlices(u8, "arm,gic-v3-its\x00", try tree.find(service));
    _ = try tree.find(&.{ "", "pcie@30000000", "msi-map" });

    const plain = try build(gpa, with_pci);
    defer gpa.free(plain);
    const without = try read(gpa, plain);
    defer without.deinit();
    try testing.expectError(error.NotFound, without.find(service));
    try testing.expectError(error.NotFound, without.find(&.{ "", "pcie@30000000", "msi-map" }));
}

test "the bridge is described where the bus puts config space" {
    const gpa = testing.allocator();
    const blob = try build(gpa, with_pci);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const compatible = try tree.find(&.{ "", "pcie@30000000", "compatible" });
    try testing.expectEqualSlices(u8, "pci-host-ecam-generic\x00", compatible);

    const reg = try tree.find(&.{ "", "pcie@30000000", "reg" });
    try testing.expectEqual(@as(u64, ecam_base), std.mem.readInt(u64, reg[0..8], .big));
    try testing.expectEqual(@as(u64, ecam_size), std.mem.readInt(u64, reg[8..16], .big));

    // One bus, which is as many as the bridge holds. A wider range sends firmware to read config
    // space for buses behind a bridge that is not there.
    const buses = try tree.find(&.{ "", "pcie@30000000", "bus-range" });
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, buses[0..4], .big));
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, buses[4..8], .big));
}

test "the bridge decodes a window below four gigabytes and one above" {
    const gpa = testing.allocator();
    const blob = try build(gpa, with_pci);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // Seven cells each: a space code, two for the pci address, two for the guest address, two for
    // the length. Firmware places a region inside one of these and nowhere else.
    const ranges = try tree.find(&.{ "", "pcie@30000000", "ranges" });
    try testing.expectEqual(@as(usize, 2 * 7 * 4), ranges.len);

    const low = ranges[0..28];
    try testing.expectEqual(@as(u32, 0x0200_0000), std.mem.readInt(u32, low[0..4], .big));
    try testing.expectEqual(@as(u64, pci_memory_base), std.mem.readInt(u64, low[4..12], .big));
    try testing.expectEqual(@as(u64, pci_memory_base), std.mem.readInt(u64, low[12..20], .big));
    try testing.expectEqual(@as(u64, pci_memory_size), std.mem.readInt(u64, low[20..28], .big));

    // Sixty four bit memory space with the prefetchable bit set, which is what a frame buffer
    // wants and the only way to offer an aperture larger than the low window.
    const high = ranges[28..56];
    try testing.expectEqual(@as(u32, 0x4300_0000), std.mem.readInt(u32, high[0..4], .big));
    try testing.expectEqual(@as(u64, pci_memory64_base), std.mem.readInt(u64, high[4..12], .big));
    try testing.expectEqual(@as(u64, pci_memory64_base), std.mem.readInt(u64, high[12..20], .big));
    try testing.expectEqual(@as(u64, pci_memory64_size), std.mem.readInt(u64, high[20..28], .big));
}

test "the windows the tree names are the ones the bus is given" {
    // The tree says where firmware may place a region and the bus decodes what firmware wrote, so
    // a window named here and not carried there answers all ones at an address the guest was told
    // to use. Config space holds one bus, and the windows sit below memory and above it.
    try testing.expectEqual(@as(u64, 32 * 8 * 0x1000), ecam_size);
    try std.testing.expect(ecam_base + ecam_size <= pci_memory_base);
    try std.testing.expect(pci_memory_base + pci_memory_size <= 0x4000_0000);
    try std.testing.expect(pci_memory64_base > 0xFFFF_FFFF);
}

test "firmware is told where the configuration device is" {
    const gpa = testing.allocator();
    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 0x0800_0000,
        .cpus = 1,
        .cmdline = "",
        .uart_base = 0x0900_0000,
        .fw_cfg = true,
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // The name firmware matches on, and a window of exactly two eight byte quantities: it reads
    // the second as the length and looks for a third register beyond this one if it is larger.
    const compatible = try tree.find(&.{ "", "fw-cfg@9020000", "compatible" });
    try testing.expectEqualSlices(u8, "qemu,fw-cfg-mmio\x00", compatible);

    const reg = try tree.find(&.{ "", "fw-cfg@9020000", "reg" });
    try testing.expectEqual(@as(usize, 16), reg.len);
    try testing.expectEqual(@as(u64, fw_cfg_base), std.mem.readInt(u64, reg[0..8], .big));
    try testing.expectEqual(@as(u64, fw_cfg_size), std.mem.readInt(u64, reg[8..16], .big));
}

test "a guest that boots a kernel is told of no configuration device" {
    const gpa = testing.allocator();
    const blob = try build(gpa, sample);
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    // A kernel asks it nothing, and a tree that named a window the bus does not carry would send
    // whatever did ask to read all ones.
    try testing.expectError(error.NotFound, tree.find(&.{ "", "fw-cfg@9020000", "compatible" }));
}

test "firmware is told about both banks of flash, its image and its variables" {
    const gpa = testing.allocator();
    const blob = try build(gpa, .{
        .ram_base = 0x4000_0000,
        .ram_size = 0x0800_0000,
        .cpus = 1,
        .cmdline = "",
        .uart_base = 0x0900_0000,
        .flash = .{
            .code = .{ .start = 0, .end = 0x0400_0000 },
            .vars = .{ .start = 0x0400_0000, .end = 0x0800_0000 },
        },
    });
    defer gpa.free(blob);

    const tree = try read(gpa, blob);
    defer tree.deinit();

    const compatible = try tree.find(&.{ "", "flash@0", "compatible" });
    try testing.expectEqualSlices(u8, "cfi-flash\x00", compatible);

    // Two banks of four cells each, the image first. Firmware takes the second for its variables,
    // so a tree with one bank leaves it with nowhere to put them.
    const reg = try tree.find(&.{ "", "flash@0", "reg" });
    try testing.expectEqual(@as(usize, 32), reg.len);
    try testing.expectEqual(@as(u64, 0), std.mem.readInt(u64, reg[0..8], .big));
    try testing.expectEqual(@as(u64, 0x0400_0000), std.mem.readInt(u64, reg[8..16], .big));
    try testing.expectEqual(@as(u64, 0x0400_0000), std.mem.readInt(u64, reg[16..24], .big));
    try testing.expectEqual(@as(u64, 0x0400_0000), std.mem.readInt(u64, reg[24..32], .big));
}
