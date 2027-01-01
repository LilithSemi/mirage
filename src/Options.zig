//! What a caller asks for when it runs a guest, and how those words are read.
//!
//! One file because there is more than one runner: this machine's hypervisor is not the same on
//! every system, and what a caller may ask for is the same on all of them.

const std = @import("std");
const device = @import("mirage-device");

pub const usage =
    \\mirage <command> [options]
    \\
    \\  probe                 report what this machine can do
    \\  run --kernel <path>   run a guest
    \\  pack <dir> <out>      build an initial filesystem from a directory
    \\  seal <dir> <out>      build a read only root with a hash tree over it
    \\
    \\run options:
    \\  --kernel <path>       the kernel image, required
    \\  --initrd <path>       an initial filesystem
    \\  --disk <path>         a disk for the guest, which keeps what the guest writes to it
    \\  --cmdline <string>    the kernel command line
    \\  --memory <megabytes>  guest memory, 512 by default
    \\  --exits <count>       give up after this many exits
    \\  --vsock <port>        listen on this port for the guest to connect
    \\  --seconds <count>     give up after this long
    \\  --tick <ms>           how often to take the cpu back, 10 by default, 0 for never
    \\  --cpus <count>        how many cpus the guest has, 1 by default
    \\  --memory-limit <mb>   let the memory grow to this, or `max` for the machine's
    \\  --nat yes             give the guest a network of this vmm's own, with no helper
    \\  --net <path>          reach the network through a helper listening here
    \\  --net-fd <number>     reach it through a descriptor already connected to one
    \\  --tap <name>          reach the network through this kernel interface
    \\  --tap-fd <number>     reach it through a descriptor already attached to one
    \\  --save <path>         write everything the guest holds when the run ends
    \\  --restore <path>      start from that instead of from a kernel
    \\  --manifest yes        list what was measured, in the order it was measured
    \\  --firmware <path>     start this instead of a kernel, from the bottom of memory
    \\  --firmware-at <addr>  where to place it, 0 by default
    \\  --firmware-room <mb>  how much room to give it, 64 by default
    \\  --firmware-vars <path> the store firmware keeps its variables in
    \\  --root-hash <hex>     the hash tree root of the root filesystem, measured by name
    \\  --tpm <path>          a socket a security chip is listening on
    \\  --pci yes             give the guest a pci host bridge
    \\  --device <spec>       add a device, as `name,setting=value`
    \\                        virtio-blk-pci, virtio-net-pci, virtio-vsock-pci,
    \\                        virtio-gpu-pci[,xres=<n>][,yres=<n>][,max_hostmem=<size>]
    \\                        virtio-balloon-pci, virtio-fs-pci put what --disk, --nat,
    \\                        --vsock, --memory-limit or --share gave on the bridge
    \\                        glacier-pci[,board=<name>][,romfile=<path>]
    \\                          [,window=<addr>][,windowsize=<size>][,wide][,dram=<size>]
    \\                          [,deaf-memory]
    \\                          [,res=<width>x<height>|none][,fb=<addr>][,pitch=<bytes>]
    \\                          [,format=xr24|ar24][,out=hdmi|dvi|rgb][,edid][,hotplug]
    \\                          [,clock=<hz>][,ddc=<addr>]
    \\                          [,pool=<addr>|none][,poolsize=<size>]
    \\                          [,core=<profile>|none][,core-at=<addr>][,perf=no]
    \\                          [,warps=<n>][,lanes=<n>][,width=<n>][,scratch=<bytes>]
    \\                          [,screendump=<dir>][,screendump-ms=<n>]
    \\                        boards: prototype, chenega-v1-ax7203, chenega-v1-kc705
    \\                        cores: gc1.n, gc1.mi, gc1.s, gc1.f, gc1.ma
    \\                        a size takes K, M or G, and an address takes 0x
    \\  --machine <name>      the machine to run, as `name,setting=value`
    \\                        river,dtb=<file>
    \\                        the board is what the device tree says it is. compile the
    \\                        tree River writes with dtc
    \\                        spi-nor takes image=, fsbl= and firmware=, and sdhci takes image=, the raw card
    \\                        rom=<file> is a raw mask ROM, and the hart starts there
    \\                        albion-rom=<elf>,albion-tree=<dtb>,albion-boot=<addr>,albion-window=<addr>
    \\                        put an Albion enclave beside the hart. An emulated one protects nothing
    \\                        --disk <path> fills the card reader too, the same as sdhci,image=<path>
    \\                        tt-bh-x280,dtb=<file>[,card=<n>][,arg=<n>]
    \\                        the guest runs on the four harts of a Tenstorrent Blackhole tile,
    \\                        with --firmware <file> as their machine mode firmware, loaded at
    \\                        --firmware-at or the start of memory. --disk, --nat and --share are
    \\                        virtio devices. card= picks the card, or else the first free one
    \\  --trace <path>        write what the devices did, one json line each
    \\  --stop-on <text>      stop once the guest has printed this
    \\  --share <name>=<dir>  offer that directory under that name, read only
    \\  --share <n>=<dir>:write  offer it and let the guest change what is in it
    \\  --session <path>      hold the guest up for whoever connects here
    \\  --sev yes             launch the guest under AMD SEV
    \\  --sev-es yes          launch under SEV-ES (implies --sev yes)
    \\  --sev-policy <n>      SEV launch policy, 0 by default
    \\
;

const Options = @This();

kernel: []const u8 = &.{},
initrd: ?[]const u8 = null,
disk: ?[]const u8 = null,
cmdline: []const u8 = "console=ttyAMA0 earlycon=pl011,0x9000000",
memory: u64 = 512,
/// Give up after this many exits. A guest that spins is a guest that never comes
/// back, and a tool that never returns has to be killed.
exits: u64 = 200_000_000,
/// A port to listen on for the guest, or nothing for a guest with no channel.
vsock: ?u32 = null,
/// Give up after this many seconds. An exit count says nothing about how long a guest
/// has been wedged for, and this does.
seconds: ?u64 = null,
/// How often to take the CPU back so the devices can be served. Zero leaves the guest
/// alone, which is right when nothing has to reach it while it waits.
tick_ms: u64 = 10,
/// How many CPUs the guest has. The first is started here and the guest brings up the rest
/// itself, each on a thread of its own.
cpus: u32 = 1,
/// The most memory the guest may come to use, in megabytes. Given only when the caller
/// wants a guest that grows, and a guest without it has what it started with and no
/// device to change that. `max` means as much as this machine has free.
limit: ?Limit = null,
/// Whether the guest is given a network of this VMM's own instead of a helper. A caller with no
/// helper to start, which is every caller on a Mac, gets its network this way.
nat: bool = false,
/// Where the helper that carries the guest's traffic is. Whoever starts a guest starts the
/// helper, so a descriptor that is already connected is the usual way in, and a path is for
/// a person at a shell.
net: ?Helper = null,
/// The kernel interface the guest's frames go out of. A guest whoever runs it has to reach at an
/// address needs this: a translator lets a guest open a connection and takes none.
tap: ?Interface = null,
/// Where to write everything the guest holds when the run ends.
save: ?[]const u8 = null,
/// Where to read it back from, instead of loading a kernel. The devices given have to be the
/// same ones the guest was stopped with, because a guest resumed with a device it did not have
/// is a guest reading a window that answers nothing.
restore: ?[]const u8 = null,
/// Whether to say what was measured, and not only what it came to. Whoever started the guest
/// records provenance, and it cannot record what it was not told.
show_manifest: bool = false,
/// Start firmware rather than a kernel. Firmware is placed where it was built to run, which for
/// the machines this resembles is the bottom of the address space, and it finds the device tree
/// at the start of memory.
firmware: ?[]const u8 = null,
/// Where the firmware is placed, and how much room it is given. Both belong to whoever built
/// it: a firmware that relocates itself, or probes its own flash, needs the window its own
/// machine would have rather than the size of its image.
firmware_at: u64 = 0,
firmware_room: u64 = 64 * 1024 * 1024,
/// The store firmware keeps its variables in, which is a second bank of flash above the image.
/// Firmware that is given none is told of one bank, passes over it as its own image, and has
/// nowhere to put a variable.
firmware_vars: ?[]const u8 = null,
/// The root of the hash tree over the root filesystem, as `seal` printed it. Measured under its
/// own name so a verifier need not find it inside the command line.
root_hash: ?[]const u8 = null,
/// A socket a program implementing the chip's commands is listening on. Whoever starts a guest
/// starts that program, the same way it starts the network helper.
tpm: ?[]const u8 = null,
/// Whether the guest is given a pci host bridge. On its own it enumerates an empty bus, which is
/// what says the window and the tree agree.
pci: bool = false,
/// The devices the caller asked for, in the order they asked.
devices: [max_devices]Device = @splat(.{}),
device_count: usize = 0,
/// The machine to run, where a caller named one. Nothing named means the hypervisor this host
/// has. The settings read the same way a device's do, so `river,dtb=estuary.dtb` parses here.
machine: Device = .{},
/// Where to write what the devices were asked to do. For a caller testing a driver rather than
/// running a guest: the counts a run prints say how much happened, and this says what.
trace: ?[]const u8 = null,
/// Something to watch the guest print, after which the run ends. A test that knows what a working
/// guest says waits for it to say that, rather than for a clock to run out.
stop_on: ?[]const u8 = null,
/// Directories on this machine the guest is offered, each under a name. The guest mounts one
/// filesystem and sees a name for each of them, which is what lets the set change while it runs.
shares: [max_shares]Share = @splat(.{}),
share_count: usize = 0,

/// Where to bind the socket that holds this guest up for somebody else. A guest started this
/// way stays until whoever connects says to stop, or until the guest stops itself, which is
/// what a caller that runs many calls in one guest needs.
session: ?[]const u8 = null,

/// Whether to launch the guest under AMD SEV. The C-bit is read from the host CPU.
sev: bool = false,
/// Whether to launch under SEV-ES. Setting this also sets sev.
sev_es: bool = false,
/// The SEV launch policy. Zero selects the default (no debug, no key sharing).
sev_policy: u32 = 0,

/// How many a caller may name at boot. A harness names its store, the place work happens, a cache, a
/// scratch area, somewhere to keep notes, and whatever a project binds, so the number is not small.
pub const max_shares = 16;

/// How many devices a caller may name. A board's own list is the floor: a machine whose devices
/// did not fit would be a machine this program cannot run.
pub const max_devices = 12;

/// A device the caller asked for, written the way a machine takes one: a name, and settings after
/// it. `glacier-pci,optrom=/path/to/rom`.
pub const Device = struct {
    name: []const u8 = &.{},
    /// Everything after the name, taken apart when a setting is asked for rather than here, so a
    /// device whose settings this program does not know still parses.
    settings: []const u8 = &.{},

    /// The expansion rom image, under either name it may be written: the one other virtual machine
    /// monitors take, and the one this started out with.
    pub fn romFile(self: Device) ?[]const u8 {
        return self.get("romfile") orelse self.get("optrom");
    }

    /// How long between pictures of the screen, in milliseconds. A second by default, which fills
    /// a directory slowly enough to look through and often enough to watch a console fill.
    pub fn screendumpMs(self: Device) !u64 {
        const said = self.get("screendump-ms") orelse return 1000;
        return std.fmt.parseInt(u64, said, 10);
    }

    /// The screen and memory settings of a `virtio-gpu-pci`, under the names QEMU uses.
    pub fn gpu(self: Device) !device.virtio.Gpu.Settings {
        const unless: device.virtio.Gpu.Settings = .{};
        const width = try device.Settings.numberOr(self.settings, "xres", unless.width);
        const height = try device.Settings.numberOr(self.settings, "yres", unless.height);
        const max_hostmem = try device.Settings.numberOr(self.settings, "max_hostmem", unless.max_hostmem);
        if (width == 0 or height == 0 or width > max_screen or height > max_screen) return error.BadNumber;
        return .{ .width = @intCast(width), .height = @intCast(height), .max_hostmem = max_hostmem };
    }

    const max_screen = 16384;

    /// What a setting says, or nothing where it was not given. The device library reads these,
    /// because a device is what knows which settings it has.
    pub fn get(self: Device, key: []const u8) ?[]const u8 {
        return device.Settings.get(self.settings, key);
    }

    /// The card these settings describe, for the device that takes a card. One place reads them,
    /// so what a runner builds and what this program refuses cannot differ.
    pub fn glacier(self: Device) device.Glacier.Build.Error!device.Glacier.Build {
        return device.Glacier.Build.parse(self.settings);
    }
};

/// The devices this machine knows how to make. A name that is not one of these is a device nobody
/// builds, and a guest started without it would be a guest missing what it was asked to have.
///
/// The names are the shape a caller coming from another virtual machine monitor expects: what the
/// device is, then the bus it is on. A virtio device behind the bridge would be `virtio-net-pci`
/// by the same rule.
pub const known_devices = [_][]const u8{"glacier-pci"} ++ virtio_devices;

/// The virtio devices that can sit on the bridge, in the order of `Virtio`.
const virtio_devices = [_][]const u8{
    "virtio-blk-pci",
    "virtio-net-pci",
    "virtio-vsock-pci",
    "virtio-balloon-pci",
    "virtio-fs-pci",
    "virtio-gpu-pci",
};

pub const Virtio = enum { blk, net, vsock, balloon, fs, gpu };

/// Whether the caller put this device on the bridge. One they did not name stays memory mapped.
pub fn onPci(self: *const Options, which: Virtio) bool {
    return self.asked(virtio_devices[@backingInt(which)]) != null;
}

pub fn anyOnPci(self: *const Options) bool {
    for (std.enums.values(Virtio)) |which| {
        if (self.onPci(which)) return true;
    }
    return false;
}

/// Whether the run gives this device something to be.
fn backed(self: *const Options, which: Virtio) bool {
    return switch (which) {
        .blk => self.disk != null,
        .net => self.nat or self.net != null or self.tap != null,
        .vsock => self.vsock != null,
        .balloon => self.limit != null,
        .fs => self.share_count > 0,
        // It shows nothing yet, so it needs nothing behind it.
        .gpu => true,
    };
}

/// The settings of a river machine that add the enclave. The last two are addresses.
pub const albion_settings = [_][]const u8{ "albion-rom", "albion-tree", "albion-boot", "albion-window" };

/// The machines this program runs. A name that is not one of these is a machine nobody builds.
pub const known_machines = [_][]const u8{ "river", "tt-bh-x280" };

/// The devices of a River board that take a file.
pub fn boardDevice(name: []const u8) bool {
    return std.mem.eql(u8, name, "spi-nor") or std.mem.eql(u8, name, "sdhci");
}

/// The device of this name the caller asked for, if they asked for one.
pub fn asked(self: *const Options, name: []const u8) ?Device {
    for (self.devices[0..self.device_count]) |each| {
        if (std.mem.eql(u8, each.name, name)) return each;
    }
    return null;
}

pub const Share = struct {
    name: []const u8 = &.{},
    at: []const u8 = &.{},
    /// Whether the guest may change what is in it. Off unless the caller said so: a share that is
    /// writable by accident is a guest changing what every later guest will read.
    writable: bool = false,
};

/// A real number of megabytes, or as much as the machine has.
pub const Limit = union(enum) { megabytes: usize, machine };

pub const Helper = union(enum) { path: []const u8, fd: std.posix.fd_t };

/// A kernel interface, by the name it has or by a descriptor somebody already attached to it.
pub const Interface = union(enum) { name: []const u8, fd: std.posix.fd_t };

/// Where `reading` ends up is the word of `args` that was being read, which is how a caller says what it
/// could not use.
pub fn parseAt(args: []const [:0]const u8, reading: *usize) !Options {
    var options: Options = .{};
    var gave_exits = false;
    reading.* = 0;
    while (reading.* < args.len) : (reading.* += 2) {
        if (reading.* + 1 >= args.len) return error.MissingValue;
        const name = args[reading.*];
        const value = args[reading.* + 1];

        if (std.mem.eql(u8, name, "--kernel")) {
            options.kernel = value;
        } else if (std.mem.eql(u8, name, "--initrd")) {
            options.initrd = value;
        } else if (std.mem.eql(u8, name, "--disk")) {
            options.disk = value;
        } else if (std.mem.eql(u8, name, "--cmdline")) {
            options.cmdline = value;
        } else if (std.mem.eql(u8, name, "--memory")) {
            options.memory = try std.fmt.parseInt(u64, value, 10);
        } else if (std.mem.eql(u8, name, "--exits")) {
            options.exits = try std.fmt.parseInt(u64, value, 10);
            gave_exits = true;
        } else if (std.mem.eql(u8, name, "--vsock")) {
            options.vsock = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, name, "--session")) {
            options.session = value;
        } else if (std.mem.eql(u8, name, "--share")) {
            // A name, a directory, and whether the guest may write to it. Said as `name=dir` or
            // `name=dir:write`, and given once per directory.
            if (options.share_count == max_shares) return error.TooManyShares;
            const split = std.mem.indexOfScalar(u8, value, '=') orelse return error.MissingValue;
            var at: []const u8 = value[split + 1 ..];
            var writable = false;
            if (std.mem.lastIndexOfScalar(u8, at, ':')) |mark| {
                if (std.mem.eql(u8, at[mark + 1 ..], "write")) {
                    writable = true;
                    at = at[0..mark];
                }
            }
            options.shares[options.share_count] = .{
                .name = value[0..split],
                .at = at,
                .writable = writable,
            };
            options.share_count += 1;
        } else if (std.mem.eql(u8, name, "--seconds")) {
            options.seconds = try std.fmt.parseInt(u64, value, 10);
        } else if (std.mem.eql(u8, name, "--tick")) {
            options.tick_ms = try std.fmt.parseInt(u64, value, 10);
        } else if (std.mem.eql(u8, name, "--tap")) {
            options.tap = .{ .name = value };
        } else if (std.mem.eql(u8, name, "--tap-fd")) {
            options.tap = .{ .fd = try std.fmt.parseInt(std.posix.fd_t, value, 10) };
        } else if (std.mem.eql(u8, name, "--nat")) {
            options.nat = std.mem.eql(u8, value, "yes");
        } else if (std.mem.eql(u8, name, "--cpus")) {
            options.cpus = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, name, "--tpm")) {
            options.tpm = value;
        } else if (std.mem.eql(u8, name, "--pci")) {
            options.pci = std.mem.eql(u8, value, "yes");
        } else if (std.mem.eql(u8, name, "--trace")) {
            options.trace = value;
        } else if (std.mem.eql(u8, name, "--stop-on")) {
            options.stop_on = value;
        } else if (std.mem.eql(u8, name, "--machine")) {
            const end = std.mem.indexOfScalar(u8, value, ',') orelse value.len;
            options.machine = .{
                .name = value[0..end],
                .settings = if (end == value.len) &.{} else value[end + 1 ..],
            };
            var known = false;
            for (known_machines) |each| {
                if (std.mem.eql(u8, options.machine.name, each)) known = true;
            }
            if (!known) return error.UnknownMachine;
        } else if (std.mem.eql(u8, name, "--device")) {
            if (options.device_count == max_devices) return error.TooManyDevices;
            const end = std.mem.indexOfScalar(u8, value, ',') orelse value.len;
            options.devices[options.device_count] = .{
                .name = value[0..end],
                .settings = if (end == value.len) &.{} else value[end + 1 ..],
            };
            options.device_count += 1;
            // A card needs a bridge to sit behind, so asking for one asks for the other. A board
            // device is on the system bus and asks for nothing.
            if (std.mem.endsWith(u8, value[0..end], "-pci")) options.pci = true;
        } else if (std.mem.eql(u8, name, "--root-hash")) {
            options.root_hash = value;
        } else if (std.mem.eql(u8, name, "--firmware-at")) {
            options.firmware_at = try std.fmt.parseInt(u64, value, 0);
        } else if (std.mem.eql(u8, name, "--firmware-room")) {
            options.firmware_room = try std.fmt.parseInt(u64, value, 0) * 1024 * 1024;
        } else if (std.mem.eql(u8, name, "--firmware-vars")) {
            options.firmware_vars = value;
        } else if (std.mem.eql(u8, name, "--firmware")) {
            options.firmware = value;
        } else if (std.mem.eql(u8, name, "--manifest")) {
            options.show_manifest = std.mem.eql(u8, value, "yes");
        } else if (std.mem.eql(u8, name, "--save")) {
            options.save = value;
        } else if (std.mem.eql(u8, name, "--restore")) {
            options.restore = value;
        } else if (std.mem.eql(u8, name, "--sev-es")) {
            const on = std.mem.eql(u8, value, "yes");
            options.sev_es = on;
            if (on) options.sev = true;
        } else if (std.mem.eql(u8, name, "--sev")) {
            options.sev = std.mem.eql(u8, value, "yes");
        } else if (std.mem.eql(u8, name, "--sev-policy")) {
            options.sev_policy = try std.fmt.parseInt(u32, value, 0);
        } else if (std.mem.eql(u8, name, "--net")) {
            options.net = .{ .path = value };
        } else if (std.mem.eql(u8, name, "--net-fd")) {
            options.net = .{ .fd = try std.fmt.parseInt(std.posix.fd_t, value, 10) };
        } else if (std.mem.eql(u8, name, "--memory-limit")) {
            options.limit = if (std.mem.eql(u8, value, "max"))
                .machine
            else
                .{ .megabytes = try std.fmt.parseInt(usize, value, 10) };
        } else {
            return error.UnknownOption;
        }
    }

    // A guest held up for somebody else runs for as long as they are there, which is hours and
    // not a number of exits anybody would write down. An exit ceiling is for a guest nobody is
    // watching, so a session raises it unless the caller asked for one of its own.
    if (options.session != null and !gave_exits) options.exits = std.math.maxInt(u64);
    return options;
}

pub fn parse(args: []const [:0]const u8) !Options {
    var reading: usize = 0;
    return parseAt(args, &reading);
}

/// The options, or nothing after saying what was wrong with them and what the options are. The
/// message names the word that was refused, so the caller does not have to guess which one it was.
pub fn parseOrSay(args: []const [:0]const u8, out: *std.Io.Writer) !?Options {
    var reading: usize = 0;
    return parseAt(args, &reading) catch |err| {
        const word = if (reading < args.len) args[reading] else "";
        const value = if (reading + 1 < args.len) args[reading + 1] else "";
        switch (err) {
            error.UnknownOption => try out.print("there is no option called {s}\n\n", .{word}),
            error.MissingValue => try out.print("{s} needs a value after it\n\n", .{word}),
            error.UnknownMachine => {
                try out.print("there is no machine called {s}, and this program runs:\n", .{machineName(value)});
                for (known_machines) |each| try out.print("  {s}\n", .{each});
                try out.writeAll("\n");
            },
            error.TooManyShares => try out.print("{s} was given more than {d} times\n\n", .{ word, max_shares }),
            error.TooManyDevices => try out.print("{s} was given more than {d} times\n\n", .{ word, max_devices }),
            error.InvalidCharacter, error.Overflow => try out.print("{s} takes a number, and {s} is not one\n\n", .{ word, value }),
        }
        try out.writeAll(usage);
        return null;
    };
}

fn machineName(value: []const u8) []const u8 {
    return value[0 .. std.mem.indexOfScalar(u8, value, ',') orelse value.len];
}

/// Whether what the caller asked for cannot be done, said in words. True means it was said and
/// nothing should be started.
///
/// Here rather than in a runner because the rules are the same wherever a guest runs, and a rule
/// written twice is a rule that will be enforced once.
pub fn complain(self: Options, out: *std.Io.Writer, cpu_room: u64) !bool {
    // A named machine brings its own program in a flash, so it has no kernel to ask for.
    if (self.kernel.len == 0 and self.restore == null and self.firmware == null and self.machine.name.len == 0) {
        try out.writeAll("a kernel is required\n\n");
        try out.writeAll(usage);
        return true;
    }
    if (self.cpus == 0) {
        try out.writeAll("a guest has at least one cpu\n");
        return true;
    }
    // A session reaches by name: the guest asks for one, whoever holds the session decides and hands
    // back a connection already made. A network of the guest's own is a second way out that answers
    // to nobody, and a guest with both has a door that is watched and a door that is not.
    if (self.session != null and (self.nat or self.net != null or self.tap != null)) {
        try out.writeAll("a guest held up for somebody else reaches by name, so it gets no network of its own\n");
        return true;
    }
    // One device, so one way out. Two of these given together is a caller who means one of them and
    // would otherwise find out which by watching where the traffic went.
    if (@as(u8, @intFromBool(self.nat)) + @intFromBool(self.net != null) + @intFromBool(self.tap != null) > 1) {
        try out.writeAll("a guest has one network: a helper, a tap, or one of this vmm's own\n");
        return true;
    }
    // Each CPU gets a piece of the interrupt controller of its own, and they have to fit below the
    // guest's memory. This is in the thousands, so it is here to be told rather than to be met.
    for (self.shares[0..self.share_count]) |shared| {
        if (shared.name.len == 0 or shared.at.len == 0) {
            try out.writeAll("a share is a name and a directory, written as name=directory\n");
            return true;
        }
        // Opened by whole path on this side: a guest is started from wherever the caller happened to
        // be, and a relative path would mean somewhere else by the time it is read.
        if (shared.at[0] != '/') {
            try out.writeAll("a shared directory is named by its whole path\n");
            return true;
        }
    }
    if (self.stop_on) |text| {
        if (text.len == 0 or text.len > device.max_watch) {
            try out.print("what a guest is waited on to print is between 1 and {d} characters\n", .{
                device.max_watch,
            });
            return true;
        }
    }

    if (std.mem.eql(u8, self.machine.name, "river")) {
        if (self.machine.get("soc") != null or self.machine.get("board") != null) {
            try out.writeAll("river takes dtb=<file> and no soc or board\n");
            return true;
        }
        if (self.machine.get("dtb") == null) {
            try out.writeAll("river needs a device tree: --machine river,dtb=<file>\n");
            return true;
        }
        var given: usize = 0;
        for (albion_settings) |key| {
            if (self.machine.get(key) != null) given += 1;
        }
        if (given != 0 and given != albion_settings.len) {
            try out.writeAll("albion needs all of albion-rom=, albion-tree=, albion-boot= and albion-window=\n");
            return true;
        }
        for (albion_settings[2..]) |key| {
            const text = self.machine.get(key) orelse continue;
            _ = std.fmt.parseInt(u64, text, 0) catch {
                try out.print("{s}= is an address\n", .{key});
                return true;
            };
        }
        // On this machine the card is the disk, so both options name the same file. Two different
        // files is a caller who means one of them.
        if (self.disk) |disk| if (self.asked("sdhci")) |reader| if (reader.get("image")) |image| {
            if (!std.mem.eql(u8, disk, image)) {
                try out.print("--disk {s} and --device sdhci,image={s} both fill the card reader, and they name different files\n", .{ disk, image });
                return true;
            }
        };
    }

    if (std.mem.eql(u8, self.machine.name, "tt-bh-x280")) {
        if (self.machine.get("dtb") == null) {
            try out.writeAll("tt-bh-x280 needs a device tree: --machine tt-bh-x280,dtb=<file>\n");
            return true;
        }
        if (self.firmware == null) {
            try out.writeAll("tt-bh-x280 needs the firmware of its harts: --firmware <file>\n");
            return true;
        }
        if (self.machine.get("card")) |text| _ = std.fmt.parseInt(u8, text, 10) catch {
            try out.writeAll("card= is the number of the card\n");
            return true;
        };
        if (self.machine.get("arg")) |text| _ = std.fmt.parseInt(u64, text, 0) catch {
            try out.writeAll("arg= is a number\n");
            return true;
        };
        if (self.net != null or self.tap != null) {
            try out.writeAll("tt-bh-x280 has the built in network only: --nat\n");
            return true;
        }
    }

    for (self.devices[0..self.device_count]) |each| {
        var known = false;
        for (known_devices) |name| {
            if (std.mem.eql(u8, each.name, name)) known = true;
        }
        if (boardDevice(each.name)) known = true;
        if (!known) {
            try out.print("there is no device called {s}, and this machine makes:\n", .{each.name});
            for (known_devices) |name| try out.print("  {s}\n", .{name});
            return true;
        }
        if (boardDevice(each.name) and !std.mem.eql(u8, self.machine.name, "river")) {
            try out.print(
                "{s} is a device of a river board, and this run has no board. add --machine river\n",
                .{each.name},
            );
            return true;
        }
        // A card is described by numbers the caller gives, and one nobody could build is the
        // caller being wrong. Said here, before the guest starts, rather than asserted at launch.
        if (std.mem.eql(u8, each.name, "virtio-gpu-pci")) {
            _ = each.gpu() catch {
                try out.writeAll("virtio-gpu-pci: xres, yres and max_hostmem are numbers, and a screen is up to 16384 wide and high\n");
                return true;
            };
        }
        if (std.mem.eql(u8, each.name, "glacier-pci")) {
            _ = each.glacier() catch |what| {
                try out.print("glacier-pci: {s}\n", .{device.Glacier.Build.trouble(what)});
                return true;
            };
        }
    }
    for (std.enums.values(Virtio)) |which| {
        if (!self.onPci(which)) continue;
        if (self.machine.name.len > 0) {
            try out.print("{s} goes on the bridge of a hypervisor guest\n", .{virtio_devices[@backingInt(which)]});
            return true;
        }
        if (!self.backed(which)) {
            try out.print("{s} has nothing behind it, which takes {s}\n", .{
                virtio_devices[@backingInt(which)],
                switch (which) {
                    .blk => "--disk",
                    .net => "--nat, --net or --tap",
                    .vsock => "--vsock",
                    .balloon => "--memory-limit",
                    .fs => "--share",
                    .gpu => unreachable,
                },
            });
            return true;
        }
    }
    if (self.cpus > cpu_room) {
        try out.print("the machine this describes has room for {d} cpus\n", .{cpu_room});
        return true;
    }
    return false;
}

test "a device is a name and the settings after it" {
    const options = try parse(&.{ "--device", "glacier-pci,romfile=/tmp/glacier.rom" });

    const card = options.asked("glacier-pci").?;
    try std.testing.expectEqualSlices(u8, "glacier-pci", card.name);
    try std.testing.expectEqualSlices(u8, "/tmp/glacier.rom", card.romFile().?);

    // A setting nobody gave is nothing, rather than an empty value that reads as a path.
    try std.testing.expectEqual(@as(?[]const u8, null), card.get("window"));

    // And a card needs a bridge, so asking for one asks for the other.
    try std.testing.expect(options.pci);
}

test "a virtio device on the bridge asks for the bridge and needs a backend" {
    var said: [2048]u8 = undefined;
    var out = std.Io.Writer.fixed(&said);

    const options = try parse(&.{ "--kernel", "k", "--device", "virtio-blk-pci", "--disk", "d" });
    try std.testing.expect(options.pci);
    try std.testing.expect(options.onPci(.blk));
    try std.testing.expect(!options.onPci(.net));
    try std.testing.expect(!try options.complain(&out, 64));

    const bare = try parse(&.{ "--kernel", "k", "--device", "virtio-net-pci" });
    try std.testing.expect(try bare.complain(&out, 64));
}

test "a gpu takes the settings qemu names, and refuses a screen with no width" {
    var said: [2048]u8 = undefined;
    var out = std.Io.Writer.fixed(&said);

    const plain = try parse(&.{ "--kernel", "k", "--device", "virtio-gpu-pci" });
    try std.testing.expect(plain.onPci(.gpu));
    try std.testing.expectEqual(@as(u32, 1024), (try plain.asked("virtio-gpu-pci").?.gpu()).width);

    const sized = try parse(&.{ "--kernel", "k", "--device", "virtio-gpu-pci,xres=800,yres=600,max_hostmem=64M" });
    const settings = try sized.asked("virtio-gpu-pci").?.gpu();
    try std.testing.expectEqual(@as(u32, 600), settings.height);
    try std.testing.expectEqual(@as(u64, 64 << 20), settings.max_hostmem);
    try std.testing.expect(!try sized.complain(&out, 64));

    const flat = try parse(&.{ "--kernel", "k", "--device", "virtio-gpu-pci,xres=0" });
    try std.testing.expect(try flat.complain(&out, 64));
}

test "a device with no settings is still a device" {
    const options = try parse(&.{ "--device", "glacier-pci" });

    const card = options.asked("glacier-pci").?;
    try std.testing.expectEqualSlices(u8, "glacier-pci", card.name);
    try std.testing.expectEqual(@as(?[]const u8, null), card.romFile());
    try std.testing.expectEqual(@as(?Device, null), options.asked("something-else"));
}

test "the rom is taken under the name other machines use for it, or the older one" {
    const theirs = try parse(&.{ "--device", "glacier-pci,romfile=/tmp/a.rom" });
    try std.testing.expectEqualSlices(u8, "/tmp/a.rom", theirs.asked("glacier-pci").?.romFile().?);

    const ours = try parse(&.{ "--device", "glacier-pci,optrom=/tmp/b.rom" });
    try std.testing.expectEqualSlices(u8, "/tmp/b.rom", ours.asked("glacier-pci").?.romFile().?);
}

test "a setting written on its own is one that is simply on" {
    const options = try parse(&.{ "--device", "glacier-pci,romfile=/tmp/a.rom,quiet" });

    const card = options.asked("glacier-pci").?;
    try std.testing.expectEqualSlices(u8, "yes", card.get("quiet").?);
    try std.testing.expectEqualSlices(u8, "/tmp/a.rom", card.romFile().?);
}

test "a device nobody builds is refused by name" {
    var room: [256]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);

    const options = try parse(&.{ "--kernel", "/tmp/Image", "--device", "nvme" });
    try std.testing.expect(try options.complain(&said, 64));
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "no device called nvme") != null);
}

test "a card is written as settings, and the shape they describe is the one it gets" {
    const options = try parse(&.{
        "--device",
        "glacier-pci,board=chenega-v1-ax7203,res=800x600,core=gc1.s,romfile=/tmp/a.rom",
    });

    const card = options.asked("glacier-pci").?;
    const shape = try card.glacier();
    try std.testing.expectEqual(@as(u64, 32 * 1024 * 1024), shape.window.len);
    try std.testing.expectEqual(@as(u32, 800), shape.display.?.width);
    try std.testing.expectEqual(@as(u8, 8), shape.core.?.lanes);
    // The rom is read where the card is made, so it stays a path here.
    try std.testing.expectEqualSlices(u8, "/tmp/a.rom", card.romFile().?);

    // And a card with nothing said about it is the one this runner has always made.
    const plain = try parse(&.{ "--device", "glacier-pci" });
    try std.testing.expectEqual(device.Glacier.Build.prototype, try plain.asked("glacier-pci").?.glacier());
}

test "a card nobody could build is refused by what is wrong with it" {
    var room: [256]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);

    const options = try parse(&.{
        "--kernel", "/tmp/Image",
        "--device", "glacier-pci,res=1024x768,windowsize=1M",
    });
    try std.testing.expect(try options.complain(&said, 64));
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "every row of the frame buffer") != null);
}

test "a river machine is named with its device tree" {
    const options = try parse(&.{ "--machine", "river,dtb=/a.dtb" });
    try std.testing.expectEqualStrings("river", options.machine.name);
    try std.testing.expectEqualStrings("/a.dtb", options.machine.get("dtb").?);
}

test "a river machine with no tree, or with a soc or a board, is refused" {
    var room: [512]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    const bare = try parse(&.{ "--machine", "river" });
    try std.testing.expect(try bare.complain(&said, 1));
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "needs a device tree") != null);

    var more: std.Io.Writer = .fixed(&room);
    const old = try parse(&.{ "--machine", "river,board=ulx3s" });
    try std.testing.expect(try old.complain(&more, 1));
    try std.testing.expect(std.mem.indexOf(u8, more.buffered(), "no soc or board") != null);
}

test "a river enclave takes all four of its settings, with addresses that are numbers" {
    var room: [512]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    const all = try parse(&.{ "--machine", "river,dtb=/t,albion-rom=/r,albion-tree=/a,albion-boot=0x60000000,albion-window=0x60010000" });
    try std.testing.expect(!try all.complain(&said, 1));

    const some = try parse(&.{ "--machine", "river,dtb=/t,albion-rom=/r" });
    try std.testing.expect(try some.complain(&said, 1));
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "albion-window=") != null);

    var more: std.Io.Writer = .fixed(&room);
    const words = try parse(&.{ "--machine", "river,dtb=/t,albion-rom=/r,albion-tree=/a,albion-boot=here,albion-window=0x60010000" });
    try std.testing.expect(try words.complain(&more, 1));
    try std.testing.expect(std.mem.indexOf(u8, more.buffered(), "is an address") != null);
}

test "a tile machine needs a tree and firmware, and takes a card by number" {
    var room: [512]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    const bare = try parse(&.{ "--machine", "tt-bh-x280", "--firmware", "/f.img" });
    try std.testing.expect(try bare.complain(&said, 4));
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "needs a device tree") != null);

    var more: std.Io.Writer = .fixed(&room);
    const idle = try parse(&.{ "--machine", "tt-bh-x280,dtb=/a.dtb" });
    try std.testing.expect(try idle.complain(&more, 4));
    try std.testing.expect(std.mem.indexOf(u8, more.buffered(), "--firmware") != null);

    var last: std.Io.Writer = .fixed(&room);
    const picked = try parse(&.{ "--machine", "tt-bh-x280,dtb=/a.dtb,card=2", "--firmware", "/f.img" });
    try std.testing.expect(!try picked.complain(&last, 4));
    try std.testing.expectEqualStrings("2", picked.machine.get("card").?);
}

test "an option nobody has is named in what the caller is told" {
    var room: [8192]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    try std.testing.expect(try parseOrSay(&.{ "--machine", "river", "--drive", "/card" }, &said) == null);
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "there is no option called --drive") != null);
    // The usage follows, so the caller sees the spelling that exists.
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "--disk <path>") != null);
}

test "a value that is not a number is named with its option" {
    var room: [8192]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    try std.testing.expect(try parseOrSay(&.{ "--cpus", "many" }, &said) == null);
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "--cpus takes a number, and many is not one") != null);
}

test "a machine nobody builds is named, and so are the ones there are" {
    var room: [8192]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    try std.testing.expect(try parseOrSay(&.{ "--machine", "nautilus,soc=x" }, &said) == null);
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "soc=x") == null);
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "no machine called nautilus, and") != null);
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "  river") != null);
}

test "good arguments are taken and nothing is said" {
    var room: [64]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    const options = (try parseOrSay(&.{ "--machine", "river" }, &said)).?;
    try std.testing.expectEqualStrings("river", options.machine.name);
    try std.testing.expectEqual(@as(usize, 0), said.buffered().len);
}

test "the disk and the card reader's image are one card" {
    var room: [512]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);

    const alone = try parse(&.{ "--machine", "river,dtb=/t", "--disk", "/a.raw" });
    try std.testing.expect(!try alone.complain(&said, 1));
    try std.testing.expectEqualStrings("/a.raw", alone.disk.?);

    // The same file twice is a caller saying one thing twice.
    const same = try parse(&.{ "--machine", "river,dtb=/t", "--disk", "/a.raw", "--device", "sdhci,image=/a.raw" });
    try std.testing.expect(!try same.complain(&said, 1));

    const differ = try parse(&.{ "--machine", "river,dtb=/t", "--disk", "/a.raw", "--device", "sdhci,image=/b.raw" });
    try std.testing.expect(try differ.complain(&said, 1));
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "name different files") != null);
}

test "a machine nobody builds is refused" {
    try std.testing.expectError(error.UnknownMachine, parse(&.{ "--machine", "nautilus" }));
}

test "a river device asked for without the river machine is refused" {
    const options = try parse(&.{ "--kernel", "/k", "--device", "sdhci" });
    var room: [512]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    // A guest on a hypervisor has no use for a board's interrupt controller, and a run that
    // quietly dropped it would be a run missing what it was asked to have.
    try std.testing.expect(try options.complain(&said, 64));
    try std.testing.expect(std.mem.indexOf(u8, said.buffered(), "add --machine river") != null);
}

test "a board device with its board is taken" {
    const options = try parse(&.{ "--kernel", "/k", "--machine", "river,dtb=/t", "--device", "sdhci" });
    var room: [512]u8 = undefined;
    var said: std.Io.Writer = .fixed(&room);
    // The refusal above has to be about the missing board and nothing else. A check that turned
    // every board device away would pass that test and fail this one.
    try std.testing.expect(!try options.complain(&said, 64));
}

test "a device that is not on the bridge does not ask for one" {
    const options = try parse(&.{ "--machine", "river", "--device", "sdhci" });
    // Only a name ending in the bridge asks for the bridge. A board device asking for one would
    // give a River guest a pci host it has no driver for.
    try std.testing.expect(!options.pci);
}

test "a named machine needs no kernel and a hypervisor guest still does" {
    var room: [64]u8 = undefined;
    var discard: std.Io.Writer.Discarding = .init(&room);
    const said = &discard.writer;
    const named = try parse(&.{ "--machine", "river,dtb=/t" });
    try std.testing.expect(!try named.complain(said, 1));

    const bare = try parse(&.{});
    try std.testing.expect(try bare.complain(said, 1));
}
