//! The Glacier card as a pci endpoint: the Harbor engine behind the first region, the table a
//! driver reads the rest of the card out of, and the fabric memory the engine moves words to and
//! from.
//!
//! Nothing here raises an interrupt. A driver starts a transfer and reads the status until done is
//! set, which is what both the kernel module and the firmware driver do, so the engine finishes
//! inside the write that starts it and busy is never seen set.
//!
//! The register and table layouts come from the card's own headers rather than from anything
//! chosen here, so a driver written against the hardware reads the same words from this.

const std = @import("std");
const Bus = @import("Bus.zig");
const PciHost = @import("PciHost.zig");
const Settings = @import("Settings.zig");
const GuestMemory = @import("mirage-memory").GuestMemory;
const testing = @import("mirage-testing");

const Glacier = @This();

/// One compute core, which a host loads a program into and launches. A build may carry several,
/// and the table says where each window went.
pub const Core = @import("glacier/Core.zig");

/// What the card reports in config space. Read off the generated hardware for
/// `chenega_v1_ax7203`, so these are facts and not intent.
pub const vendor: u16 = 0x10ee;
pub const model: u16 = 0x7203;
pub const class: u8 = 0x03;
pub const subclass: u8 = 0x80;

/// The register block is one page, and the device table sits in the same page above the engine.
pub const registers_size = 0x1000;

/// How large the expansion rom is on the real card.
pub const rom_size = 0x4_0000;

/// Which region holds the window onto the fabric. The card's own choice: the kernel module
/// defines it as two, so a driver looks there and nowhere else.
pub const window_region = 2;

/// The prototype aperture: this much fabric from this address.
///
/// Not a shipping number. The kernel module wants that window for an allocator rather than for one
/// frame buffer, so the real aperture is larger and may want sixty four bits. Nothing in the model
/// or the bridge assumes a size, which is why these two are here and not inside either.
pub const prototype_window_at = 0x8000_0000;
pub const prototype_window_size = 0x20_0000;

/// The prototype mode, and where the block that reports it sits. Every board puts the two blocks
/// at the same low addresses, so the prototype names the same ones rather than placing its own.
pub const prototype_display_at = display_block_at;

/// Where the block that reports allocatable memory sits, and the pool it
/// reports: the fabric above the prototype frame buffer, which needs 0x12c000 of the window. A
/// driver builds its allocator over this, so a pool that overlapped the frame buffer would hand
/// out memory something else is already painting.
pub const prototype_pool_at = memory_block_at;
pub const prototype_pool: Pool = .{
    .at = prototype_window_at + 0x14_0000,
    .len = prototype_window_size - 0x14_0000,
};

/// The card has only what the window shows, because this build carries no dram behind it.
pub const prototype_fabric_size = prototype_window_size;

/// Where a core window sits. Every board puts it here, and the card keeps nothing in the fabric
/// behind it, so a window this far from the rest needs no memory to answer with.
pub const core_window_at = 0x1001_0000;

/// Where the fabric serves its own copy of the device table. Every generated tree puts it here,
/// and a reader that cannot reach the copy the link holds has only this address.
pub const fabric_table_at = 0x1000_1000;

/// The display registers and the memory registers, as the generator places them: low peripherals
/// beside the table rather than blocks above the window.
pub const display_block_at = 0x1000_3000;
pub const memory_block_at = 0x1000_5000;

/// What the engine answers at the first word. A driver that reads anything else has found a
/// different card.
pub const id: u32 = 0x48444d41;

/// What the hard block in this build reports, from its generated parameters rather than from the
/// module's name: the largest payload the function can take, and a link of one lane.
///
/// The speed is worth more than a constant, so a board carries its own rather than the card. One
/// lane at the first generation carries about two hundred megabytes a second after encoding,
/// which is where the AX7203's memory already sits, so the link and the memory run out together
/// on that board. The KC705 trains at the second generation through a GTX, and a model that
/// reported the first for it would report half the budget that card has.
const max_payload: u3 = 1;
pub const gen1: u4 = 1;
pub const gen2: u4 = 2;
const link_width: u6 = 1;
/// The low power state the link supports, which is L0s and not L1.
const link_aspm: u2 = 1;

/// The engine's registers, as byte offsets into the first region. Harbor decodes them by word
/// index; a driver uses byte offsets, and these are those.
const reg = struct {
    const id = 0x00;
    const caps = 0x04;
    const control = 0x08;
    const status = 0x0c;
    const irq_cause = 0x10;
    const irq_mask = 0x14;
    /// Completions that match no read in flight. Nothing here can make one.
    const stale = 0x18;
    /// Option rom reads in the low half, and the completions they were answered with in the high
    /// half.
    const rom_status = 0x1c;
    const ring_low = 0x20;
    const ring_high = 0x24;
    /// The log of the slot count rather than the count.
    const ring_log2 = 0x28;
    /// The slot a driver has read up to, and the slot the engine writes next.
    const ring_head = 0x2c;
    const ring_tail = 0x30;
    const debug = 0x34;
    const reset_counts = 0x38;
    const phy_status = 0x3c;
    /// The words of one descriptor, and the write that commits it.
    const push = 0x80;
    const push_commit = 0x9c;
};

/// A descriptor, by word of the push registers. The local address has a high word in the registers
/// and none in this fabric, so a high word that is not zero is a range the card cannot reach
/// rather than a word to pass over.
const push_words = 7;
const desc = struct {
    const host_low = 0;
    const host_high = 1;
    const local_low = 2;
    const local_high = 3;
    const length = 4;
    const flags = 5;
    const cookie = 6;
};

/// What a descriptor asks for: the direction, and a message when its record lands. Nothing here
/// sends a message, so the second is taken and never acted on.
const flag_to_host: u32 = 1 << 0;
const flag_irq: u32 = 1 << 1;

const control_enable: u32 = 1 << 0;
/// Asks the engine to reset itself. The hardware clears the bit when the reset finishes, and a
/// reset here finishes inside the write, so a driver polling for it reads it clear at once.
const control_engine_reset: u32 = 1 << 1;
/// Takes descriptors from a ring in host memory instead of the push registers. This build has no
/// ring fetcher, so the bit cannot be set and the status says the queue is the source.
const control_ring_source: u32 = 1 << 2;

const status_busy: u32 = 1 << 0;
const status_halted: u32 = 1 << 1;
/// A commit arrived with the queue full, and that descriptor is lost.
const status_overflow: u32 = 1 << 2;
const status_ring_source: u32 = 1 << 3;
const status_state_shift = 4;
const status_code_shift = 8;
const status_free_shift = 16;

/// The states a driver can read out of the status, of the eleven the engine has. The rest are
/// steps of a transfer that finishes inside one access here, so nothing can read them.
const state_idle: u32 = 0;
const state_load: u32 = 1;
const state_record_wait: u32 = 8;

/// Descriptors the queue holds, as this build's engine is generated.
const queue_depth = 2;

/// Which read only words the card was built with. The option rom counters are there for a card
/// given a rom. The reset counters are not: no model can send a reset that reaches a phy, and a
/// driver reads zeros as gateware without the counters rather than as a reset that did nothing.
const caps_rom_status: u32 = 1 << 2;
const caps_reset_status: u32 = 1 << 3;

/// Why the engine would raise an interrupt. A driver clears a cause by writing it back.
const cause_done: u32 = 1 << 0;
const cause_error: u32 = 1 << 1;

/// What the engine puts in a record and in the status. Harbor's own numbering, which is the
/// contract rather than a description: a driver answers the two timeouts with one errno and
/// everything else with another.
pub const Failure = enum(u8) {
    none = 0,
    /// A completion with a bad status. The nearest thing a model has: a word the engine could not
    /// place in host memory is a completion that never came back.
    completion = 1,
    timeout = 2,
    poisoned = 3,
    fabric = 4,
    /// The local address and the length do not fit the fabric's address width.
    local_range = 5,
    length = 6,
    /// A host address, a local address or a length that is not a multiple of four.
    alignment = 7,
    /// The host range crosses the top of the address space.
    host_range = 8,
    zero_length = 9,
    desc_ring = 10,
    /// The completion ring is not one the engine can write: no slots, or an end past the top of
    /// the address space. The engine halts and writes no record, so a driver that waits for the
    /// tail alone waits for ever.
    cpl_ring = 11,
    fabric_timeout = 12,
};

/// The sixteen bytes the engine writes to the ring when a descriptor finishes.
pub const Record = struct {
    cookie: u32,
    code: Failure,
    moved: u32,
    /// Which commit made the descriptor this answers.
    source: u16,
};

/// A descriptor as the queue holds it, with the commit that made it.
const Queued = struct {
    words: [push_words]u32,
    seq: u16,
};

/// How large one record is: four words, as the ring is laid out.
const record_bytes = 16;

/// Where the device table sits in the first region, and how it is laid out.
pub const table_at = 0x100;
const table_id: u32 = 0x47444556;
const table_version: u32 = 1;
/// Entries start here, counted from the start of the table, and are this far apart. The stride is
/// in the header, so a driver reads it rather than assuming it.
const entries_at = 0x40;
const entry_stride = 0x10;

/// The window onto the fabric, as the table names it.
pub const window_kind: u32 = 0x5744574e;

/// The allocatable memory block, as the table names it and as the block answers at its own first
/// word. A build with nothing left over leaves it out, and a driver that finds no entry has no
/// memory to hand out rather than a fault to report.
pub const memory_kind: u32 = 0x474d454d;
pub const memory_version: u32 = 1;

/// Where the ranges start inside the memory block, and how far apart they are. The stride is in
/// the block's header because a driver reads it rather than assuming it.
const ranges_at = 0x40;
const range_stride = 0x10;

/// Bit zero of a range's flags: whether a driver may hand the range out. A range without it is
/// memory the card keeps for itself.
const range_usable: u32 = 1;

/// Where the memory controller says how it is, inside the block's header, and what the word holds.
/// A driver reads this before it touches memory, because a controller that has not calibrated
/// answers nothing and halts whoever asks. The Xilinx controller on the boards never sets
/// `dram_cal_failed`: it retries for ever instead, so a count of attempts that climbs is the only
/// sign of trouble.
const dram_status_at = 0x10;
const dram_init_done: u32 = 1 << 0;
const dram_cal_done: u32 = 1 << 1;
const dram_cal_failed: u32 = 1 << 2;
const dram_present: u32 = 1 << 3;
const dram_state_shift = 8;
const dram_attempts_shift = 24;

/// Memory the card has left over, which a driver hands out to whoever asks. The frame buffers and
/// the card's own scratch are already taken out of this, so every byte of it is free.
pub const Pool = struct {
    at: u64,
    len: u64,
};

/// The display block, as the table names it. The block answers the same fourcc at its own first
/// word, and a driver that reads anything else there has found no display block.
pub const display_kind: u32 = 0x47444953;
pub const display_version: u32 = 1;

/// Where the displays start inside the block, and how far apart they are. The stride is in the
/// block's header because a driver reads it rather than assuming it.
const displays_at = 0x40;
const display_stride = 0x40;

/// The two pixel formats a driver takes. Anything else it refuses rather than paint wrongly.
pub const xr24: u32 = 0x34325258;
pub const ar24: u32 = 0x34325241;

/// What a display says it can drive, and what it says is there. A driver with neither output bit
/// set reports DVI rather than refusing.
pub const caps_hdmi: u32 = 1 << 0;
pub const caps_dvi: u32 = 1 << 1;
/// There is an EDID to read over the sideband controller.
pub const caps_edid: u32 = 1 << 2;
pub const status_hotplug: u32 = 1 << 0;

/// One display, as its registers report it. The geometry is the caller's to state: a model that
/// invented it would be a card nobody built.
pub const Display = struct {
    width: u32,
    height: u32,
    /// Bytes per row, which is at least four times the width and may be more. The padding of the
    /// last row is inside what a frame buffer needs, so a window sized to width times four times
    /// height is too small whenever there is padding.
    pitch: u32,
    /// Where the frame buffer sits in the fabric.
    framebuffer: u64,
    format: u32 = xr24,
    caps: u32 = 0,
    status: u32 = 0,
    /// Hertz of the dot clock the mode needs. A driver may refuse a mode whose clock is zero,
    /// because no board can make one.
    pixel_clock: u32 = 0,
    /// The sideband controller, or zero where the board routes no pins for one.
    ddc: u32 = 0,
};

/// Six hundred and forty by four hundred and eighty, four bytes a pixel, at the bottom of the
/// window. A prototype mode like the window it sits in, and small enough that the frame buffer is
/// a long way inside a two megabyte aperture.
pub const prototype_display: Display = .{
    .width = 640,
    .height = 480,
    .pitch = 2560,
    .framebuffer = prototype_window_at,
    // The VESA dot clock for this mode at sixty hertz. A real number because a driver is right to
    // refuse a mode that asks a board for no clock at all.
    .pixel_clock = 25_175_000,
};

/// One entry of the device table. Every field is thirty two bits, which is what bounds the fabric
/// addresses a card can describe.
pub const Entry = struct {
    kind: u32,
    base: u32,
    size: u32,
    /// An instance number and a storage bit for the entry kinds that need them. A window needs
    /// neither.
    info: u32 = 0,
};

/// The aperture onto the fabric, where the card was built with one.
///
/// The region and the table entry are both derived from this, so what a driver reads in the table
/// and what the bridge decodes for the region cannot differ.
pub const Aperture = struct {
    /// The fabric address the region starts at.
    at: u64,
    /// How much fabric it covers, which is also how large the region is. Harbor confirmed the two
    /// are the same size, with no alias and no hole.
    len: u64,
    /// Whether the region is sixty four bits wide. A window larger than the low memory window has
    /// to be, and a prototype that fits below four gigabytes need not be.
    wide: bool = false,
};

/// What the card was asked to do, as it happens.
///
/// A counter says how much; this says what, in order, which is what a test on the other side reads
/// to say the driver did the right things rather than merely enough of them.
pub const Event = union(enum) {
    transfer: Transfer,
    mode: Mode,

    /// One run of the engine, after it finished. The address and the length are what the
    /// descriptor asked for, and the count is how far the engine got, so a refused transfer says
    /// both.
    pub const Transfer = struct {
        to_host: bool,
        host: u64,
        local: u64,
        bytes: u32,
        moved: u32,
        cookie: u32,
        failure: Failure,
    };

    /// A mode asked of a display, which only firmware calling the driver can bring about.
    pub const Mode = struct {
        display: usize,
        value: u32,
    };
};

/// Whoever is writing down what the card did. Nothing here keeps the events: a watcher is given
/// each one as it happens and decides for itself what to do with it.
pub const Watcher = struct {
    ctx: *anyopaque,
    saw: *const fn (ctx: *anyopaque, what: Event) void,
};

/// What a card was built with: the aperture onto its fabric, the mode it reports, the memory a
/// driver may hand out, and the core behind all of it.
///
/// Glacier describes a board in `devices.nix`, one line for each block the fabric carries. This is
/// that description as one value, so a caller can ask for a board that exists or for one nobody
/// has built, and the model holds no board of its own. Every address the card answers with is
/// placed from here, which is why a runner and a test cannot place them differently.
pub const Build = struct {
    /// The window onto the fabric, which is also the region a guest sees.
    window: Aperture = .{ .at = prototype_window_at, .len = prototype_window_size },
    /// The one mode the card reports, or nothing for a build with no display.
    display: ?Display = null,
    /// The memory a driver may hand out, or nothing for a build with none left over.
    pool: ?Pool = null,
    /// The core, or nothing for a build without one.
    core: ?Core.Shape = null,
    /// Where the core's window sits in the fabric. Nowhere near the aperture on any board, because
    /// a core's registers and a frame buffer are not near each other.
    core_at: u64 = core_window_at,
    /// What the endpoint of this board trains at.
    speed: u4 = gen1,
    /// The memory the board carries behind the window, as `devices.nix` gives it. A board that
    /// says nothing has only what the window shows, which is every board with no dram of its own.
    dram: u64 = 0,
    /// Workgroup memory, where the board has any. A kernel reads where it is and how large from
    /// the core, so a board without one answers zero and a shader that needs one is refused.
    shared: ?Aperture = null,
    /// Whether the memory on the fabric answers the engine. The register blocks answer either way,
    /// which is what an integrated build did: its link trained, its endpoint enumerated, the
    /// device table and the display registers read back, and the first access to the memory at the
    /// bottom of the fabric halted. After that one access nothing answered, reset or not, so this
    /// takes the whole fabric with it rather than only the memory.
    memory_answers: bool = true,

    /// A page for the block that reports the mode and a page for the block that reports the
    /// memory, both past the window so a guest painting the frame buffer cannot write over what
    /// describes it.
    pub const blocks_size = 0x2000;

    /// What this runner has carried from the start: two megabytes of window at 640x480. Smaller
    /// than any board, and the card the boot gates hold a driver against.
    pub const prototype: Build = .{
        .window = .{ .at = prototype_window_at, .len = prototype_window_size },
        .display = prototype_display,
        .pool = prototype_pool,
        .core = Core.gc1mi,
    };

    /// `chenega-v1-ax7203`, as `devices.nix` writes it: thirty two megabytes of window into the
    /// board's gigabyte of dram, and the mode its parallel rgb output drives. The raster block the
    /// board carries is left out, because nothing models one yet.
    pub const ax7203: Build = .{
        .window = .{ .at = 0x8000_0000, .len = 32 * 1024 * 1024 },
        .display = .{
            .width = 1024,
            .height = 768,
            .pitch = 1024 * 4,
            .framebuffer = 0x8000_0000,
            // The VESA dot clock for this mode at sixty hertz.
            .pixel_clock = 65_000_000,
        },
        // Every byte of dram above the frame buffer. Only the first thirty two megabytes of it
        // answer through the window; the rest a driver reaches over the engine.
        .pool = .{ .at = 0x8030_0000, .len = 1024 * 1024 * 1024 - 0x30_0000 },
        .core = Core.gc1mi,
        .dram = 1024 * 1024 * 1024,
    };

    /// `chenega-v1-kc705`, as `devices.nix` writes it: thirty two megabytes of window into the
    /// board's five hundred and twelve of dram, and no display at all.
    ///
    /// The picture comes through the window and not from a block on the card, so a driver that
    /// looked for a display here finds none, and that is the build rather than a fault. Every
    /// byte of the window is memory a driver may hand out, because no frame buffer is placed in
    /// it for a driver to paint around.
    pub const kc705: Build = .{
        .window = .{ .at = 0x8000_0000, .len = 32 * 1024 * 1024 },
        .pool = .{ .at = 0x8000_0000, .len = 512 * 1024 * 1024 },
        // The tier Ross picked for the demo: eight lanes and a program four times the aperture.
        .core = Core.gc1s,
        .speed = gen2,
        .dram = 512 * 1024 * 1024,
        // Workgroup memory, which the board carries and the two other PCIe builds do not. A
        // compute shader that wants any is refused on a board without it.
        .shared = .{ .at = 0x1000_6000, .len = 16 * 1024 },
    };

    /// The board of this name. `prototype` is this runner's own card, and the rest are spelled the
    /// way `devices.nix` spells them.
    pub fn named(name: []const u8) ?Build {
        const every = [_]struct { []const u8, Build }{
            .{ "prototype", prototype },
            .{ "chenega-v1-ax7203", ax7203 },
            .{ "chenega-v1-kc705", kc705 },
        };
        for (every) |each| {
            if (std.mem.eql(u8, each[0], name)) return each[1];
        }
        return null;
    }

    /// How much memory the fabric needs: the board's own memory. The window is an aperture onto
    /// the bottom of it, so a board carries far more than a host sees at once, and the engine is
    /// how a driver reaches the rest.
    pub fn fabricSize(self: Build) u64 {
        return if (self.dram != 0) self.dram else self.window.len;
    }

    /// Where the block that reports the mode sits, and where the one that reports the memory sits.
    /// Both are low peripherals beside the table and the core, which is where the generator puts
    /// them. Nothing of the card's sits above the window: that address is memory.
    pub fn displayAt(_: Build) u64 {
        return display_block_at;
    }

    pub fn poolAt(_: Build) u64 {
        return memory_block_at;
    }

    /// Words of instruction aperture a core needs, and bytes of private scratch. The aperture is
    /// the same size whatever the profile; the scratch is a region for each resident warp.
    /// Bytes of workgroup memory the board carries, or none.
    pub fn sharedBytes(self: Build) usize {
        const each = self.shared orelse return 0;
        return @intCast(each.len);
    }

    pub fn programWords(self: Build) usize {
        const shape = self.core orelse return 0;
        return shape.program_words;
    }

    pub fn scratchBytes(self: Build) usize {
        const shape = self.core orelse return 0;
        return @as(usize, shape.warps) * shape.scratch_per_warp;
    }

    /// Where the private scratch is reported, which is the first address past the fabric.
    ///
    /// A board carves the scratch out of the top of its dram, which the window does not cover, so
    /// an address past the fabric is where the hardware keeps it and nothing on the window can
    /// reach it. A kernel reads this from `mscratch` rather than assuming it.
    pub fn scratchAt(self: Build) u64 {
        return self.window.at + self.fabricSize();
    }

    /// The memory this build has left over: the window above the frame buffer, to the page. A
    /// build whose mode fills the window has none, and neither has one whose frame buffer the
    /// window does not reach.
    pub fn spare(self: Build) ?Pool {
        const end = self.window.at + self.window.len;
        var from = self.window.at;
        if (self.display) |shown| {
            if (shown.framebuffer < self.window.at) return null;
            const rows = @as(u64, shown.pitch) * shown.height;
            from = std.mem.alignForward(u64, shown.framebuffer + rows, 0x1000);
        }
        if (from >= end) return null;
        return .{ .at = from, .len = end - from };
    }

    /// What a card needs that a shape cannot carry: the guest's memory, and the memory a runner
    /// allocated for the card's own blocks.
    pub const Parts = struct {
        memory: *GuestMemory,
        /// `fabricSize()` bytes.
        fabric: []u8,
        /// `programWords()` words and `scratchBytes()` bytes, for a build with a core.
        program: []u32 = &.{},
        scratch: []u8 = &.{},
        rom: []const u8 = &.{},
        watching: ?Watcher = null,
        /// Whoever runs the words of a kernel, and the room it made for the state every warp of it
        /// keeps. A card with no engine answers its registers and runs nothing.
        engine: ?Core.Engine = null,
        room: []u8 = &.{},
        /// `sharedBytes()` of workgroup memory, for a board that carries a shared region. Every
        /// warp of the core reaches the same bytes, which is what makes it shared.
        shared: []u8 = &.{},
    };

    /// The card this build describes.
    pub fn card(self: Build, parts: Parts) Glacier {
        return .{
            .memory = parts.memory,
            .watching = parts.watching,
            .fabric = parts.fabric,
            .fabric_at = self.window.at,
            .aperture = self.window,
            .display = self.display,
            .display_at = self.displayAt(),
            .pool = self.pool,
            .pool_at = self.poolAt(),
            .core = if (self.core) |shape| .{
                .shape = shape,
                .program = parts.program,
                .scratch = parts.scratch,
                .engine = parts.engine,
                .room = parts.room,
            } else null,
            .core_at = self.core_at,
            .rom = parts.rom,
            .speed = self.speed,
            .shared = parts.shared,
            .shared_at = if (self.shared) |each| each.at else 0,
            .memory_answers = self.memory_answers,
        };
    }

    pub const Error = error{
        UnknownBoard,
        UnknownCore,
        UnknownFormat,
        UnknownOutput,
        BadNumber,
        BadResolution,
        BadPitch,
        BadWindow,
        BadCoreShape,
        BadScratch,
        WindowTooLarge,
        WindowTooSmall,
        PoolOutside,
        PoolPainted,
        TooManyWarps,
        CoreInWindow,
        TableInWindow,
    };

    /// A card written the way a caller writes one: a board to start from, then what to change
    /// about it. `board=chenega-v1-ax7203,res=800x600,core=gc1.f` is a board with another mode and
    /// a wider core.
    ///
    /// A caller who moves the window or the mode and says nothing about the memory to hand out
    /// gets the fabric above the frame buffer, because the board's own pool was placed for the
    /// board's own mode.
    pub fn parse(settings: []const u8) Error!Build {
        var self: Build = prototype;
        if (Settings.get(settings, "board")) |name| {
            self = named(name) orelse return error.UnknownBoard;
        }

        self.window.at = try Settings.numberOr(settings, "window", self.window.at);
        self.window.len = try Settings.numberOr(settings, "windowsize", self.window.len);
        self.dram = try Settings.numberOr(settings, "dram", self.dram);
        self.window.wide = Settings.flag(settings, "wide", self.window.wide);
        self.memory_answers = !Settings.flag(settings, "deaf-memory", !self.memory_answers);

        if (Settings.get(settings, "res")) |said| {
            if (std.mem.eql(u8, said, "none")) {
                self.display = null;
            } else {
                const split = std.mem.indexOfScalar(u8, said, 'x') orelse return error.BadResolution;
                const across = try Settings.number(said[0..split]);
                const down = try Settings.number(said[split + 1 ..]);
                if (across == 0 or down == 0 or across > 0xffff or down > 0xffff) return error.BadResolution;
                // Everything the board said about its display but the geometry stays: a caller
                // asking for another mode is asking for the same wires to carry it.
                var shown: Display = self.display orelse .{
                    .width = 0,
                    .height = 0,
                    .pitch = 0,
                    .framebuffer = self.window.at,
                };
                shown.width = @intCast(across);
                shown.height = @intCast(down);
                // A row of this mode with no padding. `pitch` is how a caller asks for some.
                shown.pitch = @intCast(across * 4);
                self.display = shown;
            }
        }
        if (self.display) |*shown| {
            shown.framebuffer = try Settings.numberOr(settings, "fb", shown.framebuffer);
            const pitch = try Settings.numberOr(settings, "pitch", shown.pitch);
            if (pitch > std.math.maxInt(u32)) return error.BadPitch;
            shown.pitch = @intCast(pitch);
            const clock = try Settings.numberOr(settings, "clock", shown.pixel_clock);
            if (clock > std.math.maxInt(u32)) return error.BadNumber;
            shown.pixel_clock = @intCast(clock);
            const ddc = try Settings.numberOr(settings, "ddc", shown.ddc);
            if (ddc > std.math.maxInt(u32)) return error.BadNumber;
            shown.ddc = @intCast(ddc);

            if (Settings.get(settings, "format")) |said| {
                if (std.mem.eql(u8, said, "xr24")) {
                    shown.format = xr24;
                } else if (std.mem.eql(u8, said, "ar24")) {
                    shown.format = ar24;
                } else return error.UnknownFormat;
            }
            if (Settings.get(settings, "out")) |said| {
                shown.caps &= ~(caps_hdmi | caps_dvi);
                if (std.mem.eql(u8, said, "hdmi")) {
                    shown.caps |= caps_hdmi;
                } else if (std.mem.eql(u8, said, "dvi")) {
                    shown.caps |= caps_dvi;
                } else if (!std.mem.eql(u8, said, "rgb") and !std.mem.eql(u8, said, "parallelRgb")) {
                    return error.UnknownOutput;
                }
            }
            if (Settings.flag(settings, "edid", shown.caps & caps_edid != 0)) {
                shown.caps |= caps_edid;
            } else {
                shown.caps &= ~caps_edid;
            }
            if (Settings.flag(settings, "hotplug", shown.status & status_hotplug != 0)) {
                shown.status |= status_hotplug;
            } else {
                shown.status &= ~status_hotplug;
            }
        }

        const said_at = Settings.get(settings, "pool");
        const said_len = Settings.get(settings, "poolsize");
        if (said_at) |said| {
            if (std.mem.eql(u8, said, "none")) {
                self.pool = null;
            } else {
                const at = try Settings.number(said);
                const end = self.window.at + self.window.len;
                self.pool = .{
                    .at = at,
                    .len = if (said_len) |much| try Settings.number(much) else (end -| at),
                };
            }
        } else if (said_len) |much| {
            var each = self.pool orelse self.spare() orelse return error.PoolOutside;
            each.len = try Settings.number(much);
            self.pool = each;
        } else if (moved(settings)) {
            self.pool = self.spare();
        }

        if (Settings.get(settings, "core")) |name| {
            self.core = if (std.mem.eql(u8, name, "none"))
                null
            else
                Core.profile(name) orelse return error.UnknownCore;
        }
        if (self.core) |*shape| {
            shape.warps = try lane(settings, "warps", shape.warps);
            shape.lanes = try lane(settings, "lanes", shape.lanes);
            shape.width = try lane(settings, "width", shape.width);
            const scratch = try Settings.numberOr(settings, "scratch", shape.scratch_per_warp);
            if (scratch > std.math.maxInt(u32)) return error.BadScratch;
            shape.scratch_per_warp = @intCast(scratch);
            shape.perf = Settings.flag(settings, "perf", shape.perf);
            self.core_at = try Settings.numberOr(settings, "core-at", self.core_at);
        }

        try self.check();
        return self;
    }

    /// Whether the caller moved anything the board's own pool was placed around.
    fn moved(settings: []const u8) bool {
        for ([_][]const u8{ "window", "windowsize", "res", "fb", "pitch" }) |each| {
            if (Settings.get(settings, each) != null) return true;
        }
        return false;
    }

    fn lane(settings: []const u8, key: []const u8, unless: u8) Error!u8 {
        const value = try Settings.numberOr(settings, key, unless);
        if (value == 0 or value > std.math.maxInt(u8)) return error.BadCoreShape;
        return @intCast(value);
    }

    /// Whether this is a card someone could build. A caller gives the numbers, so every one of
    /// these is the caller being wrong and not the guest.
    pub fn check(self: Build) Error!void {
        // A region is a power of two and at least sixteen bytes, which is the bus and not a choice
        // made here.
        if (self.window.len < 16 or !std.math.isPowerOfTwo(self.window.len)) return error.BadWindow;
        // The table describes the card in thirty two bit fields, so a card placed where it cannot
        // be described is one nobody can build.
        if (self.window.at + self.fabricSize() > std.math.maxInt(u32)) return error.WindowTooLarge;

        if (self.display) |shown| {
            if (shown.width == 0 or shown.height == 0) return error.BadResolution;
            if (shown.pitch < @as(u64, shown.width) * 4) return error.BadPitch;
            if (shown.format != xr24 and shown.format != ar24) return error.UnknownFormat;
            if (shown.framebuffer < self.window.at) return error.WindowTooSmall;
            const offset = shown.framebuffer - self.window.at;
            if (offset >= self.window.len) return error.WindowTooSmall;
            if (@as(u64, shown.pitch) * shown.height > self.window.len - offset) return error.WindowTooSmall;
        }

        if (self.pool) |each| {
            // The card's memory bounds the pool, not the window. A board carries more memory than
            // a host sees at once, and the part past the window is handed out like the rest: a
            // driver reaches it over the engine instead of through the aperture.
            if (each.len == 0 or each.at < self.window.at) return error.PoolOutside;
            if (each.at + each.len > self.window.at + self.fabricSize()) return error.PoolOutside;
            if (self.display) |shown| {
                const rows = @as(u64, shown.pitch) * shown.height;
                if (each.at < shown.framebuffer + rows and shown.framebuffer < each.at + each.len) {
                    return error.PoolPainted;
                }
            }
        }

        if (self.core) |shape| {
            if (shape.warps == 0 or shape.warps > Core.max_warps) return error.TooManyWarps;
            if (shape.lanes == 0 or shape.width == 0) return error.BadCoreShape;
            // A narrow store on this core writes a whole word, so a spill slot is four bytes and a
            // warp's region has to start word aligned or one warp would write over another's.
            if (shape.scratch_per_warp == 0 or shape.scratch_per_warp % 4 != 0) return error.BadScratch;
            if (self.core_at < self.window.at + self.fabricSize() and
                self.window.at < self.core_at + Core.window_size) return error.CoreInWindow;
        }

        // The fabric serves the table at an address of its own, so a window placed over it would
        // answer a reader with memory where it expects a table.
        if (fabric_table_at >= self.window.at and
            fabric_table_at - self.window.at < self.fabricSize())
        {
            return error.TableInWindow;
        }
    }

    /// What to tell a caller who asked for a card nobody can build. One sentence each: a caller
    /// wrote one setting wrongly, not a program.
    pub fn trouble(what: Error) []const u8 {
        return switch (what) {
            error.UnknownBoard => "no board is called that, and this models prototype, chenega-v1-ax7203 and chenega-v1-kc705",
            error.UnknownCore => "no core is called that, and the profiles are gc1.n, gc1.mi, gc1.s, gc1.f and gc1.ma",
            error.UnknownFormat => "a format is xr24 or ar24",
            error.UnknownOutput => "an output is hdmi, dvi or rgb",
            error.BadNumber => "a number is decimal, or hex behind 0x, with K, M or G after it",
            error.BadResolution => "a mode is written as 1024x768",
            error.BadPitch => "a row holds at least four bytes for each pixel",
            error.BadWindow => "a window is a power of two, and at least sixteen bytes",
            error.BadCoreShape => "a core has at least one warp, one lane and one lane of width",
            error.BadScratch => "scratch is a multiple of four bytes, because a narrow store writes a whole word",
            error.WindowTooLarge => "the card is described in thirty two bits, so the window and the two blocks past it fit below four gigabytes",
            error.WindowTooSmall => "the window does not cover every row of the frame buffer",
            error.PoolOutside => "the memory the card hands out sits inside the window",
            error.PoolPainted => "the memory the card hands out covers the frame buffer",
            error.TooManyWarps => "a core holds between one and sixteen warps",
            error.CoreInWindow => "the core's window lands inside the aperture",
            error.TableInWindow => "the device table the fabric serves lands inside the aperture",
        };
    }
};

watching: ?Watcher = null,

/// The host's memory. The engine moves words to and from it, and a word it cannot reach is
/// answered as a completion that did not come back.
memory: *GuestMemory,
/// The card's own memory, and the fabric address it starts at.
fabric: []u8,
fabric_at: u64 = 0,
aperture: ?Aperture = null,
/// The memory a driver may hand out, and where the block that reports it sits in the fabric. A
/// card built with nothing left over has neither, and its table names no memory block.
pool: ?Pool = null,
pool_at: u64 = 0,
/// The core, where the card was built with one, and where its window sits in the fabric. A host
/// reaches it over the engine rather than through the aperture, because the window the board gives
/// a core is nowhere near the one it gives a frame buffer.
core: ?Core = null,
core_at: u64 = 0,
/// The one display this card reports, where it has one. A card with none is a build with no
/// aperture to paint into, and a driver refuses it rather than publishing an address.
display: ?Display = null,
/// Where the display block sits in the fabric. The table carries this, and a driver reads the
/// block through the engine like everything else that is not config space.
display_at: u64 = 0,
/// The expansion rom image, or nothing for a card built without one.
rom: []const u8 = &.{},
/// What the link trains at, which belongs to the board rather than to the card.
speed: u4 = gen1,
/// The board's workgroup memory, and where it answers on the fabric. Every warp of the core
/// reaches the same bytes. A board without one has neither, and a kernel that asks is refused.
shared: []u8 = &.{},
shared_at: u64 = 0,

/// Whether the memory on the fabric answers the engine. The register blocks answer either way,
/// until the first access to memory takes them with it.
memory_answers: bool = true,
/// Whether the fabric has stopped answering at all. One access to memory that does not answer
/// sets this, and nothing clears it: on the board a reset of the engine did not bring the other
/// slaves back.
fabric_quiet: bool = false,

/// The descriptor the push registers hold. A read gives back what was written, as the hardware's
/// own staging registers do, and a commit copies it into the queue.
stage: [push_words]u32 = @splat(0),
/// The queue, and how many descriptors are in it. The engine takes one at a time and runs it to
/// the end, so a descriptor waits here only while the engine is off or halted.
queue: [queue_depth]Queued = @splat(.{ .words = @splat(0), .seq = 0 }),
queued: usize = 0,
/// Descriptors committed through the push registers. A record carries this, so a driver can tell
/// a record of its own descriptor from one an earlier descriptor left behind.
push_seq: u16 = 0,
/// The bits of control a driver may leave set.
control: u32 = 0,
halted: bool = false,
overflow: bool = false,
/// What halted the engine. It stays in the status until a reset clears it.
failure: Failure = .none,
cause: u32 = 0,
mask: u32 = 0,
/// The completion ring: where it is in host memory, how many slots it has, and the two pointers.
ring_at: u64 = 0,
ring_log2: u32 = 0,
ring_head: u32 = 0,
ring_tail: u32 = 0,
/// Which pass over the ring this is. A record carries it, so a driver reading a slot tells this
/// pass's record from the one the pass before left in the same slot. The hardware starts at one.
ring_phase: u1 = 1,
/// A record the ring had no room for. The engine moves the data and then waits for a slot, so a
/// driver that stops advancing the head stops the engine with the transfer already done.
held: ?Record = null,
/// Option rom reads the bridge served, where a runner wired the card to the bridge that serves
/// its rom. A card with no wire reports no counters and says so in caps.
rom_reads: ?*const u64 = null,
/// Engine resets a driver asked for. Not a register: the hardware counts the resets that reach it
/// from the link, which no model can send, and this counts the ones it can.
resets: u64 = 0,

/// How many transfers were started. Not a register: a test needs to tell a transfer that moved
/// nothing from one that never began.
transfers: u64 = 0,
/// Accesses that named fabric the card does not have. The guest chooses the address, so this is
/// counted rather than refused loudly.
strayed: u64 = 0,

/// Reads of the device table, and of the word that says it is a table at all. A driver that read
/// nothing here and worked anyway was using addresses it was built with rather than the ones this
/// card reports, which is passing for the wrong reason.
table_reads: u64 = 0,
table_found: u64 = 0,
/// Writes to a display's mode select. Only a driver that has published a frame buffer and been
/// asked to use it writes this, so it separates a driver that refused from one that was never
/// called.
mode_selects: u64 = 0,
/// How many times a driver moved the scanout, which is how many frames it meant to show.
flips: u64 = 0,
/// Where the scanout moves at the next frame. The gateware takes a new base at a frame start, so
/// a flip written mid frame shows the buffer it replaces until that frame ends.
pending_scanout: ?u64 = null,
/// Frames the display has begun, which is what its counter answers.
///
/// Nothing here scans out, so the card cannot know when a frame starts: whoever runs the machine
/// says so with `frame`, the way a core takes its words from an engine the caller gives it. A
/// guest that waits for this to move is answered by a machine that is running, and by nothing at
/// all where the card is held by a test that only reads registers.
frames: u64 = 0,
/// Bytes written into the frame buffer by the card's own engine: the driver painting for itself.
painted: u64 = 0,
/// Bytes written into the frame buffer straight through the window, which is firmware or an
/// operating system painting into the address the driver published. The window exists for this,
/// so these two are counted apart: the first says the driver painted, the second says something
/// else could, and only the second says the published address was usable.
painted_through_window: u64 = 0,
/// Asked once, the first time anything reaches the window.
becomes_memory: ?Memoryise = null,
asked_memory: bool = false,
/// Bytes the window served, wherever in the fabric they went. Counted beside the frame buffer
/// numbers because a zero here says nothing came through the window at all, which is a different
/// fault from something arriving somewhere nobody expected.
read_through_window: u64 = 0,
written_through_window: u64 = 0,
/// Bytes that landed in the aperture and not in the frame buffer, whichever way they came. The
/// pool sits there, so a driver writing into memory it was handed counts here and is doing nothing
/// wrong. Named for the frame buffer and not for the fabric, because the bytes are inside the
/// card's memory either way.
outside_framebuffer: u64 = 0,

/// What the bridge puts in config space for this card.
pub fn function(self: *Glacier, at: PciHost.Address) PciHost.Function {
    var one: PciHost.Function = .{
        .at = at,
        .vendor = vendor,
        .device = model,
        .class = class,
        .subclass = subclass,
        .subsystem_vendor = vendor,
        .subsystem_device = model,
        .handler = self.regions(),
        // The chain the hard block answers: power management, then message signalled interrupts,
        // then pci express. Every interrupt line is tied off, so a guest can enable messages and
        // nothing will ever arrive, and the model carries that rather than hiding it.
        .capabilities = .{
            .power_management = true,
            .msi = true,
            .express = .{
                .max_payload = max_payload,
                .speed = self.speed,
                .width = link_width,
                .aspm = link_aspm,
            },
        },
    };
    one.regions[0] = .{ .size = registers_size };
    if (self.aperture) |each| {
        // The table describes an aperture in thirty two bit fields, so a card placed where it
        // cannot be described is one nobody can build. The caller chose this, not the guest.
        std.debug.assert(each.at <= std.math.maxInt(u32));
        std.debug.assert(each.len <= std.math.maxInt(u32));
        one.regions[window_region] = .{ .size = each.len, .wide = each.wide, .prefetchable = true };
    }
    if (self.rom.len != 0) {
        one.rom_size = rom_size;
        one.rom = self.rom;
    }
    return one;
}

pub fn regions(self: *Glacier) PciHost.Regions {
    return .{ .ctx = self, .vtable = &.{ .read = Glacier.read, .write = Glacier.write } };
}

/// How many entries the table holds. A card with nothing to describe has no table at all, and a
/// window of zeros is what a driver reads as one.
fn entryCount(self: *const Glacier) usize {
    var count: usize = 0;
    if (self.aperture != null) count += 1;
    if (self.display != null) count += 1;
    if (self.pool != null) count += 1;
    if (self.core != null) count += 1;
    return count;
}

fn entryAt(self: *const Glacier, index: usize) ?Entry {
    var count: usize = 0;
    if (self.aperture) |each| {
        if (index == count) return .{
            .kind = window_kind,
            .base = @truncate(each.at),
            .size = @truncate(each.len),
        };
        count += 1;
    }
    if (self.display != null) {
        if (index == count) return .{
            .kind = display_kind,
            .base = @truncate(self.display_at),
            .size = displays_at + display_stride,
        };
        count += 1;
    }
    if (self.pool != null) {
        if (index == count) return .{
            .kind = memory_kind,
            .base = @truncate(self.pool_at),
            .size = ranges_at + range_stride,
        };
        count += 1;
    }
    if (self.core != null) {
        if (index == count) return .{
            .kind = Core.kind,
            .base = @truncate(self.core_at),
            .size = Core.window_size,
        };
        count += 1;
    }
    return null;
}

/// One word of the memory block, or nothing where the address is not inside it.
///
/// One range, because the card has one pool. A driver reads the count and the stride first, so a
/// card with more would answer here and need nothing else changed.
/// What the memory controller says about itself. A controller whose memory answers calibrated on
/// the first pass and is done with it. One whose memory does not answer is wired and started and
/// calibrating still, which is where the board stopped, so the attempt count stands well past the
/// first pass.
fn memoryStatus(self: *const Glacier) u32 {
    const started = dram_present | dram_init_done;
    if (self.memory_answers) return (1 << dram_attempts_shift) | dram_cal_done | started;
    return (retried << dram_attempts_shift) | (calibrating << dram_state_shift) | started;
}

/// Where a controller that cannot calibrate is left: a state that is not the one it finishes in,
/// and more attempts than any working controller takes.
const calibrating: u32 = 0x0b;
const retried: u32 = 0x2a;

fn poolWord(self: *const Glacier, at: u64) ?u32 {
    const pool = self.pool orelse return null;
    if (at < self.pool_at) return null;
    const within = at - self.pool_at;
    if (within >= ranges_at + range_stride) return null;

    if (within < ranges_at) return switch (within) {
        0x00 => memory_kind,
        0x04 => memory_version,
        0x08 => 1,
        0x0c => range_stride,
        dram_status_at => self.memoryStatus(),
        else => 0,
    };

    return switch (within - ranges_at) {
        0x00 => @truncate(pool.at),
        0x04 => @truncate(pool.len),
        0x08 => range_usable,
        else => 0,
    };
}

/// Whether an address is inside the core window, and how far into it.
fn withinCore(self: *const Glacier, at: u64) ?u64 {
    if (self.core == null) return null;
    if (at < self.core_at) return null;
    const within = at - self.core_at;
    if (within >= Core.window_size) return null;
    return within;
}

/// One word of the core window, or nothing where the address is not inside it. A read moves the
/// core on, because reading a counter captures its high half for the read that follows.
fn coreWord(self: *Glacier, at: u64) ?u32 {
    const within = self.withinCore(at) orelse return null;
    return self.core.?.read(within);
}

/// One word of the display block, or nothing where the address is not inside it.
///
/// Served from what the card is rather than written into the fabric, so the geometry a driver
/// reads cannot drift from the geometry the model has. These are registers: a write to one is not
/// a write to memory.
fn displayWord(self: *const Glacier, at: u64) ?u32 {
    const shown = self.display orelse return null;
    if (at < self.display_at) return null;
    const within = at - self.display_at;
    if (within >= displays_at + display_stride) return null;

    if (within < displays_at) return switch (within) {
        0x00 => display_kind,
        0x04 => display_version,
        // One display. A driver refuses a count of zero rather than looking anyway.
        0x08 => 1,
        0x0c => display_stride,
        // Enabled, by index. A display nothing enabled is one a driver passes over.
        0x10 => 1,
        // Nothing has underrun, because nothing here scans out.
        0x14 => 0,
        else => 0,
    };

    return switch (within - displays_at) {
        0x00 => shown.caps,
        0x08, 0x0c => 0,
        0x10 => shown.width,
        0x14 => shown.height,
        0x18 => shown.pixel_clock,
        0x1c => @truncate(shown.framebuffer),
        0x20 => shown.status,
        0x24 => shown.ddc,
        0x28 => shown.format,
        0x2c => shown.pitch,
        0x30 => @truncate(self.frames),
        else => 0,
    };
}

/// Whether the aperture covers every row of the frame buffer.
///
/// The same arithmetic firmware does before it publishes an address, so a card built with a window
/// one byte too small is caught here rather than by a guest reading rows that land outside the
/// region. The padding of the last row counts.
pub fn covers(self: *const Glacier) bool {
    const each = self.aperture orelse return false;
    const shown = self.display orelse return false;
    if (each.len == 0) return false;
    if (shown.framebuffer < each.at) return false;

    const offset = shown.framebuffer - each.at;
    if (offset >= each.len) return false;
    return @as(u64, shown.pitch) * shown.height <= each.len - offset;
}

fn tableWord(self: *const Glacier, within: u64) u32 {
    if (self.entryCount() == 0) return 0;
    switch (within) {
        0x00 => return table_id,
        0x04 => return table_version,
        0x08 => return @intCast(self.entryCount()),
        0x0c => return entry_stride,
        else => {},
    }
    if (within < entries_at) return 0;
    const from_entries = within - entries_at;
    const each = self.entryAt(@intCast(from_entries / entry_stride)) orelse return 0;
    return switch (from_entries % entry_stride) {
        0x00 => each.kind,
        0x04 => each.base,
        0x08 => each.size,
        0x0c => each.info,
        else => 0,
    };
}

fn statusWord(self: *const Glacier) u32 {
    var value: u32 = 0;
    if (self.halted) value |= status_halted;
    if (self.overflow) value |= status_overflow;
    if (self.held != null or self.queued != 0) value |= status_busy;
    const state: u32 = if (self.held != null)
        state_record_wait
    else if (self.queued != 0) state_load else state_idle;
    value |= state << status_state_shift;
    value |= @as(u32, @backingInt(self.failure)) << status_code_shift;
    value |= @as(u32, @intCast(queue_depth - self.queued)) << status_free_shift;
    return value;
}

/// Whether the words the option rom counters sit in are built, which is whether a runner wired
/// this card to the bridge that serves its rom.
fn capsWord(self: *const Glacier) u32 {
    return if (self.rom_reads == null) 0 else caps_rom_status;
}

fn romStatusWord(self: *const Glacier) u32 {
    const counter = self.rom_reads orelse return 0;
    // Every read the bridge served was answered inside the access, so the two halves count the
    // same accesses. Each half wraps at sixteen bits, as the hardware's counters do.
    const served: u32 = @truncate(counter.* & 0xffff);
    return served | (served << 16);
}

fn registerWord(self: *Glacier, at: u64) u32 {
    if (at >= table_at) return self.tableWord(at - table_at);
    if (at >= reg.push and at < reg.push + push_words * 4) {
        return self.stage[@intCast((at - reg.push) / 4)];
    }
    return switch (at) {
        reg.id => id,
        reg.caps => self.capsWord(),
        reg.control => self.control,
        reg.status => self.statusWord(),
        reg.irq_cause => self.cause,
        reg.irq_mask => self.mask,
        reg.rom_status => self.romStatusWord(),
        reg.ring_low => @truncate(self.ring_at),
        reg.ring_high => @truncate(self.ring_at >> 32),
        reg.ring_log2 => self.ring_log2,
        reg.ring_head => self.ring_head,
        reg.ring_tail => self.ring_tail,
        else => 0,
    };
}

fn read(ctx: *anyopaque, region: usize, offset: u64, size: Bus.Size) u64 {
    const self: *Glacier = @ptrCast(@alignCast(ctx));
    if (region == window_region) return self.windowRead(offset, size);
    if (region != 0) return 0;

    // One access, however many bytes it takes. A driver reads the table to learn where the rest of
    // the card is, and one that read nothing here was built with addresses of its own.
    if (offset >= table_at) {
        self.table_reads += 1;
        if (offset == table_at and self.entryCount() != 0) self.table_found += 1;
    }

    // A driver reads whole words and firmware reads whatever it likes, so an access of any width
    // at any offset is assembled from the words it covers.
    const bytes: u64 = @backingInt(size);
    var value: u64 = 0;
    for (0..bytes) |taken| {
        const at = offset + taken;
        const word = self.registerWord(at & ~@as(u64, 3));
        const byte: u64 = (word >> @intCast((at & 3) * 8)) & 0xff;
        value |= byte << @intCast(taken * 8);
    }
    return value;
}

fn write(ctx: *anyopaque, region: usize, offset: u64, size: Bus.Size, value: u64) void {
    const self: *Glacier = @ptrCast(@alignCast(ctx));
    if (region == window_region) return self.windowWrite(offset, size, value);
    if (region != 0) return;
    // The table is read only, and the engine decodes by word, so anything narrower or unaligned
    // reaches no register. The guest is allowed to be wrong.
    if (offset >= table_at) return;
    if (size != .word or offset % 4 != 0) return;

    const word: u32 = @truncate(value);
    if (offset >= reg.push and offset < reg.push + push_words * 4) {
        self.stage[@intCast((offset - reg.push) / 4)] = word;
        return;
    }
    switch (offset) {
        reg.control => self.wrote(word),
        // A cause clears on the write of a one, which is how a driver says it has seen it.
        reg.irq_cause => self.cause &= ~word,
        reg.irq_mask => self.mask = word & (cause_done | cause_error),
        // The low four bits of the base are always zero. A driver reads the base back to tell a
        // ring the engine took from one it dropped, so what it reads is the address the engine
        // will write to rather than the one it asked for.
        reg.ring_low => self.ring_at = (self.ring_at & 0xFFFF_FFFF_0000_0000) |
            (word & ~@as(u32, 0xf)),
        reg.ring_high => self.ring_at = (@as(u64, word) << 32) | (self.ring_at & 0xFFFF_FFFF),
        reg.ring_log2 => self.ring_log2 = word,
        reg.ring_head => {
            self.ring_head = word;
            self.drain();
        },
        reg.push_commit => self.commit(),
        else => {},
    }
}

/// A write to control: a reset, or the bits a driver may leave set.
fn wrote(self: *Glacier, word: u32) void {
    if (word & control_engine_reset != 0) return self.reset();
    // The source bit is the only other one, and this build has no ring fetcher, so a driver that
    // asks for a ring stays on the queue rather than being answered with a source that is not
    // there.
    self.control = word & control_enable;
    self.drain();
}

/// Clears the halt, the queue and both ring pointers, which is the state an engine reset leaves.
/// Where the ring is and how large it is survive, because the hardware keeps them.
fn reset(self: *Glacier) void {
    self.control = 0;
    self.halted = false;
    self.overflow = false;
    self.failure = .none;
    self.queued = 0;
    self.held = null;
    self.ring_head = 0;
    self.ring_tail = 0;
    self.ring_phase = 1;
    self.resets += 1;
}

/// Takes the descriptor the push registers hold.
///
/// The queue takes it whether or not the engine is enabled, which is what the hardware does: a
/// driver that commits before it enables leaves descriptors waiting rather than losing them. A
/// commit with the queue full loses that descriptor and says so in the status.
fn commit(self: *Glacier) void {
    self.push_seq +%= 1;
    if (self.queued == queue_depth) {
        self.overflow = true;
        return;
    }
    self.queue[self.queued] = .{ .words = self.stage, .seq = self.push_seq };
    self.queued += 1;
    self.drain();
}

/// Runs what the queue holds, for as long as the engine can run it. An engine that is off, halted,
/// or waiting for a slot in the ring stops here with its descriptors still queued.
fn drain(self: *Glacier) void {
    if (self.held) |record| {
        if (!self.place(record)) return;
        self.held = null;
    }
    while (self.queued != 0 and !self.halted and self.control & control_enable != 0) {
        const each = self.queue[0];
        for (1..self.queued) |index| self.queue[index - 1] = self.queue[index];
        self.queued -= 1;
        self.run(each);
        if (self.held != null) return;
    }
}

/// How many slots the ring has, or nothing where it is not a ring the engine can write.
fn ringSlots(self: *const Glacier) ?u32 {
    if (self.ring_log2 == 0 or self.ring_log2 >= 32) return null;
    const slots = @as(u64, 1) << @intCast(self.ring_log2);
    _ = std.math.add(u64, self.ring_at, slots * record_bytes) catch return null;
    return @intCast(slots);
}

/// Writes a record to the ring and moves the tail on. Returns whether the ring had room: a full
/// ring makes the engine wait, which is what the hardware does with one.
fn place(self: *Glacier, record: Record) bool {
    const slots = self.ringSlots() orelse return false;
    const next = (self.ring_tail + 1) % slots;
    // The ring holds one record fewer than it has slots, because a tail that caught the head
    // would read as a ring with nothing in it.
    if (next == self.ring_head % slots) return false;

    const words = [_]u32{
        record.cookie,
        @as(u32, self.ring_phase) << 31 | @backingInt(record.code),
        record.moved,
        record.source,
    };
    var bytes: [record_bytes]u8 = undefined;
    for (words, 0..) |word, index| {
        std.mem.writeInt(u32, bytes[index * 4 ..][0..4], word, .little);
    }
    self.memory.write(self.ring_at + @as(u64, self.ring_tail) * record_bytes, &bytes) catch {
        // A ring in memory the host does not have is a record that never came back. The engine
        // halts rather than waiting for a slot nobody will free.
        self.halted = true;
        self.failure = .completion;
        self.cause |= cause_error;
        return true;
    };
    self.ring_tail = next;
    if (next == 0) self.ring_phase = ~self.ring_phase;
    return true;
}

/// What the engine refuses a descriptor for, or nothing where it will run it. The order is the
/// hardware's.
fn refuse(each: Queued) ?Failure {
    const host = (@as(u64, each.words[desc.host_high]) << 32) | each.words[desc.host_low];
    const length = each.words[desc.length];
    if ((host | each.words[desc.local_low] | length) & 3 != 0) return .alignment;
    if (length == 0) return .zero_length;
    // The local address is thirty two bits on this fabric, so a high word of its own, or an end
    // past the top of those thirty two bits, is a range the card cannot reach.
    if (each.words[desc.local_high] != 0) return .local_range;
    _ = std.math.add(u32, each.words[desc.local_low], length) catch return .local_range;
    _ = std.math.add(u64, host, length) catch return .host_range;
    return null;
}

/// Runs one descriptor: what the engine refuses it for, then the move, then the record.
fn run(self: *Glacier, each: Queued) void {
    const host = (@as(u64, each.words[desc.host_high]) << 32) | each.words[desc.host_low];
    const local: u64 = each.words[desc.local_low];
    const length = each.words[desc.length];
    const to_host = each.words[desc.flags] & flag_to_host != 0;
    self.transfers += 1;

    // A ring the engine cannot write halts it with no record at all, so a driver that waits for
    // the tail has to read the status beside it. Checked before anything else, because a refused
    // descriptor is reported by a record.
    if (self.ringSlots() == null) {
        self.halted = true;
        self.failure = .cpl_ring;
        self.cause |= cause_error;
        return;
    }

    var moved: u32 = 0;
    const failure = refuse(each) orelse self.carry(host, local, length, to_host, &moved);
    if (failure != .none) {
        self.halted = true;
        self.failure = failure;
    }
    self.cause |= if (failure == .none) cause_done else cause_error;
    self.tell(.{ .transfer = .{
        .to_host = to_host,
        .host = host,
        .local = local,
        .bytes = length,
        .moved = moved,
        .cookie = each.words[desc.cookie],
        .failure = failure,
    } });

    const record: Record = .{
        .cookie = each.words[desc.cookie],
        .code = failure,
        .moved = moved,
        .source = each.seq,
    };
    if (!self.place(record)) self.held = record;
}

fn tell(self: *Glacier, what: Event) void {
    const watcher = self.watching orelse return;
    watcher.saw(watcher.ctx, what);
}

/// A whole word of the card's memory, or nothing where the card has no such address.
fn memoryWord(self: *Glacier, at: u64) ?*[4]u8 {
    if (at < self.fabric_at) return null;
    // The guest chooses this address, so the room for a word is checked by subtracting from the
    // length rather than by adding to the offset. Adding wraps at the top of the address space and
    // then passes a bounds test it should have failed.
    if (self.fabric.len < 4) return null;
    const within = at - self.fabric_at;
    if (within > self.fabric.len - 4) return null;
    return self.fabric[@intCast(within)..][0..4];
}

/// One word of the device table where the fabric serves it, or nothing where the address is not
/// inside it.
///
/// The same table the first region carries, at the address every generated tree puts it. A reader
/// with a link that holds a table of its own reads it there; one with no way to reach that reads
/// this copy, which is the only address such a reader has compiled in.
fn fabricTableWord(self: *Glacier, at: u64) ?u32 {
    if (at < fabric_table_at) return null;
    const within = at - fabric_table_at;
    if (within >= registers_size) return null;
    self.table_reads += 1;
    if (within == 0 and self.entryCount() != 0) self.table_found += 1;
    return self.tableWord(within);
}

/// One word of the fabric: a block where the address is inside one, and the card's memory
/// everywhere else. There is one fabric, and the engine and the window are two ways in.
/// The bytes of workgroup memory an address names, or nothing where it names none. Plain memory,
/// read and written like the fabric's own, and nowhere near it: the board puts it with the low
/// peripherals rather than in dram.
fn sharedWord(self: *Glacier, at: u64) ?*[4]u8 {
    if (self.shared.len < 4 or at < self.shared_at) return null;
    const within = at - self.shared_at;
    if (within > self.shared.len - 4) return null;
    return self.shared[@intCast(within)..][0..4];
}

fn fabricRead(self: *Glacier, at: u64) ?u32 {
    if (self.sharedWord(at)) |word| return std.mem.readInt(u32, word, .little);
    if (self.fabricTableWord(at)) |value| return value;
    if (self.displayWord(at)) |value| return value;
    if (self.poolWord(at)) |value| return value;
    if (self.coreWord(at)) |value| return value;
    const word = self.memoryWord(at) orelse return null;
    return std.mem.readInt(u32, word, .little);
}

/// Returns whether the write landed. A write into the display block reaches a register rather than
/// memory, and nothing here changes a mode, so it is taken and dropped.
fn fabricWrite(self: *Glacier, at: u64, value: u32) bool {
    if (self.sharedWord(at)) |word| {
        std.mem.writeInt(u32, word, value, .little);
        return true;
    }
    // The table is read only wherever it is served, so a write to it is taken and dropped.
    if (at >= fabric_table_at and at - fabric_table_at < registers_size) return true;
    // What the card has left over is the card's to say. A driver reads it and does not write it.
    if (self.poolWord(at) != null) return true;
    // The core window takes writes: a program is written into it, and a launch is a write to one
    // of its registers.
    if (self.withinCore(at)) |within| {
        self.core.?.write(within, value);
        return true;
    }
    if (self.displayWord(at) != null) {
        if (self.display != null) {
            // The one register in the block a driver writes. Firmware asks for a mode through the
            // protocol the driver published, and this is the only way that ask reaches the card.
            if (at == self.display_at + displays_at + 0x08) {
                self.mode_selects += 1;
                self.tell(.{ .mode = .{ .display = 0, .value = value } });
            }
            // Where the scanout reads from. The gateware takes a new base at the next frame start, so
            // this is held until then. A card that dropped it would show the buffer it started
            // with for ever while a driver swapped between two others.
            if (at == self.display_at + displays_at + 0x1c) {
                self.pending_scanout = value;
                self.flips += 1;
            }
        }
        return true;
    }

    const word = self.memoryWord(at) orelse return false;
    std.mem.writeInt(u32, word, value, .little);
    return true;
}

/// Where bytes of fabric landed: in the frame buffer, or in the aperture around it, and by which
/// way they arrived. Counted by the caller rather than inside the write, because the window writes
/// a byte at a time while the engine writes a word, and both have to come to the same bytes.
fn landed(self: *Glacier, at: u64, bytes: u64, through_window: bool) void {
    const shown = self.display orelse return;
    const needed = @as(u64, shown.pitch) * shown.height;
    if (at >= shown.framebuffer and at < shown.framebuffer + needed) {
        if (through_window) self.painted_through_window += bytes else self.painted += bytes;
        return;
    }

    const each = self.aperture orelse return;
    if (at >= each.at and at < each.at + each.len) self.outside_framebuffer += bytes;
}

/// Whether this word of the fabric answers the engine, and takes the rest of the fabric with it
/// where it does not. A register block answers while the memory still does. The first word of
/// memory that does not answer silences every slave, which is what the board did.
fn silent(self: *Glacier, at: u64) bool {
    if (self.fabric_quiet) return true;
    if (self.memory_answers) return false;
    if (self.sharedWord(at) != null) return false;
    if (at >= fabric_table_at and at - fabric_table_at < registers_size) return false;
    if (self.displayWord(at) != null) return false;
    if (self.poolWord(at) != null) return false;
    if (self.withinCore(at) != null) return false;
    self.fabric_quiet = true;
    return true;
}

/// Moves the words of one descriptor, and says what stopped it. The count is kept as each word
/// lands, so a transfer that stopped half way says how far it got.
fn carry(self: *Glacier, host: u64, local: u64, length: u32, to_host: bool, moved: *u32) Failure {
    var taken: u32 = 0;
    while (taken < length) : (taken += 4) {
        // Neither of these can leave its own address space: a descriptor whose end would is
        // refused before the engine takes it.
        const from = host + taken;
        const at = local + taken;

        if (self.silent(at)) return .fabric_timeout;
        if (to_host) {
            const word = self.fabricRead(at) orelse return .fabric;
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, word, .little);
            self.memory.write(from, &bytes) catch return .completion;
        } else {
            var bytes: [4]u8 = undefined;
            self.memory.read(from, &bytes) catch return .completion;
            const word = std.mem.readInt(u32, &bytes, .little);
            if (!self.fabricWrite(at, word)) return .fabric;
            self.landed(at, 4, false);
        }
        moved.* += 4;
    }
    return .none;
}

/// The aperture is fabric memory seen directly, which is what lets a frame buffer be written by
/// the guest rather than carried by the engine.
/// Say, once, that the window is worth being memory. The access that asks is still served here.
fn askMemory(self: *Glacier) void {
    if (self.asked_memory) return;
    const each = self.becomes_memory orelse return;
    self.asked_memory = true;
    each.now(each.ctx);
}
fn windowRead(self: *Glacier, offset: u64, size: Bus.Size) u64 {
    self.askMemory();
    const each = self.aperture orelse return 0;
    const bytes: u64 = @backingInt(size);

    // Where in the fabric this access begins. The offset is the guest's, so the addition is
    // checked: wrapping here would read somewhere that answers.
    const from = std.math.add(u64, each.at, offset) catch {
        self.strayed += 1;
        return 0;
    };

    var value: u64 = 0;
    for (0..bytes) |taken| {
        const at = std.math.add(u64, from, taken) catch {
            self.strayed += 1;
            continue;
        };
        const whole = self.fabricRead(at & ~@as(u64, 3)) orelse {
            self.strayed += 1;
            continue;
        };
        const byte: u64 = (whole >> @intCast((at & 3) * 8)) & 0xff;
        value |= byte << @intCast(taken * 8);
        self.read_through_window += 1;
    }
    return value;
}

fn windowWrite(self: *Glacier, offset: u64, size: Bus.Size, value: u64) void {
    self.askMemory();
    const each = self.aperture orelse return;
    const bytes: u64 = @backingInt(size);

    const from = std.math.add(u64, each.at, offset) catch {
        self.strayed += 1;
        return;
    };

    for (0..bytes) |taken| {
        const whole_at = std.math.add(u64, from, taken) catch {
            self.strayed += 1;
            continue;
        };
        const at = whole_at & ~@as(u64, 3);
        const shift: u5 = @intCast(whole_at & 3);
        const whole = self.fabricRead(at) orelse {
            self.strayed += 1;
            continue;
        };
        const byte: u32 = @intCast((value >> @intCast(taken * 8)) & 0xff);
        const mask = @as(u32, 0xff) << (shift * 8);
        if (self.fabricWrite(at, (whole & ~mask) | (byte << (shift * 8)))) {
            self.written_through_window += 1;
            self.landed(whole_at, 1, true);
        }
    }
}

/// A card, the memory it moves words to and from, and the fabric it owns. Holds its own storage,
/// because a `GuestMemory` borrows the regions it is given.
const Fixture = struct {
    host_bytes: [256]u8 = @splat(0),
    fabric_bytes: [64]u8 = @splat(0),
    regions: [1]GuestMemory.Region = undefined,
    memory: GuestMemory = undefined,

    const host_at = 0x4000_0000;
    // The same address the prototype card uses, so a test can take the prototype mode as it is.
    const fabric_at = Glacier.prototype_window_at;
    /// Where the record ring sits, and how many slots it has. Past the bytes a transfer uses, so
    /// a record that landed on data would be a fault a test can see.
    const ring_at = host_at + 128;
    const ring_log2 = 3;

    fn card(self: *Fixture) Glacier {
        self.regions = .{.{
            .gpa = host_at,
            .len = self.host_bytes.len,
            .backing = .{ .shared = &self.host_bytes },
        }};
        self.memory = .{ .regions = &self.regions };
        return .{
            .memory = &self.memory,
            .fabric = &self.fabric_bytes,
            .fabric_at = fabric_at,
        };
    }
};

fn peek(one: *Glacier, at: u64) u32 {
    var handler = one.regions();
    return @truncate(handler.vtable.read(handler.ctx, 0, at, .word));
}

fn put(one: *Glacier, at: u64, value: u32) void {
    var handler = one.regions();
    handler.vtable.write(handler.ctx, 0, at, .word, value);
}

/// Arms the ring and enables the engine, which is what a driver does before its first descriptor.
fn arm(one: *Glacier) void {
    put(one, reg.control, control_engine_reset);
    put(one, reg.ring_low, Fixture.ring_at);
    put(one, reg.ring_high, 0);
    put(one, reg.ring_log2, Fixture.ring_log2);
    put(one, reg.control, control_enable);
}

/// Pushes one descriptor and commits it.
fn push(one: *Glacier, host: u64, local: u64, bytes: u32, to_host: bool, cookie: u32) void {
    put(one, reg.push + 4 * desc.host_low, @truncate(host));
    put(one, reg.push + 4 * desc.host_high, @truncate(host >> 32));
    put(one, reg.push + 4 * desc.local_low, @truncate(local));
    put(one, reg.push + 4 * desc.local_high, @truncate(local >> 32));
    put(one, reg.push + 4 * desc.length, bytes);
    put(one, reg.push + 4 * desc.flags, if (to_host) flag_to_host else 0);
    put(one, reg.push + 4 * desc.cookie, cookie);
    put(one, reg.push_commit, 1);
}

/// A record out of the ring, read the way a driver reads one: out of its own memory.
fn recordAt(fixture: *Fixture, slot: u64) Record {
    const from: usize = @intCast(Fixture.ring_at - Fixture.host_at + slot * record_bytes);
    const bytes = fixture.host_bytes[from..][0..record_bytes];
    return .{
        .cookie = std.mem.readInt(u32, bytes[0..4], .little),
        .code = @fromBackingInt(@as(u8, @truncate(std.mem.readInt(u32, bytes[4..8], .little)))),
        .moved = std.mem.readInt(u32, bytes[8..12], .little),
        .source = @truncate(std.mem.readInt(u32, bytes[12..16], .little)),
    };
}

/// What the status says the engine is doing.
fn engineState(one: *Glacier) u32 {
    return (peek(one, reg.status) >> status_state_shift) & 0xf;
}

/// What halted the engine, as the status carries it.
fn halt(one: *Glacier) u32 {
    return (peek(one, reg.status) >> status_code_shift) & 0xff;
}

test "the engine says which card it is" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // A driver reads this first and stops if it is anything else, so the whole model rests on it.
    try testing.expectEqual(id, peek(&one, reg.id));

    // Nothing has run, and the queue is empty, which is what the free count says.
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.control));
    try testing.expectEqual(@as(u32, queue_depth) << status_free_shift, peek(&one, reg.status));
}

test "a transfer to the host carries the fabric into guest memory" {
    var fixture: Fixture = .{};
    @memcpy(fixture.fabric_bytes[0..8], &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 });
    var one = fixture.card();

    arm(&one);
    // In bytes, not words. A model that took words here would move four times what was asked.
    push(&one, Fixture.host_at, Fixture.fabric_at, 8, true, 0x1234);

    try testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4, 5, 6, 7, 8 }, fixture.host_bytes[0..8]);

    // The tail names the slot the next record goes into, and the record carries the cookie of the
    // descriptor it answers. A driver reads both before it believes the data.
    try testing.expectEqual(@as(u32, 1), peek(&one, reg.ring_tail));
    const answer = recordAt(&fixture, 0);
    try testing.expectEqual(@as(u32, 0x1234), answer.cookie);
    try testing.expectEqual(Failure.none, answer.code);
    try testing.expectEqual(@as(u32, 8), answer.moved);

    try testing.expectEqual(@as(u32, 0), peek(&one, reg.status) & status_halted);
    try testing.expectEqual(cause_done, peek(&one, reg.irq_cause));
}

test "a transfer from the host carries guest memory into the fabric" {
    var fixture: Fixture = .{};
    @memcpy(fixture.host_bytes[0..4], &[_]u8{ 0xde, 0xad, 0xbe, 0xef });
    var one = fixture.card();

    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at + 0x10, 4, false, 1);

    try testing.expectEqualSlices(
        u8,
        &[_]u8{ 0xde, 0xad, 0xbe, 0xef },
        fixture.fabric_bytes[0x10..0x14],
    );
    try testing.expectEqual(@as(u32, 4), recordAt(&fixture, 0).moved);
}

test "a transfer of nothing is refused and says why" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at, 0, false, 7);

    // A refused descriptor gets a record with its code, and then the engine halts. A driver that
    // read the ring and not the status would see the record and miss the halt.
    const answer = recordAt(&fixture, 0);
    try testing.expectEqual(Failure.zero_length, answer.code);
    try testing.expectEqual(@as(u32, 7), answer.cookie);
    try testing.expectEqual(status_halted, peek(&one, reg.status) & status_halted);
    try testing.expectEqual(@as(u32, @backingInt(Failure.zero_length)), halt(&one));
    try testing.expectEqual(cause_error, peek(&one, reg.irq_cause));
    try testing.expectEqual(@as(u64, 1), one.transfers);
}

test "a descriptor is refused by the first thing wrong with it" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // An address that is not a multiple of four. The engine looks at this before anything else,
    // so a descriptor that is wrong in two ways reports this one.
    arm(&one);
    push(&one, Fixture.host_at + 2, Fixture.fabric_at, 0, false, 1);
    try testing.expectEqual(Failure.alignment, recordAt(&fixture, 0).code);

    // A local address with a high word, which this fabric has nowhere to put.
    arm(&one);
    push(&one, Fixture.host_at, (@as(u64, 1) << 32) | Fixture.fabric_at, 4, false, 2);
    try testing.expectEqual(Failure.local_range, recordAt(&fixture, 0).code);

    // A host range that would cross the top of the address space.
    arm(&one);
    push(&one, 0xFFFF_FFFF_FFFF_FFFC, Fixture.fabric_at, 8, false, 3);
    try testing.expectEqual(Failure.host_range, recordAt(&fixture, 0).code);
}

test "a transfer that runs off the fabric stops where it ran out" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    arm(&one);
    // The last word of the fabric, and two words asked for.
    push(&one, Fixture.host_at, Fixture.fabric_at + fixture.fabric_bytes.len - 4, 8, true, 9);

    const answer = recordAt(&fixture, 0);
    try testing.expectEqual(Failure.fabric, answer.code);
    // One word landed before it ran out, and the record says so rather than reading as the length
    // that was asked for.
    try testing.expectEqual(@as(u32, 4), answer.moved);
}

test "memory that does not answer silences the whole fabric after one access" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.memory_answers = false;

    // The device table answers while the memory has not been touched, which is how far the board
    // got: a link that trained, an endpoint that enumerated and a table that read back.
    arm(&one);
    push(&one, Fixture.host_at, fabric_table_at, 4, true, 1);
    try testing.expectEqual(Failure.none, recordAt(&fixture, 0).code);

    // The first word of memory halts and moves nothing.
    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at, 8, true, 2);
    const first = recordAt(&fixture, 0);
    try testing.expectEqual(Failure.fabric_timeout, first.code);
    try testing.expectEqual(@as(u32, 0), first.moved);

    // And it took the table with it. A reset of the engine does not bring it back, because the
    // board's other slaves did not come back either.
    arm(&one);
    push(&one, Fixture.host_at, fabric_table_at, 4, true, 3);
    try testing.expectEqual(Failure.fabric_timeout, recordAt(&fixture, 0).code);

    // A write never reached the memory, so what was there is what is still there.
    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at, 8, false, 4);
    try testing.expectEqual(Failure.fabric_timeout, recordAt(&fixture, 0).code);
    try testing.expectEqual(@as(u8, 0), fixture.fabric_bytes[0]);
}

test "a card whose memory answers is not silenced by reading it" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at, 8, true, 1);
    try testing.expectEqual(Failure.none, recordAt(&fixture, 0).code);
    try testing.expectEqual(false, one.fabric_quiet);
}

test "a board carries the memory and the blocks its design gives it" {
    // `devices.nix` and the generated design are what these answer to. A board carries far more
    // memory than the window shows, and the blocks are low peripherals beside the table and the
    // core rather than anything above the window.
    const ax = Build.ax7203;
    try testing.expectEqual(@as(u64, 1024 * 1024 * 1024), ax.dram);
    try testing.expectEqual(@as(u64, 32 * 1024 * 1024), ax.window.len);
    try testing.expectEqual(@as(u64, 1024 * 1024 * 1024), ax.fabricSize());

    const kc = Build.kc705;
    try testing.expectEqual(@as(u64, 512 * 1024 * 1024), kc.dram);
    try testing.expectEqual(@as(u64, 32 * 1024 * 1024), kc.window.len);

    // The four block addresses the generator writes, which a driver reads out of the table.
    try testing.expectEqual(@as(u64, 0x1000_1000), fabric_table_at);
    try testing.expectEqual(@as(u64, 0x1000_3000), ax.displayAt());
    try testing.expectEqual(@as(u64, 0x1000_5000), ax.poolAt());
    try testing.expectEqual(@as(u64, 0x1001_0000), core_window_at);

    // Every board names the same ones, because one generator places them.
    try testing.expectEqual(ax.displayAt(), kc.displayAt());
    try testing.expectEqual(ax.poolAt(), Build.prototype.poolAt());

    // The pool reaches past the window, into memory only the engine answers for.
    const pool = ax.pool.?;
    try testing.expectEqual(true, pool.at + pool.len > ax.window.at + ax.window.len);

    // A warp spills into its scratch, so a pool that reached it would hand out memory a kernel is
    // already using. Every board keeps the two apart.
    for ([_]Build{ ax, kc, Build.prototype }) |shape| {
        const each = shape.pool orelse continue;
        try testing.expectEqual(true, each.at + each.len <= shape.scratchAt());
    }
}

test "a board with workgroup memory answers there, and one without it does not" {
    // `devices.nix` gives `shared:0x10006000:16K` to the kc705 and to the ulx3s. The ax7203 puts
    // its raster block at that address instead, so it has none, and a shader that wants workgroup
    // memory is refused on it rather than handed something that is not there.
    const kc = Build.kc705;
    try testing.expectEqual(@as(u64, 0x1000_6000), kc.shared.?.at);
    try testing.expectEqual(@as(usize, 16 * 1024), kc.sharedBytes());
    try testing.expectEqual(@as(?Aperture, null), Build.ax7203.shared);
    try testing.expectEqual(@as(usize, 0), Build.ax7203.sharedBytes());

    var fixture: Fixture = .{};
    var room: [16 * 1024]u8 = @splat(0);
    var one = kc.card(.{ .memory = &fixture.memory, .fabric = &.{}, .shared = &room });

    // Plain memory: what a warp writes there is what the next one reads, which is the whole of
    // what makes it shared.
    try testing.expectEqual(true, one.fabricWrite(0x1000_6000, 0xcafe));
    try testing.expectEqual(@as(u32, 0xcafe), one.fabricRead(0x1000_6000).?);
    try testing.expectEqual(true, one.fabricWrite(0x1000_9ffc, 1));
    try testing.expectEqual(@as(u32, 1), one.fabricRead(0x1000_9ffc).?);

    // And it ends where the board says. The word past it is nobody's.
    try testing.expectEqual(@as(?u32, null), one.fabricRead(0x1000_a000));
}

test "the memory block says whether the controller calibrated" {
    const shape = Build.prototype;
    var fixture: Fixture = .{};
    var one = shape.card(.{ .memory = &fixture.memory, .fabric = &.{} });

    // A controller whose memory answers: wired, started, calibrated, one pass.
    try testing.expectEqual(@as(u32, 0x0100000B), one.poolWord(one.pool_at + dram_status_at).?);

    // And one whose memory does not: wired and started, calibrating still, well past one pass. A
    // driver reads this and fails the probe without touching memory, so no transfer halts.
    one.memory_answers = false;
    const stuck = one.poolWord(one.pool_at + dram_status_at).?;
    try testing.expectEqual(dram_present | dram_init_done, stuck & 0xff);
    try testing.expectEqual(@as(u32, 0), stuck & dram_cal_done);
    try testing.expectEqual(@as(u32, 0), stuck & dram_cal_failed);
    try testing.expectEqual(true, stuck >> dram_attempts_shift > 1);
    try testing.expectEqual(false, one.fabric_quiet);
}

test "a board takes memory that does not answer" {
    const quiet = try Build.parse("board=chenega-v1-ax7203,deaf-memory");
    try testing.expectEqual(false, quiet.memory_answers);
    // A board says nothing about this, so the memory answers unless a caller asks otherwise.
    const normal = try Build.parse("board=chenega-v1-ax7203");
    try testing.expectEqual(true, normal.memory_answers);
}

test "a transfer to memory the guest does not have is a completion that never came back" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // An address no region covers. The card cannot place the word, which on the wire is a
    // completion with a status rather than a fabric error.
    arm(&one);
    push(&one, 0x1000_0000, Fixture.fabric_at, 4, true, 1);

    const answer = recordAt(&fixture, 0);
    try testing.expectEqual(Failure.completion, answer.code);
    try testing.expectEqual(@as(u32, 0), answer.moved);
}

test "a reset clears the halt a refused descriptor left" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at, 0, false, 1);
    try testing.expectEqual(status_halted, peek(&one, reg.status) & status_halted);

    // A halted engine takes no descriptor, so this one waits in the queue and never runs.
    push(&one, Fixture.host_at, Fixture.fabric_at, 4, true, 2);
    try testing.expectEqual(@as(u64, 1), one.transfers);

    // What a driver's own recovery does: reset, arm the ring again, enable. The reset empties the
    // queue, so the descriptor the halted engine would not take is gone rather than run late.
    arm(&one);
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.status) & status_halted);
    try testing.expectEqual(@as(u32, 0), halt(&one));
    try testing.expectEqual(@as(u64, 1), one.transfers);
    try testing.expectEqual(@as(u64, 2), one.resets);
}

test "the queue holds a descriptor the engine is not enabled for" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    put(&one, reg.ring_low, Fixture.ring_at);
    put(&one, reg.ring_log2, Fixture.ring_log2);

    // Committed before the enable. The hardware queues it rather than dropping it, so the free
    // count falls and the engine reads as busy with nothing run.
    push(&one, Fixture.host_at, Fixture.fabric_at, 4, true, 1);
    try testing.expectEqual(@as(u64, 0), one.transfers);
    try testing.expectEqual(status_busy, peek(&one, reg.status) & status_busy);
    try testing.expectEqual(state_load, engineState(&one));
    try testing.expectEqual(@as(u32, queue_depth - 1), peek(&one, reg.status) >> status_free_shift);

    // Two is the whole queue, and a third commit is lost with the overflow bit to say so.
    push(&one, Fixture.host_at + 8, Fixture.fabric_at + 8, 4, true, 2);
    push(&one, Fixture.host_at + 16, Fixture.fabric_at + 16, 4, true, 3);
    try testing.expectEqual(status_overflow, peek(&one, reg.status) & status_overflow);

    // The enable runs what the queue holds, in the order it was committed.
    put(&one, reg.control, control_enable);
    try testing.expectEqual(@as(u64, 2), one.transfers);
    try testing.expectEqual(@as(u32, 1), recordAt(&fixture, 0).cookie);
    try testing.expectEqual(@as(u32, 2), recordAt(&fixture, 1).cookie);
    try testing.expectEqual(state_idle, engineState(&one));
}

test "a ring with no room stops the engine with the transfer already done" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // Two slots, which hold one record: a tail that caught the head would read as a ring with
    // nothing in it.
    put(&one, reg.control, control_engine_reset);
    put(&one, reg.ring_low, Fixture.ring_at);
    put(&one, reg.ring_log2, 1);
    put(&one, reg.control, control_enable);

    push(&one, Fixture.host_at, Fixture.fabric_at, 4, true, 1);
    try testing.expectEqual(@as(u32, 1), peek(&one, reg.ring_tail));

    // The next descriptor moves its data and then waits, because its record has nowhere to go.
    // The engine is waiting rather than failing, so nothing is halted.
    push(&one, Fixture.host_at + 8, Fixture.fabric_at + 8, 4, true, 2);
    try testing.expectEqual(@as(u32, 1), peek(&one, reg.ring_tail));
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.status) & status_halted);
    try testing.expectEqual(state_record_wait, engineState(&one));

    // The driver freeing the slot it has read lets the record land.
    put(&one, reg.ring_head, 1);
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.ring_tail));
    try testing.expectEqual(@as(u32, 2), recordAt(&fixture, 1).cookie);
    try testing.expectEqual(state_idle, engineState(&one));
}

test "a ring the engine cannot write halts it with no record" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // Enabled with no ring armed. A log of zero is not a ring, so the engine halts with that code
    // and writes nothing: a driver that waited for the tail alone would wait for ever.
    put(&one, reg.control, control_enable);
    push(&one, Fixture.host_at, Fixture.fabric_at, 4, true, 1);

    try testing.expectEqual(status_halted, peek(&one, reg.status) & status_halted);
    try testing.expectEqual(@as(u32, @backingInt(Failure.cpl_ring)), halt(&one));
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.ring_tail));
    try testing.expectEqual(@as(u32, 0), recordAt(&fixture, 0).cookie);
}

test "the push registers give back the descriptor a driver staged" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    put(&one, reg.push + 4 * desc.cookie, 0xabcd);
    try testing.expectEqual(@as(u32, 0xabcd), peek(&one, reg.push + 4 * desc.cookie));
    // The commit is not one of them, and a read of it answers zero.
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.push_commit));
}

test "the ring base keeps only the address the engine will write to" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // The low four bits of the base are always zero. A driver reads the base back to tell a ring
    // the engine took from one it dropped, so a model that gave back the address it was asked for
    // would pass a driver that should have refused the card.
    put(&one, reg.ring_low, Fixture.ring_at + 8);
    try testing.expectEqual(@as(u32, Fixture.ring_at), peek(&one, reg.ring_low));
}

test "the option rom counters are built for a card wired to its bridge" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // No wire, no counters, and caps says so rather than reading as a card whose firmware never
    // looked at the rom.
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.caps) & caps_rom_status);
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.rom_status));

    var served: u64 = 3;
    one.rom_reads = &served;
    try testing.expectEqual(caps_rom_status, peek(&one, reg.caps) & caps_rom_status);
    // Every read the bridge served was answered inside the access, so the two halves count the
    // same accesses.
    try testing.expectEqual(@as(u32, 3 | 3 << 16), peek(&one, reg.rom_status));
}

test "the reset counters are not built, so a driver reads zeros" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // No model can send a reset that reaches a phy. A driver reads zeros here as gateware built
    // without the counters and goes on, which is why the caps bit stays clear.
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.caps) & caps_reset_status);
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.reset_counts));
    try testing.expectEqual(@as(u32, 0), peek(&one, reg.phy_status));
}

test "a card with nothing to describe has no table at all" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // A window of zeros is what a driver reads as no table, and it falls back rather than
    // refusing, so this is a valid build of the card and not a broken one.
    try testing.expectEqual(@as(u32, 0), peek(&one, table_at));
    try testing.expectEqual(@as(u32, 0), peek(&one, table_at + 0x08));
}

test "the table names the window the region covers" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x20_0000 };

    try testing.expectEqual(table_id, peek(&one, table_at));
    try testing.expectEqual(table_version, peek(&one, table_at + 0x04));
    try testing.expectEqual(@as(u32, 1), peek(&one, table_at + 0x08));
    // The stride is in the header because a driver reads it rather than assuming it.
    try testing.expectEqual(@as(u32, entry_stride), peek(&one, table_at + 0x0c));

    const first = table_at + entries_at;
    try testing.expectEqual(window_kind, peek(&one, first));
    try testing.expectEqual(@as(u32, Fixture.fabric_at), peek(&one, first + 0x04));
    try testing.expectEqual(@as(u32, 0x20_0000), peek(&one, first + 0x08));
    // The window uses neither the instance number nor the storage bit.
    try testing.expectEqual(@as(u32, 0), peek(&one, first + 0x0c));

    // The driver takes the aperture size from the entry and never sizes the region, so the two
    // come from one place here. A card whose entry and region disagreed would publish an address
    // whose last rows land outside the region.
    const described = one.function(.{ .device = 1 });
    try testing.expectEqual(@as(u64, 0x20_0000), described.regions[window_region].size);
    try testing.expectEqual(true, described.regions[window_region].prefetchable);
}

test "the fabric serves the table at the address a reader has compiled in" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = fixture.fabric_bytes.len };

    // A reader whose link holds no table of its own has this address and nothing else, so it
    // reads the copy the fabric serves, through the engine like everything else out there.
    arm(&one);
    try testing.expectEqual(table_id, through(&one, &fixture, fabric_table_at));
    try testing.expectEqual(
        peek(&one, table_at + 0x08),
        through(&one, &fixture, fabric_table_at + 0x08),
    );

    // Read only wherever it is served: a write is taken, and the words do not change.
    std.mem.writeInt(u32, fixture.host_bytes[0..4], 0, .little);
    push(&one, Fixture.host_at, fabric_table_at, 4, false, 9);
    try testing.expectEqual(Failure.none, recordAt(&fixture, 2).code);
    try testing.expectEqual(table_id, through(&one, &fixture, fabric_table_at));
}
test "the second entry is past the first, at the stride the header gives" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x1000 };

    // One entry, so the slot after it reads as nothing. A driver reads the count and stops, and a
    // model that answered here would hand it a second window it does not have.
    try testing.expectEqual(@as(u32, 0), peek(&one, table_at + entries_at + entry_stride));
}

test "the window is fabric memory the guest reaches without the engine" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = fixture.fabric_bytes.len };

    var handler = one.regions();
    handler.vtable.write(handler.ctx, window_region, 0x10, .word, 0x1234_5678);

    // Written straight into the card's memory, which is what lets a frame buffer be painted by
    // the guest rather than carried a word at a time.
    try testing.expectEqual(@as(u32, 0x1234_5678), std.mem.readInt(u32, fixture.fabric_bytes[0x10..0x14], .little));
    try testing.expectEqual(@as(u64, 0x1234_5678), handler.vtable.read(handler.ctx, window_region, 0x10, .word));

    // And the engine sees the same bytes, because there is one fabric and two ways to it.
    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at + 0x10, 4, true, 1);
    try testing.expectEqual(@as(u32, 0x1234_5678), std.mem.readInt(u32, fixture.host_bytes[0..4], .little));
}

test "an access past the end of the window reaches no fabric" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    // A window larger than the fabric behind it, which is a card built wrong rather than a guest
    // being wrong. The guest still chooses the address, so it is counted and not refused.
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x1000 };

    var handler = one.regions();
    handler.vtable.write(handler.ctx, window_region, 0x800, .word, 0xffff_ffff);
    try testing.expectEqual(@as(u64, 0), handler.vtable.read(handler.ctx, window_region, 0x800, .word));
    try testing.expectEqual(@as(u64, 8), one.strayed);
}

test "the card reports the identity the hardware does" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    const described = one.function(.{ .device = 1 });

    try testing.expectEqual(vendor, described.vendor);
    try testing.expectEqual(model, described.device);
    try testing.expectEqual(@as(u64, registers_size), described.regions[0].size);

    // A card built without an image declares no rom, because a rom that reads as zeros is one
    // firmware tries to run.
    try testing.expectEqual(@as(u32, 0), described.rom_size);

    one.rom = &[_]u8{ 0x55, 0xaa };
    const with_rom = one.function(.{ .device = 1 });
    try testing.expectEqual(@as(u32, rom_size), with_rom.rom_size);
}

test "the table names the display block beside the window" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x20_0000 };
    one.display = prototype_display;
    one.display_at = Fixture.fabric_at + 0x20_0000;

    try testing.expectEqual(@as(u32, 2), peek(&one, table_at + 0x08));

    const second = table_at + entries_at + entry_stride;
    try testing.expectEqual(display_kind, peek(&one, second));
    try testing.expectEqual(@as(u32, Fixture.fabric_at + 0x20_0000), peek(&one, second + 0x04));
}

/// Read one word of the fabric the way a driver does: a transfer of one word into guest memory,
/// then the word out of there. Eighteen of these is what enumerating a display costs.
fn through(one: *Glacier, fixture: *Fixture, at: u64) u32 {
    push(one, Fixture.host_at, at, 4, true, 1);
    // The driver frees the slot it has read, which is what keeps the ring from filling.
    put(one, reg.ring_head, peek(one, reg.ring_tail));
    return std.mem.readInt(u32, fixture.host_bytes[0..4], .little);
}

test "a driver finds the display through the engine, a word at a time" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    const block = Fixture.fabric_at + 0x20;
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x20 };
    one.display = prototype_display;
    one.display_at = block;
    arm(&one);

    // The header first. A driver that reads another fourcc here has found no display block, and
    // one that reads another version refuses rather than guessing the layout.
    try testing.expectEqual(display_kind, through(&one, &fixture, block));
    try testing.expectEqual(display_version, through(&one, &fixture, block + 0x04));
    try testing.expectEqual(@as(u32, 1), through(&one, &fixture, block + 0x08));
    try testing.expectEqual(@as(u32, display_stride), through(&one, &fixture, block + 0x0c));
    // Enabled by index, and nothing has underrun because nothing scans out.
    try testing.expectEqual(@as(u32, 1), through(&one, &fixture, block + 0x10));
    try testing.expectEqual(@as(u32, 0), through(&one, &fixture, block + 0x14));

    // Then the display itself.
    const display = block + displays_at;
    try testing.expectEqual(@as(u32, 640), through(&one, &fixture, display + 0x10));
    try testing.expectEqual(@as(u32, 480), through(&one, &fixture, display + 0x14));
    try testing.expectEqual(@as(u32, Fixture.fabric_at), through(&one, &fixture, display + 0x1c));
    try testing.expectEqual(xr24, through(&one, &fixture, display + 0x28));
    try testing.expectEqual(@as(u32, 2560), through(&one, &fixture, display + 0x2c));

    // Nothing routes sideband pins here, and no frame has begun.
    try testing.expectEqual(@as(u32, 0), through(&one, &fixture, display + 0x24));
    try testing.expectEqual(@as(u32, 0), through(&one, &fixture, display + 0x30));
}

test "the frame counter answers the frames the machine said began" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    const block = Fixture.fabric_at + 0x20;
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x20 };
    one.display = prototype_display;
    one.display_at = block;
    const display = block + displays_at;
    arm(&one);

    // A card nobody is running answers zero, however long a guest waits on it.
    try testing.expectEqual(@as(u32, 0), through(&one, &fixture, display + 0x30));
    one.frame();
    one.frame();
    try testing.expectEqual(@as(u32, 2), through(&one, &fixture, display + 0x30));
}

test "the display registers are not memory, so nothing writes over the geometry" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    const block = Fixture.fabric_at + 0x20;
    one.display = prototype_display;
    one.display_at = block;

    @memcpy(fixture.host_bytes[0..4], &[_]u8{ 0, 0, 0, 0 });
    arm(&one);
    push(&one, Fixture.host_at, block + displays_at + 0x10, 4, false, 1);

    // The transfer is taken, because the fabric answered it. The width still reads as the width.
    try testing.expectEqual(Failure.none, recordAt(&fixture, 0).code);
    try testing.expectEqual(@as(u32, 4), recordAt(&fixture, 0).moved);
    try testing.expectEqual(@as(u32, 640), through(&one, &fixture, block + displays_at + 0x10));
}

test "a window one byte short of the last row is refused" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.display = prototype_display;

    // Pitch times height. Six hundred and forty by four hundred and eighty at four bytes a pixel
    // and no padding comes to this, and one byte less is refused.
    const needed = 2560 * 480;
    try testing.expectEqual(@as(u64, 1_228_800), needed);

    one.aperture = .{ .at = Fixture.fabric_at, .len = needed };
    try testing.expectEqual(true, one.covers());

    one.aperture = .{ .at = Fixture.fabric_at, .len = needed - 1 };
    try testing.expectEqual(false, one.covers());

    // A row with padding in it needs the padding as well, including on the last row. A window
    // sized from the width rather than the pitch is short by that much, which is the mistake this
    // exists to catch.
    var padded = prototype_display;
    padded.pitch = 2816;
    one.display = padded;
    one.aperture = .{ .at = Fixture.fabric_at, .len = 640 * 4 * 480 };
    try testing.expectEqual(false, one.covers());
    one.aperture = .{ .at = Fixture.fabric_at, .len = 2816 * 480 };
    try testing.expectEqual(true, one.covers());
}

test "a frame buffer the window does not start at is measured from where it sits" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    var moved = prototype_display;
    moved.framebuffer = Fixture.fabric_at + 0x1000;
    one.display = moved;

    // The rows start a page into the window, so the window needs that page as well.
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x1000 + 2560 * 480 };
    try testing.expectEqual(true, one.covers());
    one.aperture = .{ .at = Fixture.fabric_at, .len = 2560 * 480 };
    try testing.expectEqual(false, one.covers());

    // And a frame buffer below the window is not inside it however large the window is.
    moved.framebuffer = Fixture.fabric_at - 4;
    one.display = moved;
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x20_0000 };
    try testing.expectEqual(false, one.covers());
}

test "a card with no display and no window covers nothing" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // A build with no aperture publishes no address at all, which is a card a driver passes over
    // rather than one it refuses.
    try testing.expectEqual(false, one.covers());
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x20_0000 };
    try testing.expectEqual(false, one.covers());
}

test "an address at the top of the address space is refused rather than wrapped" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // The guest chooses both addresses and the length. A host range that would cross the top of
    // the address space is refused before the engine moves anything, rather than wrapping into a
    // low address that answers.
    arm(&one);
    push(&one, 0xFFFF_FFFF_FFFF_FFFC, Fixture.fabric_at, 8, true, 1);

    try testing.expectEqual(Failure.host_range, recordAt(&fixture, 0).code);
    try testing.expectEqual(@as(u32, 0), recordAt(&fixture, 0).moved);

    // And the fabric end, on a card whose memory starts at zero, which is the one a guest can
    // reach. The end of the range is checked against the width of the fabric's own addresses,
    // because adding four to this offset wraps, passes a bounds test it should have failed, and
    // reads a long way outside the card's memory.
    var low: Glacier = .{ .memory = &fixture.memory, .fabric = &fixture.fabric_bytes };
    arm(&low);
    push(&low, Fixture.host_at, 0xFFFF_FFFC, 4, true, 2);

    try testing.expectEqual(Failure.local_range, recordAt(&fixture, 0).code);
    try testing.expectEqual(@as(u32, 0), recordAt(&fixture, 0).moved);
}

test "the card says how far a driver got with it" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    const block = Fixture.fabric_at + 0x20_0000;
    one.aperture = .{ .at = Fixture.fabric_at, .len = 0x20_0000 };
    one.display = prototype_display;
    one.display_at = block;
    arm(&one);

    // Nothing has been asked of it yet, so every one of these says nothing happened.
    try testing.expectEqual(@as(u64, 0), one.table_reads);
    try testing.expectEqual(@as(u64, 0), one.mode_selects);
    try testing.expectEqual(@as(u64, 0), one.painted);

    // A driver that reads the table and finds the word that names it was given the addresses this
    // card reports. One that read nothing and worked anyway was built with addresses of its own,
    // which is passing for the wrong reason.
    try testing.expectEqual(table_id, peek(&one, table_at));
    try testing.expectEqual(@as(u64, 1), one.table_found);
    try std.testing.expect(one.table_reads > 0);

    // The mode select, which only firmware asking the driver for a mode reaches.
    var handler = one.regions();
    _ = through(&one, &fixture, block + displays_at + 0x08);
    try testing.expectEqual(@as(u64, 0), one.mode_selects);
    push(&one, Fixture.host_at, block + displays_at + 0x08, 4, false, 1);
    try testing.expectEqual(@as(u64, 1), one.mode_selects);

    // Pixels: bytes inside the frame buffer, and bytes in the aperture outside it. A mode small
    // enough to see both sides of the boundary, since a whole screen of the real one is more
    // fabric than this fixture has.
    var small = prototype_display;
    small.width = 4;
    small.height = 2;
    small.pitch = 16;
    one.display = small;

    const rows = @as(u64, small.pitch) * small.height;
    handler.vtable.write(handler.ctx, window_region, 0, .word, 0x00ff_00ff);

    // Through the window, so this is something other than the driver painting into the address
    // the driver published. The engine's own painting is counted apart from it.
    try testing.expectEqual(@as(u64, 4), one.painted_through_window);
    try testing.expectEqual(@as(u64, 0), one.painted);
    try testing.expectEqual(@as(u64, 0), one.outside_framebuffer);

    // One word past the last row, which is the aperture and not the screen. A driver painting
    // here is painting where it should not.
    handler.vtable.write(handler.ctx, window_region, rows, .word, 0);
    try testing.expectEqual(@as(u64, 4), one.painted_through_window);
    try testing.expectEqual(@as(u64, 4), one.outside_framebuffer);

    // And the last word of the screen is still the screen, so the boundary is where the rows end
    // and not a word either side of it.
    handler.vtable.write(handler.ctx, window_region, rows - 4, .word, 0);
    try testing.expectEqual(@as(u64, 8), one.painted_through_window);
    try testing.expectEqual(@as(u64, 4), one.outside_framebuffer);

    // The engine writing the same place is the driver painting, and counts on its own side.
    @memcpy(fixture.host_bytes[0..4], &[_]u8{ 1, 2, 3, 4 });
    push(&one, Fixture.host_at, small.framebuffer, 4, false, 2);
    try testing.expectEqual(@as(u64, 4), one.painted);
    try testing.expectEqual(@as(u64, 8), one.painted_through_window);
}

/// Collects what the card was asked to do, so a test can look at it afterwards.
const Notebook = struct {
    transfers: usize = 0,
    modes: usize = 0,
    last_local: u64 = 0,
    last_mode: u32 = 0xffff_ffff,

    fn watcher(self: *Notebook) Watcher {
        return .{ .ctx = self, .saw = Notebook.saw };
    }

    fn saw(ctx: *anyopaque, what: Event) void {
        const self: *Notebook = @ptrCast(@alignCast(ctx));
        switch (what) {
            .transfer => |one| {
                self.transfers += 1;
                self.last_local = one.local;
            },
            .mode => |one| {
                self.modes += 1;
                self.last_mode = one.value;
            },
        }
    }
};

test "a watcher is told what the card was asked to do, in order" {
    var fixture: Fixture = .{};
    var notebook: Notebook = .{};
    var one = fixture.card();
    const block = Fixture.fabric_at + 0x20;
    one.display = prototype_display;
    one.display_at = block;
    one.watching = notebook.watcher();
    arm(&one);

    // One transfer, with where it went and how far it got.
    _ = through(&one, &fixture, block + 0x10);
    try testing.expectEqual(@as(usize, 1), notebook.transfers);
    try testing.expectEqual(block + 0x10, notebook.last_local);

    // And a mode, which is the one thing in the block a driver writes.
    push(&one, Fixture.host_at, block + displays_at + 0x08, 4, false, 2);
    try testing.expectEqual(@as(usize, 1), notebook.modes);

    // A transfer that failed is still a transfer, and says how far it got before it did.
    push(&one, Fixture.host_at, block + displays_at + 0x08, 0, false, 3);
    try testing.expectEqual(@as(usize, 3), notebook.transfers);
}

test "a card nobody is watching tells nothing and works the same" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    arm(&one);

    // No watcher, which is how a guest runs when nobody asked for a trace.
    try testing.expectEqual(@as(?Watcher, null), one.watching);
    _ = through(&one, &fixture, Fixture.fabric_at);
    try testing.expectEqual(@as(u64, 1), one.transfers);
}

/// Say that a frame has begun, which is what the display's counter counts.
///
/// A card with no display takes this and keeps nothing, because a counter nobody can read is not
/// worth a case of its own at the call site.
pub fn frame(self: *Glacier) void {
    // A base a driver wrote during the last frame takes effect here, which is where the gateware
    // takes it.
    if (self.pending_scanout) |next| {
        if (self.display) |*shown| shown.framebuffer = next;
        self.pending_scanout = null;
    }
    self.frames += 1;
}

/// The bytes of the frame buffer as the card holds them, or nothing where this card has no
/// display, no window, or a window that does not cover every row.
///
/// Whoever wants a picture of the screen takes it from here and makes one: what the pixels mean is
/// the format the display reports, and turning that into a file is not a device's work.
/// Whoever can give the guest the window as memory instead of as a region that traps.
///
/// A word at a time through a trap costs a guest more than a megabyte a second, and a frame is
/// three megabytes, so a card whose window only traps is one no renderer can use. The card cannot
/// do this itself: where its window sits in the guest is the guest's to choose, and only the
/// runner can turn host memory into guest memory.
pub const Memoryise = struct {
    ctx: *anyopaque,
    now: *const fn (ctx: *anyopaque) void,
};

pub fn screen(self: *const Glacier) ?[]const u8 {
    if (!self.covers()) return null;
    const shown = self.display orelse return null;
    if (shown.framebuffer < self.fabric_at) return null;

    const within = shown.framebuffer - self.fabric_at;
    const needed = @as(u64, shown.pitch) * shown.height;
    if (within + needed > self.fabric.len) return null;
    return self.fabric[@intCast(within)..][0..@intCast(needed)];
}

test "the screen is the rows of the frame buffer, or nothing where there is no screen" {
    var fixture: Fixture = .{};
    var one = fixture.card();

    // No display and no window, so there is nothing to take a picture of.
    try testing.expectEqual(@as(?[]const u8, null), one.screen());

    var small = prototype_display;
    small.width = 4;
    small.height = 2;
    small.pitch = 16;
    one.display = small;
    one.aperture = .{ .at = Fixture.fabric_at, .len = 32 };

    const taken = one.screen().?;
    try testing.expectEqual(@as(usize, 32), taken.len);

    // What the guest painted is what a picture of it holds.
    var handler = one.regions();
    handler.vtable.write(handler.ctx, window_region, 0, .word, 0x0011_2233);
    try testing.expectEqual(@as(u8, 0x33), taken[0]);

    // A card whose fabric is shorter than the rows has no whole screen to hand over, which is a
    // card built wrong rather than a guest being wrong.
    one.display = prototype_display;
    try testing.expectEqual(@as(?[]const u8, null), one.screen());
}

test "a frame buffer painted through the bridge lands in the fabric the display scans" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = fixture.fabric_bytes.len };
    // A mode the size of the fixture's fabric, so the whole path fits in sixty four bytes.
    one.display = .{ .width = 4, .height = 2, .pitch = 16, .framebuffer = Fixture.fabric_at };
    one.display_at = Fixture.fabric_at + 0x1000;
    try testing.expectEqual(true, one.covers());

    var host: PciHost = .{};
    try testing.expectEqual(true, host.add(one.function(.{ .device = 1 })));

    const window_base: u64 = 0x1000_0000;
    var config = host.device(0);
    var window: PciHost.Window = .{ .host = &host, .at = window_base };
    var memory = window.device(0x1_0000);

    // What firmware does: place both regions, then set memory space enable.
    const slot: u64 = @as(u64, 1) << 15;
    config.vtable.write(config.ctx, slot | 0x10, .word, @intCast(window_base));
    config.vtable.write(config.ctx, slot | 0x18, .word, @intCast(window_base + 0x1000));
    config.vtable.write(config.ctx, slot | 0x04, .half, 0x02);

    // One pixel, painted the way firmware and an operating system paint one: a store into the
    // address the driver published, with no engine involved.
    memory.vtable.write(memory.ctx, 0x1000, .word, 0xffff_ffff);
    try testing.expectEqual(@as(u32, 0xffff_ffff), std.mem.readInt(u32, fixture.fabric_bytes[0..4], .little));
    try testing.expectEqual(@as(u64, 4), one.painted_through_window);
    try testing.expectEqual(@as(u64, 0), host.unclaimed);
    try testing.expectEqual(@as(u64, 0), host.refused);

    // The engine carries the same bytes out, which is the memory the display block scans.
    arm(&one);
    push(&one, Fixture.host_at, Fixture.fabric_at, 4, true, 1);
    try testing.expectEqual(@as(u32, 0xffff_ffff), std.mem.readInt(u32, fixture.host_bytes[0..4], .little));

    // The same store with the card switched off reaches nothing: a guest that paints into an
    // address whose card is off reads its writes back as all ones and sees a black screen.
    config.vtable.write(config.ctx, slot | 0x04, .half, 0x00);
    memory.vtable.write(memory.ctx, 0x1004, .word, 0xffff_ffff);
    try testing.expectEqual(@as(u64, 0xFFFF_FFFF), memory.vtable.read(memory.ctx, 0x1004, .word));
    try testing.expectEqual(@as(u64, 4), one.painted_through_window);
    try testing.expectEqual(@as(u64, 2), host.refused);
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, fixture.fabric_bytes[4..8], .little));
}

test "the table names the memory a driver may hand out" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = prototype_window_size };
    one.display = prototype_display;
    one.display_at = Fixture.fabric_at + prototype_window_size;
    one.pool_at = Fixture.fabric_at + prototype_window_size + 0x1000;
    one.pool = prototype_pool;

    // Three entries, and the pool is the third.
    try testing.expectEqual(@as(u32, 3), peek(&one, table_at + 0x08));
    const third = table_at + entries_at + 2 * entry_stride;
    try testing.expectEqual(memory_kind, peek(&one, third));
    try testing.expectEqual(@as(u32, @truncate(one.pool_at)), peek(&one, third + 0x04));
    try testing.expectEqual(@as(u32, ranges_at + range_stride), peek(&one, third + 0x08));

    // The block itself answers through the engine, which is the only way a driver reaches it: it
    // sits past the window, so nothing painting a frame buffer can reach these words.
    arm(&one);
    push(&one, Fixture.host_at, one.pool_at, 16, true, 1);
    try testing.expectEqual(memory_kind, std.mem.readInt(u32, fixture.host_bytes[0x00..0x04], .little));
    try testing.expectEqual(memory_version, std.mem.readInt(u32, fixture.host_bytes[0x04..0x08], .little));
    try testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, fixture.host_bytes[0x08..0x0c], .little));
    try testing.expectEqual(@as(u32, range_stride), std.mem.readInt(u32, fixture.host_bytes[0x0c..0x10], .little));

    // The one range: where it is, how much of it there is, and that a driver may have it.
    push(&one, Fixture.host_at + 0x10, one.pool_at + ranges_at, 12, true, 2);
    try testing.expectEqual(@as(u32, @truncate(prototype_pool.at)), std.mem.readInt(u32, fixture.host_bytes[0x10..0x14], .little));
    try testing.expectEqual(@as(u32, @truncate(prototype_pool.len)), std.mem.readInt(u32, fixture.host_bytes[0x14..0x18], .little));
    try testing.expectEqual(range_usable, std.mem.readInt(u32, fixture.host_bytes[0x18..0x1c], .little));

    // The pool is inside the window and clear of the frame buffer, so a driver handing out its
    // first byte hands out memory a host can map and nothing else is painting.
    try std.testing.expect(prototype_pool.at >= prototype_display.framebuffer +
        @as(u64, prototype_display.pitch) * prototype_display.height);
    try std.testing.expect(prototype_pool.at + prototype_pool.len <= one.aperture.?.at + one.aperture.?.len);
}

test "the table names the core, and a host drives it over the engine" {
    var fixture: Fixture = .{};
    var words: [4]u32 = @splat(0);
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = prototype_window_size };
    one.display = prototype_display;
    one.display_at = Fixture.fabric_at + prototype_window_size;
    one.pool_at = Fixture.fabric_at + prototype_window_size + 0x1000;
    one.pool = prototype_pool;
    one.core_at = core_window_at;
    one.core = .{ .shape = Core.gc1mi, .program = &words };

    // Four entries now, and the core is the fourth.
    try testing.expectEqual(@as(u32, 4), peek(&one, table_at + 0x08));
    const fourth = table_at + entries_at + 3 * entry_stride;
    try testing.expectEqual(Core.kind, peek(&one, fourth));
    try testing.expectEqual(@as(u32, core_window_at), peek(&one, fourth + 0x04));
    try testing.expectEqual(@as(u32, Core.window_size), peek(&one, fourth + 0x08));

    // The window answers the engine and nothing else, because the board puts it a long way from
    // the aperture. A driver reads the name first, as it does with every other block.
    arm(&one);
    push(&one, Fixture.host_at, core_window_at, 4, true, 2);
    try testing.expectEqual(Core.kind, std.mem.readInt(u32, fixture.host_bytes[0..4], .little));

    // The sequence a host uses: the program into the aperture, then the launch registers, then run
    // and the strobe in one write.
    std.mem.writeInt(u32, fixture.host_bytes[0..4], 0x0010_0073, .little);
    push(&one, Fixture.host_at, core_window_at + Core.program_at, 4, false, 3);
    try testing.expectEqual(@as(u32, 0x0010_0073), words[0]);

    std.mem.writeInt(u32, fixture.host_bytes[0..4], Core.control_run | Core.control_launch, .little);
    push(&one, Fixture.host_at, core_window_at + Core.reg.control, 4, false, 4);
    try testing.expectEqual(@as(u64, 1), one.core.?.launches);

    // And the status it leaves: running, a warp issued, and nothing of it still live.
    push(&one, Fixture.host_at + 0x10, core_window_at + Core.reg.status, 4, true, 5);
    const status = std.mem.readInt(u32, fixture.host_bytes[0x10..0x14], .little);
    try testing.expectEqual(Core.status_run | Core.status_issued | Core.status_idle, status);

    // The core keeps no fabric behind its window, so none of this touched the card's memory.
    try testing.expectEqual(@as(u64, 0), one.outside_framebuffer);
    try testing.expectEqual(@as(u64, 0), one.painted);
}

test "the kc705 board is the card the demo runs on" {
    var fixture: Fixture = .{};
    _ = fixture.card();
    const shape = Build.kc705;
    try shape.check();

    // Thirty two megabytes of window, and no display: the picture comes through the window rather
    // than from a block on the card, so a driver finds no display and the table names none.
    try testing.expectEqual(@as(u64, 0x8000_0000), shape.window.at);
    try testing.expectEqual(@as(u64, 32 * 1024 * 1024), shape.window.len);
    try testing.expectEqual(@as(?Display, null), shape.display);
    try testing.expectEqual(@as(u64, 512 * 1024 * 1024), shape.pool.?.len);
    try testing.expectEqual(@as(u64, 512 * 1024 * 1024), shape.dram);

    // Sixteen warps of eight kilobytes each, which is what the board carves off the top of its
    // memory for them.
    try testing.expectEqual(@as(usize, 16 * 8192), shape.scratchBytes());

    // The link. This board trains at the second generation through a GTX, where the AX7203 trains
    // at the first, so the card reports the board's and not one of its own.
    try testing.expectEqual(gen2, shape.speed);
    try testing.expectEqual(gen1, Build.ax7203.speed);

    var card = shape.card(.{ .memory = &fixture.memory, .fabric = &.{} });
    try testing.expectEqual(gen2, card.function(.{ .device = 1 }).capabilities.express.?.speed);
}
test "the prototype shape is the card this runner always had" {
    const shape = Build.prototype;
    try shape.check();

    try testing.expectEqual(@as(u64, prototype_window_at), shape.window.at);
    try testing.expectEqual(@as(u64, prototype_window_size), shape.window.len);
    try testing.expectEqual(@as(u64, prototype_fabric_size), shape.fabricSize());
    try testing.expectEqual(@as(u64, prototype_display_at), shape.displayAt());
    try testing.expectEqual(@as(u64, prototype_pool_at), shape.poolAt());
    try testing.expectEqual(@as(usize, Core.aperture_words), shape.programWords());
    try testing.expectEqual(@as(usize, 16 * 8192), shape.scratchBytes());

    // And the board, which is the card the gateware is built for. Both are cards someone could
    // build, which is the whole of what `check` answers.
    try Build.ax7203.check();
    try testing.expectEqual(@as(u32, 1024), Build.ax7203.display.?.width);
    try testing.expectEqual(@as(u64, 32 * 1024 * 1024), Build.ax7203.window.len);
}

test "a caller writes a card the way a board is written" {
    const shape = try Build.parse("board=chenega-v1-ax7203,res=800x600,out=hdmi,edid,core=gc1.f");

    try testing.expectEqual(@as(u64, 32 * 1024 * 1024), shape.window.len);
    try testing.expectEqual(@as(u32, 800), shape.display.?.width);
    try testing.expectEqual(@as(u32, 600), shape.display.?.height);
    // A row with no padding, until a caller asks for some.
    try testing.expectEqual(@as(u32, 3200), shape.display.?.pitch);
    try testing.expectEqual(caps_hdmi | caps_edid, shape.display.?.caps);
    try testing.expectEqual(@as(u8, 16), shape.core.?.lanes);

    // Settings nobody gave are the board's own, so the clock of the mode it was written with
    // stays. A caller changing a mode without its clock is asking for the same wires.
    try testing.expectEqual(@as(u32, 65_000_000), shape.display.?.pixel_clock);

    const bare = try Build.parse("res=none,core=none,pool=none");
    try testing.expectEqual(@as(?Display, null), bare.display);
    try testing.expectEqual(@as(?Pool, null), bare.pool);
    try testing.expectEqual(@as(?Core.Shape, null), bare.core);
    try testing.expectEqual(@as(usize, 0), bare.scratchBytes());

    try testing.expectError(error.UnknownBoard, Build.parse("board=chenega-v1-ulx3s"));
    try testing.expectError(error.UnknownCore, Build.parse("core=gc2.n"));
    try testing.expectError(error.BadResolution, Build.parse("res=1024"));
    try testing.expectError(error.BadNumber, Build.parse("windowsize=big"));
}

test "the memory to hand out follows a mode the caller moved" {
    // The board's own pool was placed under the board's own mode, so a larger mode in a smaller
    // window has to move it. A pool left where it was would be memory a driver hands out and the
    // display is painting.
    const shape = try Build.parse("windowsize=4M,res=1024x768");
    try shape.check();

    const rows = @as(u64, shape.display.?.pitch) * shape.display.?.height;
    try testing.expectEqual(shape.display.?.framebuffer + rows, shape.pool.?.at);
    try testing.expectEqual(shape.window.at + shape.window.len, shape.pool.?.at + shape.pool.?.len);

    // A caller who names the pool gets the one they named, and one that reaches over the frame
    // buffer is refused rather than handed out.
    const named = try Build.parse("windowsize=4M,res=1024x768,pool=0x80300000,poolsize=1M");
    try testing.expectEqual(@as(u64, 0x8030_0000), named.pool.?.at);
    try testing.expectError(error.PoolPainted, Build.parse("pool=0x80000000,poolsize=1M"));
    try testing.expectError(error.PoolOutside, Build.parse("pool=0x90000000,poolsize=1M"));
}

test "a card nobody could build is refused by what is wrong with it" {
    // A window that does not reach the last row of the mode, which is the arithmetic firmware
    // does before it publishes an address.
    try testing.expectError(error.WindowTooSmall, Build.parse("res=1024x768,windowsize=1M"));
    // A region is a power of two on this bus.
    try testing.expectError(error.BadWindow, Build.parse("windowsize=3M"));
    // The table describes the card in thirty two bit fields.
    try testing.expectError(error.WindowTooLarge, Build.parse("window=0xffff0000"));
    // A spill slot is four bytes, so a warp's scratch starts word aligned or one warp writes over
    // another's.
    try testing.expectError(error.BadScratch, Build.parse("scratch=1023"));
    try testing.expectError(error.TooManyWarps, Build.parse("warps=32"));
    // The core window answers from nothing, so it may not land where the fabric already answers.
    try testing.expectError(error.CoreInWindow, Build.parse("window=0x10000000,windowsize=1M,res=none"));

    // Each one says what to do about it rather than naming itself.
    try std.testing.expect(std.mem.indexOf(u8, Build.trouble(error.BadWindow), "power of two") != null);
}

test "a card is placed where its shape says, and nothing else places it" {
    var fixture: Fixture = .{};
    _ = fixture.card();

    // Small on purpose. The fabric is memory this test holds, so the window and the mode are the
    // smallest pair that still names every block the board has.
    const shape = try Build.parse("board=chenega-v1-ax7203,windowsize=16K,dram=16K,res=64x32");
    var fabric: [0x4000]u8 = @splat(0);
    var program: [Core.aperture_words]u32 = @splat(0);
    var scratch: [16 * 8192]u8 = @splat(0);

    // What a runner allocates comes from the shape, so these three are what it would have asked
    // for and not what this test chose.
    try testing.expectEqual(fabric.len, shape.fabricSize());
    try testing.expectEqual(program.len, shape.programWords());
    try testing.expectEqual(scratch.len, shape.scratchBytes());

    var one = shape.card(.{
        .memory = &fixture.memory,
        .fabric = &fabric,
        .program = &program,
        .scratch = &scratch,
    });

    // The window covers the mode, and the table names all four blocks the shape asked for.
    try std.testing.expect(one.covers());
    try testing.expectEqual(@as(u32, 4), peek(&one, table_at + 0x08));

    const second = table_at + entries_at + entry_stride;
    try testing.expectEqual(display_kind, peek(&one, second));
    try testing.expectEqual(@as(u32, @truncate(shape.displayAt())), peek(&one, second + 0x04));

    const fourth = table_at + entries_at + 3 * entry_stride;
    try testing.expectEqual(Core.kind, peek(&one, fourth));
    try testing.expectEqual(@as(u32, @truncate(shape.core_at)), peek(&one, fourth + 0x04));
}

test "a flip moves the scanout at the next frame, the way the gateware takes it" {
    var fixture: Fixture = .{};
    var one = fixture.card();
    one.aperture = .{ .at = Fixture.fabric_at, .len = fixture.fabric_bytes.len };
    one.display = .{ .width = 4, .height = 2, .pitch = 16, .framebuffer = Fixture.fabric_at };
    one.display_at = Fixture.fabric_at + 0x1000;

    // Two buffers, one word of each written where the first row starts.
    var handler = one.regions();
    handler.vtable.write(handler.ctx, window_region, 0, .word, 0x1111_1111);
    handler.vtable.write(handler.ctx, window_region, 32, .word, 0x2222_2222);
    try testing.expectEqual(@as(u8, 0x11), one.screen().?[0]);

    // The driver points the scanout at the second one. A card that dropped this would show the
    // first buffer for ever.
    _ = one.fabricWrite(one.display_at + displays_at + 0x1c, @intCast(Fixture.fabric_at + 32));
    // The write alone does not move it: the gateware takes a new base at a frame start, so a
    // picture taken between the two still holds the buffer being replaced.
    try testing.expectEqual(@as(u8, 0x11), one.screen().?[0]);
    one.frame();
    try testing.expectEqual(@as(u8, 0x22), one.screen().?[0]);
    try testing.expectEqual(@as(u64, 1), one.flips);

    // And a driver reads back where it put it.
    try testing.expectEqual(@as(u32, Fixture.fabric_at + 32), one.displayWord(one.display_at + displays_at + 0x1c).?);
}
