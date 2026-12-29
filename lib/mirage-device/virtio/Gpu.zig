//! A virtio GPU that draws in two dimensions and shows nothing.
//!
//! The guest makes images, points each at its own memory, asks for the pixels to be copied over,
//! and names the image its screen shows. The copies are real, so whoever wants the picture reads
//! it with `shown`.
//!
//! The guest picks every size and number. A bad request gets an error answer.

const std = @import("std");
const testing = @import("mirage-testing");
const GuestMemory = @import("mirage-memory").GuestMemory;
const Queue = @import("Queue.zig");
const Transport = @import("Transport.zig");
const Service = @import("../../mirage-device.zig").Service;

const Gpu = @This();

pub const device_id = 16;
const feature_version_1 = 1 << 32;

pub const queue_control = 0;
pub const queue_cursor = 1;
pub const queue_count = 2;

const max_images = 4096;
const max_entries = 65536;
const bytes_per_pixel = 4;
const header_len = 24;
const flag_fence = 1;
const max_scanouts = 16;
const display_len = header_len + max_scanouts * 24;

const command = struct {
    const get_display_info = 0x100;
    const resource_create_2d = 0x101;
    const resource_unref = 0x102;
    const set_scanout = 0x103;
    const resource_flush = 0x104;
    const transfer_to_host_2d = 0x105;
    const attach_backing = 0x106;
    const detach_backing = 0x107;
};

const answer = struct {
    const ok = 0x1100;
    const ok_display_info = 0x1101;
    const unspecified = 0x1200;
    const out_of_memory = 0x1201;
    const bad_scanout = 0x1202;
    const bad_resource = 0x1203;
    const bad_parameter = 0x1204;
};

/// The pixel layouts the specification names. All of them take four bytes.
const formats = [_]u32{ 1, 2, 3, 4, 67, 68, 121, 134 };

pub const Settings = struct {
    width: u32 = 1024,
    height: u32 = 768,
    /// How much of this process's memory the guest's images may take.
    max_hostmem: u64 = 256 << 20,
};

pub const Picture = struct {
    pixels: []const u8,
    width: u32,
    height: u32,
    format: u32,
};

/// One stretch of guest memory behind an image.
const Entry = struct { addr: u64, len: u32 };

const Image = struct {
    width: u32,
    height: u32,
    format: u32,
    pixels: []u8,
    backing: []Entry = &.{},
};

const Rect = struct {
    x: u32,
    y: u32,
    width: u32,
    height: u32,

    fn inside(self: Rect, image: Image) bool {
        return @as(u64, self.x) + self.width <= image.width and
            @as(u64, self.y) + self.height <= image.height;
    }
};

/// What a command came to.
const Outcome = error{ Unspecified, OutOfMemory, BadScanout, BadResource, BadParameter };

transport: Transport,
queues: [queue_count]Queue,
/// Events seen, events cleared, how many screens, how many capability sets.
config: [16]u8,
gpa: std.mem.Allocator,
settings: Settings,
images: std.AutoHashMapUnmanaged(u32, Image) = .empty,
/// Bytes the images and their backing lists take.
held: u64 = 0,
scanout: u32 = 0,

transfers: u64 = 0,
flushes: u64 = 0,
refused: u64 = 0,

/// Initialised in place. The transport points into this.
pub fn init(self: *Gpu, gpa: std.mem.Allocator, settings: Settings) void {
    self.* = .{
        .transport = undefined,
        .queues = @splat(.{ .size = 0, .descriptor = 0, .available = 0, .used = 0 }),
        .config = @splat(0),
        .gpa = gpa,
        .settings = settings,
    };
    std.mem.writeInt(u32, self.config[8..12], 1, .little);
    self.transport = .{
        .device_id = device_id,
        .device_features = feature_version_1,
        .config = &self.config,
        .queues = &self.queues,
    };
}

pub fn deinit(self: *Gpu) void {
    self.forget();
    self.images.deinit(self.gpa);
    self.* = undefined;
}

pub fn service(self: *Gpu) Service {
    return .{ .ctx = self, .intid = null, .poll = askPoll };
}

/// The image on the screen, or nothing while the screen is off.
pub fn shown(self: *const Gpu) ?Picture {
    const image = self.images.get(self.scanout) orelse return null;
    return .{ .pixels = image.pixels, .width = image.width, .height = image.height, .format = image.format };
}

fn askPoll(ctx: *anyopaque, memory: *GuestMemory) Service.Error!bool {
    const self: *Gpu = @ptrCast(@alignCast(ctx));
    try self.serve(memory);
    return false;
}

/// Answer everything the driver has published.
pub fn serve(self: *Gpu, memory: *GuestMemory) Queue.Error!void {
    if (self.transport.reset) {
        self.transport.reset = false;
        self.forget();
    }
    for (0..queue_count) |which| {
        const queue = &self.queues[which];
        if (!queue.ready) continue;
        self.transport.served(which);

        var served: u32 = 0;
        while (served < queue.size) : (served += 1) {
            const head = try queue.next(memory) orelse break;
            const written = if (which == queue_control) try self.one(memory, queue, head) else 0;
            try queue.complete(memory, head, written);
        }
        if (served > 0) self.transport.raise(@intCast(which));
    }
}

/// The parts of one chain the device reads, or writes, taken as one run of bytes.
const Span = struct {
    segments: []const Queue.Segment,
    writable: bool,
    index: usize = 0,
    at: u32 = 0,

    /// The next stretch of at most `want` bytes, or nothing where the span ends.
    fn take(self: *Span, want: usize) ?struct { addr: u64, len: u32 } {
        while (self.index < self.segments.len) {
            const each = self.segments[self.index];
            if (each.writable != self.writable or self.at >= each.len) {
                self.index += 1;
                self.at = 0;
                continue;
            }
            const len: u32 = @intCast(@min(want, each.len - self.at));
            const addr = std.math.add(u64, each.addr, self.at) catch return null;
            self.at += len;
            return .{ .addr = addr, .len = len };
        }
        return null;
    }

    fn read(self: *Span, memory: *GuestMemory, out: []u8) Outcome!void {
        var done: usize = 0;
        while (done < out.len) {
            const part = self.take(out.len - done) orelse return error.BadParameter;
            memory.read(part.addr, out[done..][0..part.len]) catch return error.Unspecified;
            done += part.len;
        }
    }

    fn int(self: *Span, memory: *GuestMemory, comptime T: type) Outcome!T {
        var bytes: [@sizeOf(T)]u8 = undefined;
        try self.read(memory, &bytes);
        return std.mem.readInt(T, &bytes, .little);
    }

    fn rect(self: *Span, memory: *GuestMemory) Outcome!Rect {
        return .{
            .x = try self.int(memory, u32),
            .y = try self.int(memory, u32),
            .width = try self.int(memory, u32),
            .height = try self.int(memory, u32),
        };
    }
};

/// Carry out one command and write its answer. Returns how many bytes the answer took.
fn one(self: *Gpu, memory: *GuestMemory, queue: *const Queue, head: u16) Queue.Error!u32 {
    var segments: [Transport.queue_size_max]Queue.Segment = undefined;
    var count: usize = 0;
    var chain = queue.walk(head);
    while (try chain.next(memory)) |segment| {
        if (count == segments.len) return error.ChainTooLong;
        segments[count] = segment;
        count += 1;
    }

    var from: Span = .{ .segments = segments[0..count], .writable = false };
    var reply: [display_len]u8 = @splat(0);
    var reply_len: usize = header_len;

    var header: [header_len]u8 = @splat(0);
    const kind: u32 = if (from.read(memory, &header)) |_| std.mem.readInt(u32, header[0..4], .little) else |_| 0;

    var said: u32 = answer.ok;
    if (kind == command.get_display_info) {
        said = answer.ok_display_info;
        reply_len = display_len;
        std.mem.writeInt(u32, reply[header_len + 8 ..][0..4], self.settings.width, .little);
        std.mem.writeInt(u32, reply[header_len + 12 ..][0..4], self.settings.height, .little);
        std.mem.writeInt(u32, reply[header_len + 16 ..][0..4], 1, .little);
    } else {
        self.act(memory, kind, &from) catch |err| {
            self.refused += 1;
            said = switch (err) {
                error.Unspecified => answer.unspecified,
                error.OutOfMemory => answer.out_of_memory,
                error.BadScanout => answer.bad_scanout,
                error.BadResource => answer.bad_resource,
                error.BadParameter => answer.bad_parameter,
            };
        };
    }

    std.mem.writeInt(u32, reply[0..4], said, .little);
    // A fenced command is answered with its fence, which is how the driver knows the work is done.
    if (std.mem.readInt(u32, header[4..8], .little) & flag_fence != 0) {
        @memcpy(reply[4..16], header[4..16]);
    }

    var to: Span = .{ .segments = segments[0..count], .writable = true };
    var written: usize = 0;
    while (written < reply_len) {
        const part = to.take(reply_len - written) orelse break;
        try memory.write(part.addr, reply[written..][0..part.len]);
        written += part.len;
    }
    return @intCast(written);
}

fn act(self: *Gpu, memory: *GuestMemory, kind: u32, from: *Span) Outcome!void {
    switch (kind) {
        command.resource_create_2d => {
            const id = try from.int(memory, u32);
            const format = try from.int(memory, u32);
            const width = try from.int(memory, u32);
            const height = try from.int(memory, u32);
            try self.create(id, format, width, height);
        },
        command.resource_unref => try self.destroy(try from.int(memory, u32)),
        command.set_scanout => {
            const rect = try from.rect(memory);
            const screen = try from.int(memory, u32);
            const id = try from.int(memory, u32);
            if (screen != 0) return error.BadScanout;
            if (id != 0 and !rect.inside((try self.find(id)).*)) return error.BadParameter;
            self.scanout = id;
        },
        command.resource_flush => {
            const rect = try from.rect(memory);
            const image = try self.find(try from.int(memory, u32));
            if (!rect.inside(image.*)) return error.BadParameter;
            self.flushes += 1;
        },
        command.transfer_to_host_2d => {
            const rect = try from.rect(memory);
            const offset = try from.int(memory, u64);
            const image = try self.find(try from.int(memory, u32));
            if (!rect.inside(image.*)) return error.BadParameter;
            try transfer(memory, image, rect, offset);
            self.transfers += 1;
        },
        command.attach_backing => {
            const id = try from.int(memory, u32);
            const count = try from.int(memory, u32);
            try self.attach(memory, try self.find(id), count, from);
        },
        command.detach_backing => self.detach(try self.find(try from.int(memory, u32))),
        else => return error.Unspecified,
    }
}

fn find(self: *Gpu, id: u32) Outcome!*Image {
    return self.images.getPtr(id) orelse error.BadResource;
}

/// Count bytes against the cap before they are taken.
fn claim(self: *Gpu, len: u64) Outcome!void {
    if (len > self.settings.max_hostmem - self.held) return error.OutOfMemory;
    self.held += len;
}

fn create(self: *Gpu, id: u32, format: u32, width: u32, height: u32) Outcome!void {
    if (id == 0 or self.images.contains(id)) return error.BadResource;
    if (std.mem.indexOfScalar(u32, &formats, format) == null) return error.BadParameter;
    if (width == 0 or height == 0) return error.BadParameter;
    if (self.images.count() >= max_images) return error.OutOfMemory;

    const area = std.math.mul(u64, width, height) catch return error.OutOfMemory;
    const len = std.math.mul(u64, area, bytes_per_pixel) catch return error.OutOfMemory;
    try self.claim(len);
    errdefer self.held -= len;

    const pixels = try self.gpa.alloc(u8, std.math.cast(usize, len) orelse return error.OutOfMemory);
    errdefer self.gpa.free(pixels);
    @memset(pixels, 0);
    try self.images.put(self.gpa, id, .{ .width = width, .height = height, .format = format, .pixels = pixels });
}

fn destroy(self: *Gpu, id: u32) Outcome!void {
    const image = try self.find(id);
    self.detach(image);
    self.held -= image.pixels.len;
    self.gpa.free(image.pixels);
    _ = self.images.remove(id);
    if (self.scanout == id) self.scanout = 0;
}

fn attach(self: *Gpu, memory: *GuestMemory, image: *Image, count: u32, from: *Span) Outcome!void {
    if (image.backing.len != 0) return error.Unspecified;
    if (count == 0 or count > max_entries) return error.BadParameter;

    const len = @as(u64, count) * @sizeOf(Entry);
    try self.claim(len);
    errdefer self.held -= len;

    const backing = try self.gpa.alloc(Entry, count);
    errdefer self.gpa.free(backing);
    for (backing) |*each| {
        const addr = try from.int(memory, u64);
        const size = try from.int(memory, u32);
        _ = try from.int(memory, u32);
        each.* = .{ .addr = addr, .len = size };
    }
    image.backing = backing;
}

fn detach(self: *Gpu, image: *Image) void {
    if (image.backing.len == 0) return;
    self.held -= image.backing.len * @sizeOf(Entry);
    self.gpa.free(image.backing);
    image.backing = &.{};
}

fn forget(self: *Gpu) void {
    var each = self.images.valueIterator();
    while (each.next()) |image| {
        self.detach(image);
        self.gpa.free(image.pixels);
    }
    self.images.clearRetainingCapacity();
    self.held = 0;
    self.scanout = 0;
}

/// Copy a rectangle from the backing, which is its entries joined end to end.
fn transfer(memory: *GuestMemory, image: *Image, rect: Rect, offset: u64) Outcome!void {
    const stride = @as(u64, image.width) * bytes_per_pixel;
    const run = @as(u64, rect.width) * bytes_per_pixel;
    for (0..rect.height) |row| {
        const source = std.math.add(u64, offset, row * stride) catch return error.Unspecified;
        const at = (rect.y + row) * stride + rect.x * @as(u64, bytes_per_pixel);
        try gather(memory, image.backing, source, image.pixels[@intCast(at)..][0..@intCast(run)]);
    }
}

fn gather(memory: *GuestMemory, backing: []const Entry, offset: u64, out: []u8) Outcome!void {
    var skip = offset;
    var done: usize = 0;
    for (backing) |each| {
        if (done == out.len) return;
        if (skip >= each.len) {
            skip -= each.len;
            continue;
        }
        const len: usize = @intCast(@min(each.len - skip, out.len - done));
        const addr = std.math.add(u64, each.addr, skip) catch return error.Unspecified;
        memory.read(addr, out[done..][0..len]) catch return error.Unspecified;
        done += len;
        skip = 0;
    }
    if (done != out.len) return error.Unspecified;
}

const base = 0x4000_0000;

/// A driver's side of the control queue, with one request and one answer at a time.
const Fixture = struct {
    bytes: [0x8000]u8 = @splat(0),
    regions: [1]GuestMemory.Region = undefined,
    memory: GuestMemory = undefined,
    gpu: Gpu = undefined,
    published: u16 = 0,
    request: [256]u8 = undefined,
    request_len: usize = 0,

    const desc_at = 0x000;
    const avail_at = 0x200;
    const used_at = 0x400;
    const request_at = 0x800;
    const answer_at = 0x1000;
    const pixels_at = 0x2000;

    fn init(self: *Fixture, settings: Settings) void {
        self.regions = .{.{ .gpa = base, .len = self.bytes.len, .backing = .{ .shared = &self.bytes } }};
        self.memory = .{ .regions = &self.regions };
        self.gpu.init(testing.allocator(), settings);
        self.gpu.queues[queue_control] = .{
            .size = 8,
            .descriptor = base + desc_at,
            .available = base + avail_at,
            .used = base + used_at,
            .ready = true,
        };
    }

    fn start(self: *Fixture, kind: u32) void {
        self.request_len = 0;
        self.put(u32, kind);
        self.put(u32, 0);
        self.put(u64, 0);
        self.put(u64, 0);
    }

    fn put(self: *Fixture, comptime T: type, value: T) void {
        std.mem.writeInt(T, self.request[self.request_len..][0..@sizeOf(T)], value, .little);
        self.request_len += @sizeOf(T);
    }

    fn putRect(self: *Fixture, x: u32, y: u32, width: u32, height: u32) void {
        for ([4]u32{ x, y, width, height }) |each| self.put(u32, each);
    }

    fn descriptor(self: *Fixture, index: usize, addr: u64, len: u32, flags: u16) void {
        const at = desc_at + index * 16;
        std.mem.writeInt(u64, self.bytes[at..][0..8], addr, .little);
        std.mem.writeInt(u32, self.bytes[at + 8 ..][0..4], len, .little);
        std.mem.writeInt(u16, self.bytes[at + 12 ..][0..2], flags, .little);
        std.mem.writeInt(u16, self.bytes[at + 14 ..][0..2], @intCast(index + 1), .little);
    }

    /// Send what was built, split after the header the way a driver splits it, and return the
    /// type of the answer.
    fn send(self: *Fixture) !u32 {
        @memcpy(self.bytes[request_at..][0..self.request_len], self.request[0..self.request_len]);
        const first: usize = @min(self.request_len, 28);
        self.descriptor(0, base + request_at, @intCast(first), Queue.flag_next);
        self.descriptor(1, base + request_at + first, @intCast(self.request_len - first), Queue.flag_next);
        self.descriptor(2, base + answer_at, display_len, Queue.flag_write);

        std.mem.writeInt(u16, self.bytes[avail_at + 4 + (self.published % 8) * 2 ..][0..2], 0, .little);
        self.published += 1;
        std.mem.writeInt(u16, self.bytes[avail_at + 2 ..][0..2], self.published, .little);

        try self.gpu.serve(&self.memory);
        return std.mem.readInt(u32, self.bytes[answer_at..][0..4], .little);
    }

    fn create2d(self: *Fixture, id: u32, width: u32, height: u32) !u32 {
        self.start(command.resource_create_2d);
        for ([4]u32{ id, 2, width, height }) |each| self.put(u32, each);
        return self.send();
    }

    /// Two entries that meet in the middle of a row.
    fn back(self: *Fixture, id: u32, len: u32) !u32 {
        self.start(command.attach_backing);
        self.put(u32, id);
        self.put(u32, 2);
        for ([2][2]u64{ .{ 0, 22 }, .{ 22, len - 22 } }) |each| {
            self.put(u64, base + pixels_at + each[0]);
            self.put(u32, @intCast(each[1]));
            self.put(u32, 0);
        }
        return self.send();
    }

    fn copy(self: *Fixture, id: u32, x: u32, y: u32, width: u32, height: u32, offset: u64) !u32 {
        self.start(command.transfer_to_host_2d);
        self.putRect(x, y, width, height);
        self.put(u64, offset);
        self.put(u32, id);
        self.put(u32, 0);
        return self.send();
    }

    fn show(self: *Fixture, screen: u32, id: u32, width: u32, height: u32) !u32 {
        self.start(command.set_scanout);
        self.putRect(0, 0, width, height);
        self.put(u32, screen);
        self.put(u32, id);
        return self.send();
    }
};

test "the display is the size the settings give" {
    var f: Fixture = .{};
    f.init(.{ .width = 800, .height = 600 });
    defer f.gpu.deinit();

    f.start(command.get_display_info);
    try testing.expectEqual(@as(u32, answer.ok_display_info), try f.send());

    const at = Fixture.answer_at + header_len;
    try testing.expectEqual(@as(u32, 800), std.mem.readInt(u32, f.bytes[at + 8 ..][0..4], .little));
    try testing.expectEqual(@as(u32, 600), std.mem.readInt(u32, f.bytes[at + 12 ..][0..4], .little));
    try testing.expectEqual(@as(u32, 1), std.mem.readInt(u32, f.bytes[at + 16 ..][0..4], .little));
}

test "what the guest painted is what the screen holds" {
    var f: Fixture = .{};
    f.init(.{});
    defer f.gpu.deinit();
    for (f.bytes[Fixture.pixels_at..][0..64], 0..) |*each, index| each.* = @intCast(index);

    try testing.expectEqual(@as(u32, answer.ok), try f.create2d(1, 4, 4));
    try testing.expectEqual(@as(u32, answer.ok), try f.back(1, 64));
    try testing.expectEqual(@as(u32, answer.ok), try f.show(0, 1, 4, 4));
    // Two pixels wide and two high, from the second column of the second row.
    try testing.expectEqual(@as(u32, answer.ok), try f.copy(1, 1, 1, 2, 2, 20));
    f.start(command.resource_flush);
    f.putRect(0, 0, 4, 4);
    f.put(u32, 1);
    f.put(u32, 0);
    try testing.expectEqual(@as(u32, answer.ok), try f.send());

    const picture = f.gpu.shown().?;
    try testing.expectEqualSlices(u8, &.{ 20, 21, 22, 23, 24, 25, 26, 27 }, picture.pixels[20..28]);
    try testing.expectEqualSlices(u8, &.{ 36, 37, 38, 39, 40, 41, 42, 43 }, picture.pixels[36..44]);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0 }, picture.pixels[0..4]);
    try testing.expectEqual(@as(u64, 1), f.gpu.flushes);
}

test "a bad request is answered with what was wrong" {
    var f: Fixture = .{};
    f.init(.{ .max_hostmem = 1 << 20 });
    defer f.gpu.deinit();

    try testing.expectEqual(@as(u32, answer.bad_resource), try f.create2d(0, 4, 4));
    try testing.expectEqual(@as(u32, answer.bad_parameter), try f.create2d(1, 0, 4));
    try testing.expectEqual(@as(u32, answer.out_of_memory), try f.create2d(1, 4096, 4096));
    try testing.expectEqual(@as(u32, answer.out_of_memory), try f.create2d(1, 0xffff_ffff, 0xffff_ffff));
    try testing.expectEqual(@as(u32, answer.ok), try f.create2d(1, 4, 4));
    try testing.expectEqual(@as(u32, answer.bad_resource), try f.create2d(1, 4, 4));
    try testing.expectEqual(@as(u32, answer.bad_scanout), try f.show(1, 1, 4, 4));
    try testing.expectEqual(@as(u32, answer.bad_parameter), try f.copy(1, 3, 0, 2, 1, 0));
    try testing.expectEqual(@as(u32, answer.unspecified), try f.copy(1, 0, 0, 4, 4, 0));
    try testing.expectEqual(@as(u32, answer.ok), try f.back(1, 64));
    try testing.expectEqual(@as(u32, answer.unspecified), try f.copy(1, 0, 0, 4, 4, 1));

    f.start(command.resource_unref);
    try testing.expectEqual(@as(u32, answer.bad_parameter), try f.send());
}

test "a fence comes back with the answer" {
    var f: Fixture = .{};
    f.init(.{});
    defer f.gpu.deinit();

    f.start(command.get_display_info);
    std.mem.writeInt(u32, f.request[4..8], flag_fence, .little);
    std.mem.writeInt(u64, f.request[8..16], 0x1234, .little);
    _ = try f.send();

    try testing.expectEqual(@as(u64, 0x1234), std.mem.readInt(u64, f.bytes[Fixture.answer_at + 8 ..][0..8], .little));
}

test "unref and reset take the images away" {
    var f: Fixture = .{};
    f.init(.{});
    defer f.gpu.deinit();

    _ = try f.create2d(1, 4, 4);
    _ = try f.show(0, 1, 4, 4);
    f.start(command.resource_unref);
    f.put(u32, 1);
    f.put(u32, 0);
    try testing.expectEqual(@as(u32, answer.ok), try f.send());
    try std.testing.expect(f.gpu.shown() == null);
    try testing.expectEqual(@as(u64, 0), f.gpu.held);

    _ = try f.create2d(2, 4, 4);
    _ = try f.back(2, 64);
    f.gpu.transport.setStatus(0);
    try f.gpu.serve(&f.memory);
    try testing.expectEqual(@as(u32, 0), f.gpu.images.count());
    try testing.expectEqual(@as(u64, 0), f.gpu.held);
}
