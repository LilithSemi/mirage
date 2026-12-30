//! A disk image of the host, mapped so that what a guest writes is in the file.

const std = @import("std");

const Disk = @This();

io: std.Io,
file: std.Io.File,
bytes: []align(std.heap.page_size_min) u8,

/// The file grows to a multiple of `unit` if it is not one. No other process can open it as a disk
/// until `close`.
pub fn open(io: std.Io, path: []const u8, unit: u64) !Disk {
    const file = try std.Io.Dir.cwd().openFile(io, path, .{
        .mode = .read_write,
        .lock = .exclusive,
        .lock_nonblocking = true,
    });
    errdefer file.close(io);
    const length = try file.length(io);
    if (length == 0) return error.EmptyDisk;
    const whole = std.mem.alignForward(u64, length, unit);
    if (whole != length) try file.setLength(io, whole);
    const bytes = try std.posix.mmap(
        null,
        std.math.cast(usize, whole) orelse return error.FileTooBig,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .SHARED },
        file.handle,
        0,
    );
    return .{ .io = io, .file = file, .bytes = bytes };
}

/// `open`, saying why it did not work. Null means it was said.
pub fn openOrSay(io: std.Io, path: []const u8, unit: u64, say: *std.Io.Writer) !?Disk {
    return open(io, path, unit) catch |err| {
        switch (err) {
            error.AccessDenied, error.PermissionDenied, error.ReadOnlyFileSystem => try say.print(
                "{s} cannot be written, and a disk keeps what the guest writes\n",
                .{path},
            ),
            error.WouldBlock => try say.print("{s} is the disk of another guest\n", .{path}),
            else => try say.print("cannot open the disk {s}: {t}\n", .{ path, err }),
        }
        try say.flush();
        return null;
    };
}

/// Put what was written on the host's storage. False if the host cannot.
pub fn flush(ctx: *anyopaque) bool {
    const self: *Disk = @ptrCast(@alignCast(ctx));
    self.file.sync(self.io) catch return false;
    return true;
}

pub fn close(self: *Disk) void {
    std.posix.munmap(self.bytes);
    self.file.close(self.io);
}

test "what is written to a disk is in its file, which grows to whole units" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "disk", .data = "abc" });
    var room: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path = room[0..try tmp.dir.realPathFile(io, "disk", &room)];

    var disk = try Disk.open(io, path, 8);
    try std.testing.expectEqual(@as(usize, 8), disk.bytes.len);
    try std.testing.expectError(error.WouldBlock, Disk.open(io, path, 8));
    disk.bytes[0] = 'X';
    try std.testing.expect(Disk.flush(&disk));
    disk.close();

    var back: [16]u8 = undefined;
    try std.testing.expectEqualStrings("Xbc\x00\x00\x00\x00\x00", try tmp.dir.readFile(io, "disk", &back));
}
