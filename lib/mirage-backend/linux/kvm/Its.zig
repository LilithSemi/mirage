//! The interrupt translation service, which turns a device's message into an interrupt.
//!
//! It belongs to the GIC v3 and KVM emulates it, so it is made after the controller.

const std = @import("std");
const testing = @import("mirage-testing");
const Gic = @import("Gic.zig");
const Machine = @import("Machine.zig");
const Vm = @import("Vm.zig");
const ioctl = @import("ioctl.zig");
const arm64 = @import("mirage-arm64");

const Its = @This();

const nr = struct {
    const create_device = 0xe0;
    const set_device_attr = 0xe1;
};

/// `KVM_DEV_TYPE_ARM_VGIC_ITS`.
const device_type_vgic_its = 8;

/// `KVM_DEV_ARM_VGIC_GRP_*`, `KVM_VGIC_ITS_ADDR_TYPE` and `KVM_DEV_ARM_VGIC_CTRL_INIT`.
const group_addr = 0;
const group_ctrl = 4;
const addr_type_its = 4;
const ctrl_init = 0;

pub const Error = ioctl.Error;

fd: std.posix.fd_t,

pub fn create(vm: *Vm, base: u64) Error!Its {
    var request: Gic.CreateDevice = .{ .type = device_type_vgic_its, .fd = 0, .flags = 0 };
    _ = try ioctl.call(
        vm.fd,
        comptime ioctl.request(.read_write, Gic.CreateDevice, nr.create_device),
        @intFromPtr(&request),
    );

    const self: Its = .{ .fd = @intCast(request.fd) };
    errdefer _ = std.os.linux.close(self.fd);

    var at = base;
    try self.attribute(group_addr, addr_type_its, @intFromPtr(&at));
    try self.attribute(group_ctrl, ctrl_init, 0);
    return self;
}

fn attribute(self: Its, group: u32, attr: u64, addr: u64) Error!void {
    const request: Gic.DeviceAttr = .{ .flags = 0, .group = group, .attr = attr, .addr = addr };
    _ = try ioctl.call(
        self.fd,
        comptime ioctl.request(.write, Gic.DeviceAttr, nr.set_device_attr),
        @intFromPtr(&request),
    );
}

pub fn deinit(self: *Its) void {
    _ = std.os.linux.close(self.fd);
    self.* = undefined;
}

test "an interrupt translation service is created beside the controller" {
    var machine = Machine.create(testing.allocator(), 2) catch |err| switch (err) {
        error.NoKvm => return error.SkipZigTest,
        else => return err,
    };
    defer machine.deinit();
    const hv = machine.backend();
    _ = try hv.addVcpu();

    var gic = try Gic.create(&machine.vm, 1, arm64.fdt.gicd_base, arm64.fdt.gicr_base);
    defer gic.deinit();
    var its = try Its.create(&machine.vm, arm64.fdt.its_base);
    defer its.deinit();

    try std.testing.expect(its.fd > 0);
}
