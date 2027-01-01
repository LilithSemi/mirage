//! Runs `work` on the enclave processor and stops in `wfi`.

const work = @import("work.zig");

export fn _start() linksection(".text.start") callconv(.naked) noreturn {
    asm volatile (
        \\ li sp, 0x40000
        \\ tail main
    );
}

export fn main() noreturn {
    const seed: *const volatile u32 = @ptrFromInt(0x40000);
    const out: *[work.len]u32 = @ptrFromInt(0x40004);
    out.* = @splat(0);
    work.run(seed.*, out);
    while (true) asm volatile ("wfi");
}
