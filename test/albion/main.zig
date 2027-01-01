//! A main firmware for the enclave to check. No hart runs it.

const message = "main firmware of the host".*;

export fn _start() linksection(".text.start") callconv(.naked) noreturn {
    asm volatile (
        \\1: wfi
        \\ j 1b
    );
}

export const data: [message.len]u8 linksection(".rodata") = message;
