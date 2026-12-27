/* Disposable 64 MiB ArmVirt unit test. No firmware, XNU or Apple code. */
.section .text
.global _start
_start:
    msr daifset, #0xf
    mov x0, #0x40010000
    mov x1, #0x7000
    mov x2, x0
1:  str xzr, [x2], #8
    subs x1, x1, #8
    b.ne 1b
    add x1, x0, #0x1000
    add x2, x0, #0x2000
    add x3, x0, #0x3000
    orr x4, x1, #3
    str x4, [x0]
    orr x4, x2, #3
    str x4, [x1, #8]
    orr x4, x3, #3
    str x4, [x2]
    /* Kernel RX page, user RX page and user RW/XN stack. */
    ldr x4, =0x40080783
    str x4, [x3, #1024]
    /* A different L0 path for 0x123445678000 makes a mistaken
       identity map or skipped level observable. */
    add x1, x0, #0x4000
    add x2, x0, #0x5000
    add x3, x0, #0x6000
    orr x4, x1, #3
    str x4, [x0, #288]
    orr x4, x2, #3
    str x4, [x1, #1672]
    orr x4, x3, #3
    str x4, [x2, #344]
    ldr x4, =0x400817c3
    str x4, [x3, #960]
    ldr x4, =0x0060000040082743
    str x4, [x3, #968]
    mov x4, #0xff
    msr mair_el1, x4
    ldr x4, =0x0000000280803511
    msr tcr_el1, x4
    msr ttbr0_el1, x0
    dsb sy
    isb
    tlbi vmalle1
    dsb sy
    isb
    mrs x4, sctlr_el1
    orr x4, x4, #1
    orr x4, x4, #4
    orr x4, x4, #0x1000
    msr sctlr_el1, x4
    isb
    ldr x1, =0x4008c000
    msr tpidr_el1, x1
    ldr x1, =0x123445679fe0
    msr sp_el0, x1
    ldr x1, =0x123445678bf0
    msr elr_el1, x1
    mov x1, #0x3c0
    msr spsr_el1, x1
    mov x0, #0
    eret
    .ltorg
    .balign 4096
    .space 0xbf0
user_entry:
    mov x0, sp
    nop
    b .
    .space 52
