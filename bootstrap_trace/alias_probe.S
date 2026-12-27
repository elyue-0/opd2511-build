// Standalone AArch64 fixture for a single synthetic EL1 CPU.
// No XNU instructions, platform services or device access.
.text
.p2align 12
opd_probe:
    b Lentry
    nop
Linput:
    .space 72

// The caller and the exception handler both exercise their active stack.
// Preserve the original SP in x1. No stage may complete without ERET.
.macro test_stage number
    mov x0, #\number
    mov x1, sp
    stp x0, x1, [sp, #-16]!
    svc #0x51
    ldp x2, x3, [sp], #16
    cmp x2, x0
    b.ne Lfail
    cmp x3, x1
    b.ne Lfail
    str x2, [x28, #104]
    add x28, x28, #128
.endm

Lentry:
    msr DAIFSet, #0xf
    adr x9, Linput
    ldp x20, x21, [x9]          // Low vector PA and high vector KVA
    ldp x22, x23, [x9, #16]     // Exception and interrupt physical stack tops
    ldp x24, x25, [x9, #32]     // Upper alias bias and lower root
    ldp x26, x27, [x9, #48]     // Bootstrap TCR and enabled SCTLR
    ldr x28, [x9, #64]          // Private record page, identity mapped
    msr SPSel, #1
    mov sp, x22
    msr VBAR_EL1, x20
    isb
    test_stage 1
    msr SPSel, #0
    mov sp, x23
    test_stage 2
    dsb sy
    msr TCR_EL1, x26
    mov x9, #0xff
    msr MAIR_EL1, x9            // This fixture uses only memory attribute 0
    msr TTBR0_EL1, x25
    add x9, x25, #4096
    msr TTBR1_EL1, x9
    isb
    test_stage 3
    msr SCTLR_EL1, x27
    isb
    test_stage 4
    // Identity remains valid. Change the banked stacks one at a time.
    msr SPSel, #1
    add x9, x22, x24
    mov sp, x9
    test_stage 5
    msr SPSel, #0
    add x9, x23, x24
    mov sp, x9
    test_stage 6
    // Both stack aliases are now high, then install the high vectors.
    msr VBAR_EL1, x21
    isb
    test_stage 7
    adr x9, Lupper
    add x9, x9, x24
    br x9
Lupper:
    test_stage 8
    dsb sy
opd_done:
Ldone:
    b Ldone
opd_failed:
Lfail:
    b Lfail

// This separate page is copied into two distinct vector locations.
// Only the current-EL synchronous slots participate in the test.
.p2align 12
opd_vectors:
    b Lhandler
    .rept 31
        nop
    .endr
    .rept 3
        b .
        .rept 31
            nop
        .endr
    .endr
    b Lhandler
    .rept 31
        nop
    .endr
    .rept 11
        b .
        .rept 31
            nop
        .endr
    .endr
opd_handler:
Lhandler:
    stp x0, x1, [sp, #-16]!
    mov x2, sp
    adr x3, Lhandler
    mrs x4, ELR_EL1
    mrs x5, ESR_EL1
    mrs x6, SPSR_EL1
    mrs x7, SCTLR_EL1
    mrs x8, VBAR_EL1
    mrs x9, SP_EL0
    mrs x10, TTBR0_EL1
    mrs x11, TTBR1_EL1
    mrs x12, TCR_EL1
    stp x0, x1, [x28]
    stp x2, x3, [x28, #16]
    stp x4, x5, [x28, #32]
    stp x6, x7, [x28, #48]
    stp x8, x9, [x28, #64]
    stp x10, x11, [x28, #80]
    str x12, [x28, #96]
    ldp x0, x1, [sp], #16
    eret
