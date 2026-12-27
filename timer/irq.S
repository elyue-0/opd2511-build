// Freestanding QEMU virt only. No boot ABI, stack, calls, firmware or console.
// x19..x28 persist across IRQ. x8..x17 belong only to the handler.
.section .text
.global _start, vectors, wait_start, wait_end, finished, parked
_start:
    msr daifset, #15
    msr spsel, #1
    adr x19, result
    adr x0, vectors
    msr vbar_el1, x0
    isb
    str x0, [x19, #120]
    mrs x0, CurrentEL
    mrs x1, MIDR_EL1
    mrs x2, MPIDR_EL1
    mrs x3, CNTFRQ_EL0
    stp x0, x1, [x19, #8]
    stp x2, x3, [x19, #24]
    cmp x0, #4
    b.ne fault
    ldr x4, =0x000f0510
    cmp x1, x4
    b.ne fault
    mov x4, #0x80000000
    cmp x2, x4
    b.ne fault
    ldr x4, =19200000
    cmp x3, x4
    b.ne fault

    // QEMU FDT is checked by the host before this image can be run.
    ldr x20, =VIRT_DIST
    ldr x21, =VIRT_REDIST
    add x22, x21, #0x10000
    msr CNTV_CTL_EL0, xzr
    mov x4, #0xffe8
    ldr w0, [x20, x4]
    ldr x1, [x21, #8]
    stp x0, x1, [x19, #40]
    ubfx w0, w0, #4, #4
    cmp w0, #3
    b.ne fault
    lsr x1, x1, #32
    cbnz x1, fault
    ldr w0, [x21, #0x14]
    bic w0, w0, #2
    str w0, [x21, #0x14]
1:  ldr w0, [x21, #0x14]
    tbnz w0, #2, 1b
    ldr w0, [x20]
    bic w0, w0, #3
    orr w0, w0, #0x10
    str w0, [x20]
2:  ldr w0, [x20]
    tbnz w0, #31, 2b
    mov w0, #1 << 27
    str w0, [x22, #0x180]     // ICENABLER0
    str w0, [x22, #0x280]     // ICPENDR0
    str w0, [x22, #0x80]      // Group 1
    str wzr, [x22, #0xd00]
    mov w0, #0x60
    strb w0, [x22, #0x41b]   // PPI 27 priority
    mrs x0, ICC_SRE_EL1
    orr x0, x0, #1
    msr ICC_SRE_EL1, x0
    isb
    mrs x0, ICC_CTLR_EL1
    bic x0, x0, #2
    msr ICC_CTLR_EL1, x0
    mov x0, #0xff
    msr ICC_PMR_EL1, x0
    msr ICC_BPR1_EL1, xzr
    ldr w0, [x20]
    orr w0, w0, #2
    str w0, [x20]
3:  ldr w0, [x20]
    tbnz w0, #31, 3b
    mov x0, #1
    msr ICC_IGRPEN1_EL1, x0
    dsb sy
    isb
    ldr w0, [x20]
    mrs x1, ICC_SRE_EL1
    mrs x2, ICC_IGRPEN1_EL1
    mrs x3, ICC_PMR_EL1
    stp x0, x1, [x19, #56]
    stp x2, x3, [x19, #72]
    mov x28, #0
    mov x24, #0
    add x23, x19, #128

    // For phases 0,1,2 keep exactly one gate closed until 200 us after
    // expiry. Phase 3 leaves all gates open for ordinary deadline delivery.
phase:
    msr daifset, #2
    str x24, [x23]
    mov w0, #1 << 27
    cmp x24, #1
    b.eq 1f
    str w0, [x22, #0x100]
    b 2f
1:  str w0, [x22, #0x180]
2:  dsb sy
    isb
    // Independent rate cross-check. At TCG icount shift=0 each guest
    // instruction advances virtual time by 1 ns. No IRQ or WFI in loop.
    ldr x2, =500000
    mrs x3, CNTVCT_EL0
1:  subs x2, x2, #1
    b.ne 1b
    isb
    mrs x4, CNTVCT_EL0
    sub x4, x4, x3
    str x4, [x23, #184]
    cbz x24, 3f
    msr daifclr, #2
3:  mov x0, #19200
    isb
    mrs x26, CNTVCT_EL0
    add x25, x26, x0
    stp x26, x25, [x23, #8]
    msr CNTV_CVAL_EL0, x25
    mov x0, #1
    mov x1, #3
    cmp x24, #2
    csel x0, x1, x0, eq
    msr CNTV_CTL_EL0, x0
    isb
    cmp x24, #3
    b.eq snapshot
    add x0, x25, #3840
4:  isb
    mrs x1, CNTVCT_EL0
    cmp x1, x0
    b.lo 4b
snapshot:
    mrs x0, CNTVCT_EL0
    mrs x1, DAIF
    mrs x2, CNTV_CTL_EL0
    ldr w3, [x22, #0x100]
    ldr w4, [x22, #0x200]
    mrs x5, ICC_HPPIR1_EL1
    stp x0, x1, [x23, #24]
    stp x2, x3, [x23, #40]
    stp x4, x5, [x23, #56]
    str x28, [x23, #72]
    mrs x0, CNTVCT_EL0
    str x0, [x23, #80]
    mov w1, #1 << 27
    mov x2, #1
    add x27, x25, #0x10000
wait_start:
    cbnz x24, 1f
    msr daifclr, #2
    b 3f
1:  cmp x24, #1
    b.ne 2f
    str w1, [x22, #0x100]
    b 3f
2:  cmp x24, #2
    b.ne 3f
    msr CNTV_CTL_EL0, x2
3:  dsb sy
    isb
4:  mrs x0, CNTVCT_EL0
    cmp x0, x27
    b.hs fault
    cmp x28, x24
    b.eq 4b
wait_end:
    isb
    mrs x0, CNTVCT_EL0
    stp x0, x28, [x23, #168]
    add x24, x24, #1
    cmp x28, x24
    b.ne fault
    add x23, x23, #192
    cmp x24, #4
    b.ne phase
    msr daifset, #2
    str x28, [x19, #88]
    mov x0, #4
    b finish
fault:
    msr daifset, #15
    mrs x1, ESR_EL1
    mrs x2, ELR_EL1
    mrs x3, DAIF
    stp x1, x2, [x19, #96]
    str x3, [x19, #112]
    mov x0, #0xbad
finish:
    dsb sy
    str x0, [x19]
    dsb sy
finished:
    wfi
parked:
    b finished

irq:
    mrs x8, CNTVCT_EL0
    mrs x9, ICC_IAR1_EL1
    ldr w10, [x22, #0x300]
    mrs x11, CNTV_CVAL_EL0
    mrs x12, CNTV_CTL_EL0
    mrs x13, SPSR_EL1
    mrs x14, ELR_EL1
    mrs x15, DAIF
    cmp x9, #27
    b.ne fault
    cmp x28, x24
    b.ne fault
    cmp x24, #4
    b.hs fault
    stp x8, x9, [x23, #88]
    stp x10, x11, [x23, #104]
    stp x12, x13, [x23, #120]
    stp x14, x15, [x23, #136]
    msr CNTV_CTL_EL0, xzr
    isb
    msr ICC_EOIR1_EL1, x9
    dsb sy
    isb
    mrs x16, CNTV_CTL_EL0
    ldr w17, [x22, #0x300]
    stp x16, x17, [x23, #152]
    add x28, x28, #1
    eret

.balign 2048
vectors:
.rept 5
    b fault
    .balign 128
.endr
    b irq                // Current EL with SPx, IRQ
    .balign 128
.rept 10
    b fault
    .balign 128
.endr
.ltorg
.section .data
.global result
result:
    .zero 896
