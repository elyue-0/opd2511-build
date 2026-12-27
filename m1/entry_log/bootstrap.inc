// Dedicated opt-in XNU diagnostic. Only the cold path reaches this point,
// after XNU populated and synchronized both of its own bootstrap tables.
// The kernel is still running with physical addresses. No calls, no SP,
// no firmware services, no external data references and no fall-through.
// On any disagreement leave the previous picture in place.
.globl _opd_bootstrap_log
_opd_bootstrap_log:
Lopd_pc:
    mrs     x0, CurrentEL
    cmp     x0, #4
    b.ne    Lopd_reject
    mrs     x1, DAIF
    cmp     x1, #0x3c0
    b.ne    Lopd_reject
    mrs     x2, SCTLR_EL1
    mov     x0, #0x1005
    tst     x2, x0
    b.ne    Lopd_reject
    cbnz    x21, Lopd_reject
    cbnz    x26, Lopd_reject
    mov     x0, #0x10000000
    cmp     x24, x0
    b.ne    Lopd_reject
    movz    x0, #0x4000
    movk    x0, #0x0700, lsl #16
    movk    x0, #0xfff0, lsl #32
    movk    x0, #0xffff, lsl #48
    cmp     x22, x0
    b.ne    Lopd_reject
    eor     x0, x23, x22
    tst     x0, #0x1fffff
    b.ne    Lopd_reject
    add     x0, x23, x24
    lsr     x0, x0, #39
    cbnz    x0, Lopd_reject
    cmp     x25, x23
    b.lo    Lopd_reject
    tst     x25, #4095
    b.ne    Lopd_reject
    add     x0, x25, #34, lsl #12
    cmp     x20, x0
    b.lo    Lopd_reject
    tst     x20, #0x3fff
    b.ne    Lopd_reject
    sub     x0, x20, x23
    mov     x2, #0x4000000
    cmp     x0, x2
    b.hs    Lopd_reject
    ldr     x0, [x20, #32]
    add     x2, x20, #4, lsl #12
    cmp     x0, x2
    b.ne    Lopd_reject
    ldr     w0, [x20]
    movz    w2, #2
    movk    w2, #2, lsl #16
    cmp     w0, w2
    b.ne    Lopd_reject

    // The adjacent record is outside the 0x480-byte boot_args. It is
    // supplied in the same allocated 16K page. Never take a store address
    // directly from it. Check all fields against independent observations.
    add     x19, x20, #0x480
    ldr     w0, [x19]
    movz    w2, #0x4c45
    movk    w2, #0x3152, lsl #16
    cmp     w0, w2
    b.ne    Lopd_reject
    ldr     w0, [x19, #4]
    mvn     w2, w2
    cmp     w0, w2
    b.ne    Lopd_reject
    ldr     w27, [x19, #8]
    ldr     w0, [x19, #12]
    mvn     w2, w27
    cmp     w0, w2
    b.ne    Lopd_reject
    tst     w27, #0x0fffffff
    b.eq    Lopd_reject
    ldr     x0, [x19, #32]
    cmp     x0, x25
    b.ne    Lopd_reject
    ldr     x0, [x19, #40]
    cmp     x0, x20
    b.ne    Lopd_reject
    ldr     x0, [x19, #48]
    cmp     x0, x23
    b.ne    Lopd_reject
    adr     x0, Lopd_pc
    ldr     x2, [x19, #56]
    cmp     x0, x2
    b.ne    Lopd_reject
    // Runtime CPU distinguishes OPD2511 from an ArmVirt-only ramfb.
    mrs     x3, MPIDR_EL1
    mrs     x4, CNTFRQ_EL0
    mrs     x5, MIDR_EL1
    lsr     w0, w27, #28
    cmp     w0, #11
    b.ne    Lopd_vm
    movz    x2, #0x0021
    movk    x2, #0x512f, lsl #16
    cmp     x5, x2
    b.ne    Lopd_reject
    mov     x2, #0x80000000
    cmp     x3, x2
    b.ne    Lopd_reject
    movz    x2, #0xf800
    movk    x2, #0x124, lsl #16
    cmp     x4, x2
    b.ne    Lopd_reject
    // B28 and the retained OPD2511 center. 3392 pixels per row, BGRX.
    movz    x16, #0x99c0
    movk    x16, #0xfd6e, lsl #16
    mov     x17, #13568
    b       Lopd_geometry
Lopd_vm:
    cmp     w0, #5
    b.ne    Lopd_reject
    movz    x2, #0x0510
    movk    x2, #0x000f, lsl #16
    cmp     x5, x2
    b.ne    Lopd_reject
    mov     x2, #0x80000000
    cmp     x3, x2
    b.ne    Lopd_reject
    movz    x2, #0xaca0
    movk    x2, #0x03b9, lsl #16
    cmp     x4, x2
    b.ne    Lopd_reject
    movz    x16, #0x5380
    movk    x16, #0x46d6, lsl #16
    ldr     x2, [x19, #16]
    cmp     x16, x2
    b.eq    Lopd_vm_stride
    movk    x16, #0x46d7, lsl #16
Lopd_vm_stride:
    mov     x17, #3200
Lopd_geometry:
    ldr     x0, [x19, #16]
    cmp     x0, x16
    b.ne    Lopd_reject
    ldr     x0, [x19, #24]
    cmp     x0, x17
    b.ne    Lopd_reject

    // Verify all 128 blocks in each of the identity and kernel mappings.
    // Do not follow an L1 pointer outside XNU's own 34-page table pool.
    add     x11, x25, #2, lsl #12
    add     x12, x25, #34, lsl #12
    mov     x13, x25
    mov     x6, x23
Lopd_walk:
    and     x7, x23, #0xffffffffffe00000
    mov     w8, #128
Lopd_l1:
    ubfx    x0, x6, #30, #9
    ldr     x9, [x13, x0, lsl #3]
    and     x0, x9, #3
    cmp     x0, #3
    b.ne    Lopd_reject
    and     x9, x9, #0x0000fffffffff000
    cmp     x9, x11
    b.lo    Lopd_reject
    cmp     x9, x12
    b.hs    Lopd_reject
    ubfx    x0, x6, #21, #9
    ldr     x10, [x9, x0, lsl #3]
    and     x0, x10, #3
    cmp     x0, #1
    b.ne    Lopd_reject
    tbz     x10, #10, Lopd_reject
    and     x10, x10, #0x0000ffffffe00000
    cmp     x10, x7
    b.ne    Lopd_reject
    add     x7, x7, #512, lsl #12
    add     x6, x6, #512, lsl #12
    subs    w8, w8, #1
    b.ne    Lopd_l1
    cmp     x13, x25
    b.ne    Lopd_walked
    add     x13, x25, #1, lsl #12
    mov     x6, x22
    b       Lopd_walk
Lopd_walked:
    // Check old locator and three orange corners again after the MMU change.
    ldr     w0, [x16]
    and     w0, w0, #0xffffff
    mov     w2, #0x80ff
    cmp     w0, w2
    b.ne    Lopd_reject
    mov     x6, #95
    madd    x6, x6, x17, x16
    movz    w2, #0x4000
    movk    w2, #0x00ff, lsl #16
    ldr     w0, [x16, #380]
    and     w0, w0, #0xffffff
    cmp     w0, w2
    b.ne    Lopd_reject
    ldr     w0, [x6]
    and     w0, w0, #0xffffff
    cmp     w0, w2
    b.ne    Lopd_reject
    ldr     w0, [x6, #380]
    and     w0, w0, #0xffffff
    cmp     w0, w2
    b.ne    Lopd_reject
    // Build a 24-byte kernel log entry at args+0x4c0. Byte stores avoid
    // unaligned Normal-memory assumptions while address translation is off.
    add     x19, x19, #64
    lsr     w0, w1, #6
    orr     w0, w0, #0xe0
    strb    w0, [x19]
    mov     x6, #1
Lopd_affinity:
    strb    w3, [x19, x6]
    lsr     x3, x3, #8
    add     x6, x6, #1
    cmp     x6, #6
    b.lo    Lopd_affinity
    mov     x7, x25
Lopd_rate:
    strb    w4, [x19, x6]
    lsr     x4, x4, #8
    add     x6, x6, #1
    cmp     x6, #10
    b.lo    Lopd_rate
Lopd_tables:
    strb    w7, [x19, x6]
    lsr     x7, x7, #8
    add     x6, x6, #1
    cmp     x6, #18
    b.lo    Lopd_tables
Lopd_label:
    strb    w27, [x19, x6]
    lsr     w27, w27, #8
    add     x6, x6, #1
    cmp     x6, #22
    b.lo    Lopd_label
    mov     w8, #0xffff
    mov     w9, #0x1021
    mov     x6, #0
Lopd_crc_byte:
    ldrb    w0, [x19, x6]
    eor     w8, w8, w0, lsl #8
    mov     w7, #8
Lopd_crc_bit:
    lsl     w8, w8, #1
    tbz     w8, #16, Lopd_crc_next
    eor     w8, w8, w9
Lopd_crc_next:
    subs    w7, w7, #1
    b.ne    Lopd_crc_bit
    add     x6, x6, #1
    cmp     x6, #22
    b.lo    Lopd_crc_byte
    lsr     w0, w8, #8
    strb    w0, [x19, #22]
    strb    w8, [x19, #23]
    mov     w0, #0x30
    strb    w0, [x19, #24]
    dsb     sy

    // Emit one 6x6 module at a time. Preserve the X byte of each pixel.
    // Only the CPU here in XNU can produce a yellow frame.
    mov     x6, #0
    mov     x15, #0
Lopd_y:
    mov     x7, #0
Lopd_x:
    orr     x0, x6, x7
    mov     w8, #0x80ff
    cbz     x0, Lopd_block
    mov     w8, #0xffff00
    cbz     x6, Lopd_block
    cbz     x7, Lopd_block
    cmp     x6, #15
    b.eq    Lopd_block
    cmp     x7, #15
    b.eq    Lopd_block
    lsr     x0, x15, #3
    ldrb    w8, [x19, x0]
    mvn     w0, w15
    and     w0, w0, #7
    lsr     w8, w8, w0
    eor     w8, w8, w6
    eor     w8, w8, w7
    and     w8, w8, #1
    neg     w8, w8
    and     w8, w8, #0xffffff
    add     x15, x15, #1
Lopd_block:
    mov     x0, #6
    mul     x9, x6, x0
    madd    x9, x9, x17, x16
    mov     x0, #24
    madd    x9, x7, x0, x9
    mov     x10, #6
Lopd_row:
    mov     x11, #0
Lopd_pixel:
    ldr     w0, [x9, x11]
    and     w0, w0, #0xff000000
    orr     w0, w0, w8
    str     w0, [x9, x11]
    dsb     sy
    ldr     w2, [x9, x11]
    cmp     w2, w0
    b.ne    Lopd_reject
    add     x11, x11, #4
    cmp     x11, #24
    b.lo    Lopd_pixel
    add     x9, x9, x17
    subs    x10, x10, #1
    b.ne    Lopd_row
    add     x7, x7, #1
    cmp     x7, #16
    b.lo    Lopd_x
    add     x6, x6, #1
    cmp     x6, #16
    b.lo    Lopd_y
    dsb     sy
.globl _opd_bootstrap_park
_opd_bootstrap_park:
    wfe
    b       _opd_bootstrap_park
.globl _opd_bootstrap_reject
_opd_bootstrap_reject:
Lopd_reject:
    wfe
    b       Lopd_reject
