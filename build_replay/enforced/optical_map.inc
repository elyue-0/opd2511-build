    // Only the pinned 34 GiB TCG configuration. No firmware, probes or MMIO.
    // x2 is the last L2 page allocated by this cold path. No stack yet.
    cbnz x21, LopdMapReject
    mov x9, #0x10000000
    cmp x24, x9
    b.ne LopdMapReject
    // Require the exact ArmVirt placement and complete boot video tuple.
    movz x9, #0x4000
    movk x9, #0x8600, lsl #16
    movk x9, #8, lsl #32
    cmp x23, x9
    b.ne LopdMapReject
    cmp x25, x23
    b.lo LopdMapReject
    tst x25, #4095
    b.ne LopdMapReject
    add x10, x25, #34, lsl #12
    cmp x10, x20
    b.hi LopdMapReject
    ldp x10, x11, [x20, #40]
    cmp x11, #1
    b.ne LopdMapReject
    movz x12, #0xfc80, lsl #16
    cmp x10, x12
    b.ne LopdMapReject
    ldp x10, x11, [x20, #56]
    cmp x11, #3392
    b.ne LopdMapReject
    cmp x10, x11, lsl #2
    b.ne LopdMapReject
    ldp x10, x11, [x20, #72]
    cmp x10, #2400
    b.ne LopdMapReject
    cmp x11, #32
    b.ne LopdMapReject
    add x9, x25, #3, lsl #12
    cmp x2, x9
    b.ne LopdMapReject
    ldr x9, [x25, #0x1800]        // TTBR1 L1[256]
    cbnz x9, LopdMapReject
    add x9, x25, #32, lsl #12    // last two pages of the 34-page pool
    add x10, x9, #1, lsl #12
    mov x11, x9
    mov x12, #512
LopdZero:
    ldp x13, x14, [x11], #16
    orr x13, x13, x14
    cbnz x13, LopdMapReject
    subs x12, x12, #1
    b.ne LopdZero

    // Each row spans 384 bytes and at most two pages. The two end
    // indices are equal unless a row straddles a 4 KiB boundary.
    movz x11, #0x9607
    movk x11, #0xfd6e, lsl #16
    movk x11, #0x0060, lsl #48   // PA0, XN at EL0/1, outer, AF, normal NC
    mov x12, #0x9c0
    mov x13, #96
LopdRow:
    lsr x14, x12, #12
    add x15, x11, x14, lsl #12
    str x15, [x10, x14, lsl #3]
    add x15, x12, #383
    lsr x15, x15, #12
    cmp x15, x14
    b.eq LopdNext
    add x14, x11, x15, lsl #12
    str x14, [x10, x15, lsl #3]
LopdNext:
    add x12, x12, #3, lsl #12
    add x12, x12, #0x500
    subs x13, x13, #1
    b.ne LopdRow
    orr x10, x10, #3
    str x10, [x9]                // L2[0] points at the new L3 page
    dsb ishst
    orr x9, x9, #3
    str x9, [x25, #0x1800]       // publish only the populated table
    dsb ish
    b LopdMapped
LopdMapReject:
    b LopdMapReject
LopdMapped:
