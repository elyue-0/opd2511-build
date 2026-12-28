    // AAPCS64 leaf, pre-rebase. No external references, data globals,
    // calls, SIMD, x18, boot service, clock, or stack protector dependency.
    .globl EXT(opd_s6_mark)
LEXT(opd_s6_mark)
LopdPaint:
    hint #34                      // BTI c
    cmp w0, #0x82
    b.eq LopdProfile
    sub w1, w0, #1
    cmp w1, #2
    b.hi LopdReject
LopdProfile:
    mrs x1, SCTLR_EL1
    mov x2, #0x1005
    and x1, x1, x2
    cmp x1, x2
    b.ne LopdReject
    mrs x1, MAIR_EL1
    ubfx x1, x1, #8, #8
    cmp x1, #0x44
    b.ne LopdReject
    mrs x1, TTBR0_EL1
    mrs x2, TTBR1_EL1
    add x3, x1, #1, lsl #12
    cmp x2, x3
    b.ne LopdReject
    tst x1, #4095
    b.ne LopdReject
    // The old roots lie within the guest load. Require the intact
    // diagnostic L1 descriptor, using the kernel's high mapping.
    movz x3, #0x8600, lsl #16
    movk x3, #8, lsl #32
    sub x2, x1, x3
    lsr x3, x2, #28
    cbnz x3, LopdReject
    movz x3, #0x0700, lsl #16
    movk x3, #0xfff0, lsl #32
    movk x3, #0xffff, lsl #48
    add x2, x3, x2
    ldr x2, [x2, #0x1800]
    add x3, x1, #32, lsl #12
    orr x3, x3, #3
    cmp x2, x3
    b.ne LopdReject

    // O5-v1. Root is the physical bootstrap TTBR0 value. Label class 5
    // is specific to this virtual diagnostic. Fields are byte-packed.
    sub sp, sp, #32
    mov x9, sp
    movz w2, #0x354f
    movk w2, #1, lsl #16
    orr w2, w2, w0, lsl #24
    str w2, [x9]
    mvn w2, w0
    strb w2, [x9, #4]
    mov w2, #0x5a
    strb w2, [x9, #5]
    movz w2, #0x0702
    movk w2, #0x56a0, lsl #16
    mvn w3, w2
    mov w4, #0
LopdPack:
    add x5, x9, x4
    strb w1, [x5, #6]
    lsr x1, x1, #8
    cmp w4, #4
    b.hs LopdTail
    strb w2, [x5, #14]
    strb w3, [x5, #18]
    lsr w2, w2, #8
    lsr w3, w3, #8
LopdTail:
    add w4, w4, #1
    cmp w4, #8
    b.ne LopdPack
    mov w1, #0xffff
    mov w2, #0x1021
    mov x3, #0
LopdByte:
    ldrb w4, [x9, x3]
    eor w1, w1, w4, lsl #8
    mov w5, #8
LopdBit:
    tst w1, #0x8000
    lsl w1, w1, #1
    eor w6, w1, w2
    csel w1, w6, w1, ne
    subs w5, w5, #1
    b.ne LopdBit
    add x3, x3, #1
    cmp x3, #22
    b.ne LopdByte
    lsr w2, w1, #8
    strb w2, [x9, #22]
    strb w1, [x9, #23]
    mov w2, #0xc0
    strb w2, [x9, #24]

    // Render by row. Every 32-bit store preserves X and is read back.
    movz x10, #0x9c0
    movk x10, #0xffc0, lsl #32
    movk x10, #0xffff, lsl #48
    mov x11, #13568
    mov w12, #6
    mov w13, #14
    mov x14, #0
LopdLine:
    udiv w6, w14, w12
    mov x15, #0
LopdPixel:
    udiv w7, w15, w12
    orr w8, w6, w7
    mov w0, #0x80ff
    cbz w8, LopdStore
    mov w0, #0xffff00
    cbz w6, LopdStore
    cbz w7, LopdStore
    cmp w6, #15
    b.eq LopdStore
    cmp w7, #15
    b.eq LopdStore
    madd w2, w6, w13, w7
    sub w2, w2, #15
    lsr w3, w2, #3
    ldrb w4, [x9, x3]
    and w2, w2, #7
    eor w2, w2, #7
    lsr w4, w4, w2
    eor w4, w4, w6
    eor w4, w4, w7
    and w4, w4, #1
    neg w4, w4
    and w0, w4, #0xffffff
LopdStore:
    ldr w1, [x10, x15, lsl #2]
    and w1, w1, #0xff000000
    orr w0, w1, w0
    str w0, [x10, x15, lsl #2]
    dsb sy
    ldr w1, [x10, x15, lsl #2]
    cmp w0, w1
    b.ne LopdReject
    add x15, x15, #1
    cmp x15, #96
    b.ne LopdPixel
    add x10, x10, x11
    add x14, x14, #1
    cmp x14, #96
    b.ne LopdLine
    add sp, sp, #32
    ret
LopdReject:
    b LopdReject
