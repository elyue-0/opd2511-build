/* QEMU virt only. A diskless direct boot has no UEFI driver to set up ramfb.
 * The loader supplies the XNU segments, archived boot arguments and pixels.
 * No stack, kernel patches or guest debug writes are used. */
.text
.global _start
_start:
    ldr     x9, =0x09020000             // virt fw-cfg from the virtual device tree
    ldr     x10, [x9, #16]
    ldr     x11, =0x47464320554d4551    // "QEMU CFG" DMA signature in memory order
    cmp     x10, x11
    b.ne    failure
    mov     w10, #0x1900                // FW_CFG_FILE_DIR, BE16
    strh    w10, [x9, #8]
    ldr     w10, [x9]
    rev     w10, w10
    cmp     w10, #256
    b.hi    failure
    ldr     x11, =0x666d61722f637465    // "etc/ramf"
next:
    cbz     w10, failure
    sub     w10, w10, #1
    ldr     x12, [x9]                   // size, selector, reserved
    ldr     x13, [x9]
    ldr     x14, [x9]
    .rept 5
    ldr     xzr, [x9]
    .endr
    cmp     x13, x11
    b.ne    next
    cmp     w14, #0x62                  // "b\0\0\0"
    b.ne    next
    rev     w13, w12
    cmp     w13, #28
    b.ne    failure
    ubfx    x12, x12, #32, #16          // selector in memory order
    mov     w13, #0x1800
    orr     w12, w12, w13, lsl #16      // SELECT | WRITE in BE32
    ldr     x14, =0x40500000            // private descriptor in guest RAM
    str     w12, [x14]
    mov     w12, #0x1c000000
    str     w12, [x14, #4]
    adr     x12, config
    rev     x12, x12
    str     x12, [x14, #8]
    dsb     sy
    rev     x12, x14
    str     x12, [x9, #16]
    dsb     sy
    ldr     w12, [x14]
    cbnz    w12, failure
    ldr     x0, =0x887a24000            // original boot_args PA
    ldr     x1, =0x88654d490            // original ordinary __start PA
    br      x1
failure:
    b       failure
.balign 8
config:
    .byte   0,0,0,0,0x46,0xca,0,0     // archived ramfb PA
    .byte   0x34,0x32,0x52,0x58        // DRM_FORMAT_XRGB8888
    .long   0
    .byte   0,0,3,0x20,0,0,2,0x58     // width 800, height 600
    .byte   0,0,0x0c,0x80               // stride 3200
.ltorg
