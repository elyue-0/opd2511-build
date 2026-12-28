    // Leave the low alias after the original high SP and VBAR switch.
    adr x9, LopdHigh
    add x9, x9, x22
    sub x9, x9, x23
    br x9
LopdHigh:
    hint #36                     // BTI j
    adr x9, LopdHigh
    tbz x9, #63, LopdReject
    mov x10, sp
    tbz x10, #63, LopdReject
    tst x10, #15
    b.ne LopdReject
    mrs x9, VBAR_EL1
    tbz x9, #63, LopdReject
    sub x9, x9, x22
    lsr x9, x9, #28
    cbnz x9, LopdReject
    sub x10, x10, x22
    lsr x10, x10, #28
    cbnz x10, LopdReject
    mrs x9, TTBR0_EL1
    cmp x9, x25
    b.ne LopdReject
    mov x19, x30
    mov w0, #1
    bl LopdPaint
    mov x30, x19
