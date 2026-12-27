// Diskless TCG caller only. x4 can add strict alignment and x5 can enable
// FP/SIMD. No register bits are cleared. The virtual MMU stays off.
.text
.p2align 2
.globl _entry, _returned
_entry:
    mrs x2, CPACR_EL1
    orr x2, x2, x5
    msr CPACR_EL1, x2
    isb
    mrs x2, SCTLR_EL1
    orr x2, x2, x4
    msr SCTLR_EL1, x2
    isb
    blr x3
_returned:
    b .
.data
.p2align 3
.globl _signature
_signature:
    .quad 0x50454d31
