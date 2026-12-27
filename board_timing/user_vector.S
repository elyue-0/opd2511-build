/* Only synchronous exceptions from AArch64 EL0 are accepted. */
.text
.p2align 11
.globl _opd_vectors
_opd_vectors:
.rept 8
    b .
    .space 124
.endr
    b Lsvc
    .space 124
.rept 7
    b .
    .space 124
.endr

Lsvc:
    stp x1, x2, [sp, #-160]!
    stp x3, x4, [sp, #16]
    stp x5, x6, [sp, #32]
    stp x7, x8, [sp, #48]
    stp x9, x10, [sp, #64]
    stp x11, x12, [sp, #80]
    stp x13, x14, [sp, #96]
    stp x15, x16, [sp, #112]
    stp x17, x18, [sp, #128]
    stp x29, x30, [sp, #144]
    mrs x0, ESR_EL1
    mov x1, x16
    bl _opd_kernel_time
    ldp x29, x30, [sp, #144]
    ldp x17, x18, [sp, #128]
    ldp x15, x16, [sp, #112]
    ldp x13, x14, [sp, #96]
    ldp x11, x12, [sp, #80]
    ldp x9, x10, [sp, #64]
    ldp x7, x8, [sp, #48]
    ldp x5, x6, [sp, #32]
    ldp x3, x4, [sp, #16]
    ldp x1, x2, [sp], #160
.globl _svc_eret
_svc_eret:
    eret

.globl _user_start, _user_between, _user_after
_user_start:
    bl _mach_absolute_time
_user_between:
    bl _mach_continuous_time
_user_after:
    b .

#include "constants.inc"
#include "user.inc"
