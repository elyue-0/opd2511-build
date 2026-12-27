// EL1 only. This input section is merged into PE .text by lld-link.
// As with XNU's cold low vectors, each possible entry branches to itself.
// No stack, data access, system call, exception return or firmware call.
.section ".text.OpdEntryFaultVectors", "ax"
.p2align 11
.global OpdEntryFaultVectors
OpdEntryFaultVectors:
  .rept 16
    b .
    .rept 31
      nop
    .endr
  .endr
