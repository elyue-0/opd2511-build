#include <AsmMacroLib.h>
// QEMU-only receive-side witness. This is not an XNU entry point.
// No calls, stack access, firmware, UART or framebuffer access.
ASM_FUNC(RamProbe)
  adr x9, RamProbe
  add x10, x0, #0x480
  stp x0, x9, [x10, #112]
  mrs x11, CurrentEL
  mrs x12, DAIF
  stp x11, x12, [x10, #128]
  mrs x11, SCTLR_EL1
  mrs x12, TCR_EL1
  stp x11, x12, [x10, #144]
  mov x11, sp
  ldr w12, [x0]
  stp x11, x12, [x10, #160]
  ldr x11, [x0, #0x10]
  ldr x12, [x10, #8]
  mvn x12, x12
  stp x11, x12, [x10, #176]
  dsb sy
  mov x11, #5
  str x11, [x10]
  dsb sy
1:
  wfe
  b 1b
