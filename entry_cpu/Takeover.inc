  UINT64 Raw;
  EFI_STATUS Status=C->Bs->ExitBootServices(C->Image,C->Map.Key);
  /* First retain the firmware DAIF. Before testing status or accessing
     memory, mask exceptions, take over VBAR and check both readbacks. */
  __asm__ __volatile__(
    "mrs %0, DAIF\n"
    "msr DAIFSet, #15\n"
    "adr x9, OpdEntryFaultVectors\n"
    "msr VBAR_EL1, x9\n"
    "isb\n"
    "mrs x10, VBAR_EL1\n"
    "cmp x10, x9\n"
    "b.ne .\n"
    "mrs x10, DAIF\n"
    "cmp x10, #0x3c0\n"
    "b.ne .\n"
    : "=r"(Raw) :: "x9","x10","cc","memory");
  if(Status!=EFI_SUCCESS)PostHold("HOLD EBS_FAILED");
  /* Only on success. EntryProfile permits 16..256 byte D-cache lines.
     A 16-byte stride covers every line without touching either neighbor.
     DarwinEnter later invalidates the I-cache and synchronizes the PE. */
  __asm__ __volatile__(
    "adr x9, OpdEntryFaultVectors\n"
    "add x10, x9, #0x800\n"
    "1: dc cvac, x9\n"
    "add x9, x9, #16\n"
    "cmp x9, x10\n"
    "b.lo 1b\n"
    "dsb sy\n"
    ::: "x9","x10","cc","memory");
