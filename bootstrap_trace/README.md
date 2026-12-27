# XNU cold logger evidence

The original board image contains one exact copy of CI 52109868284's
diagnostic kernel. Its entry is at kernel offset 0x549490. The cold path
reaches the logger at 0x54b294 after the bootstrap table stores and DSB ISH.
The logger has no path back to common_start. Successful readback leads to
a WFE loop at offset 0x54b6f0. A failed guard leads to another WFE loop at
0x54b6f8. All addresses here are relative to the loaded Mach-O base.

From the repository root in the restored WSL workspace, run these read-only
checks with LLVM 22 and the original sibling m1-work directory.

~~~sh
python3 -B -m bootstrap_trace.verify
python3 -B -m bootstrap_trace.verify --guarded
python3 -B -m unittest -v bootstrap_trace.test_verify
~~~

The verifier assembles the pinned include separately, resolves its branch
relocation and compares all 1,132 bytes with the loaded Mach-O. Both original
PEs must contain the linked kernel exactly once. The control-flow check cuts
each selected guard from the graph in turn and requires the pixel store to
be unreachable. It assumes uninterrupted execution from the reviewed branch
with intact code. The original ArmVirt monitor and memory captures provide
separate checks of the table bytes, the 196 emitted bits and loop counters.
Each mode requires its own pinned source, images and full capture set.
No board launch is performed.

| Input | Board EFI | Board XNU | ArmVirt XNU |
| --- | --- | --- | --- |
| Original | 0xd9f319bc | 0xb9f319bc | 0x57c855df |
| Guarded | 0xd6681808 | 0xb6681808 | 0x5b2f28e8 |

## Why the screen cannot establish the terminal PC

The 128 MiB TCG test uses the original linked instructions in a disposable
guest. Its synthetic label is 0x54aa0104. There is no EFI, ADT, disk,
passthrough, networking or display sink. The guest contains only a partial
RAM bank. The actual loaded image and the synthetic plane are disjoint.
The 256 MiB descriptor range extends beyond that bank and overlaps the
plane. Translation stays off throughout, so this setup tests the logger's
guards only. It cannot validate a bootable allocation or physical ownership.

The observer sets the initial CPU PC and x0. After the cold path fills its
tables, it introduces one explicit fault per negative case. For the pixel
cases, a watchpoint identifies the requested store. After the guest loads
the written pixel back and before CMP, the observer changes one bit of x2
to model a bad read result. The framebuffer and kernel code stay unchanged
by that injection. The other three cases change only the selected guest
table entry or corner pixel. The harness checks the full guest image digest,
each table byte and all 1,920,000 BGRX bytes against an independent model.

| Fault at the logger | Branch PC in this guest | Terminal PC | Expected pixel stores |
| --- | --- | --- | ---: |
| None | n/a | 0x4074f6f0 | 9,216 |
| KVA L1 pointer at end of table pool | 0x4074f4c8 | 0x4074f6f8 | 0 |
| AF clear in KVA block 127 | 0x4074f4e0 | 0x4074f6f8 | 0 |
| Wrong bottom-right orange corner | 0x4074f564 | 0x4074f6f8 | 0 |
| First yellow pixel readback | 0x4074f6b8 | 0x4074f6f8 | 37 |
| Last yellow pixel readback | 0x4074f6b8 | 0x4074f6f8 | 9,216 |

The control and final failure have identical pixels and the same 25-byte
scratch record, yet different terminal PCs. A continuous, original, correctly
decoded orange-to-yellow recording paired with a controlled and independently
pinned launch can support cold-entry attribution. It cannot distinguish the
last readback failure from success or establish the final PC. The yellow code
contains a table pointer and CRC. Its payload omits the table bytes and any
signed attestation. The logger checks mapping type, address and AF for the
expected blocks. It does not inspect every permission bit or every unused
descriptor. A missing or partial picture cannot rule out earlier execution.

Use the retained evidence for ordinary regression. The original receipt
belongs only to these six direct TCG controls.

~~~sh
python3 -B -m bootstrap_trace.faults --replay ../round4/a04/fault-run03 \
  --sha256 276ae654900a4be968a9dec0767333de112a4863cf36bfa88089b67388a8ee07
~~~

For intentional recapture, supply a new local directory. The command refuses
an existing destination. Retain the newly printed receipt hash independently.

~~~sh
python3 -B -m bootstrap_trace.faults --capture ../round4/a04/new-controls
~~~
