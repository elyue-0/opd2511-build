# OPD2511 timing and first timer interrupt

Run locally from the WSL build-ci checkout. These commands use Clang 22, the pinned B8 and B29 records, the raw OPD2511 FDT archive, the third experiment's archived readings, local M1 sources and the three chain captures named in guest.py. The last command also needs QEMU TCG and the linked diagnostic from CI 52109868284.

```sh
python3 -B -m board_timing.check
python3 -B -m unittest -v board_timing.test_timing
python3 -B -m board_timing.linked
```

* The first command replays saved register and translated RAM samples using symbols from each matching kernel collection. It compares the interrupt ID and reported clocks to SecureDT and the property predicates extracted from the pinned ArmCpu source. The host adapters stop before I/O registration or MMIO.
* The tablet projection selects the exact architected timer via its compatible string and follows the interrupt parent. The separate memory timer has the same clock frequency. The virtual timer's PPI number 11 gives INTID 27. The controller's own PPI 9 is distinct. The FDT specifies a redistributor stride of 0x40000. Dropping the stride would let ArmCpu select a fallback for which no board TYPER values have been observed.
* The last command creates an isolated virtual caller of the original linked PE_init_platform(false, args) and stops after pe_identify_machine returns. It supplies a test stack, enables SIMD in the guest and uses a physical ADT pointer in the test arguments. The linked kernel instructions remain unchanged. This direct function test enters neither the cold path nor arm_init. Its virtual CPU advertises 62.5 MHz independently of the supplied ADT. The archived guest IRQ runs observed a 19.2 MHz counter.
* The boot CPU has a clock provider reference without a fixed rate. Leave both CPU and bus clocks absent from the board projection. Host UBSan correctly flags the division by zero at pe_identify_machine.c line 198. The pinned ARM64 build executes UDIV with a zero divisor and returns with a zero bus_to_dec denominator. A timebase-hz override changes the reported timebase and scale while leaving this problem unresolved.

A passing comparison means the differences were reproduced. Physical handoff stays on **HOLD**. The evidence establishes no board MMIO ownership, observed GICR affinity, interrupt delivery, kernel entry or system boot. Temporary host and guest files stay in a private directory within this folder and are removed when each test finishes.
