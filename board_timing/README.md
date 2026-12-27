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

## Optional CPU and bus rates on OPD2511

The [UniXNU ADT contract](https://unixnu.com/porting/device-tree) describes a running CPU with a timebase. The [SM8850 reference DTSI](https://github.com/qqraise/OPPO-Pad-5-Pro-macOS/blob/1c42c75a3682133055f0293b48e55ff4772922c9/board/sm8850/dts/sm8850.dtsi) assigns the timer 19.2 MHz. In the archived tablet FDT, boot CPU clock specifier `<5 0>` points to [SCMI protocol 0x13](https://github.com/torvalds/linux/blob/master/Documentation/devicetree/bindings/firmware/arm%2Cscmi.yaml) domain 0. It supplies no static CPU or bus rate.

`optional-clocks.patch` is an opt-in change for a future OPD2511-only build. It is outside the linked M1 source manifest, entry logger and CI. Apply only to the four verified source revisions from `optional.py` in a separate tree. The following probes apply it to temporary copies automatically.

```sh
python3 -B -m board_timing.optional
python3 -B -m unittest -v board_timing.test_optional
```

The host probe replays the actual SecureDT and PE clock code, then compiles the affected publication blocks against test observers under AddressSanitizer and UBSan. It uses the two original ArmVirt ADT files as known-rate controls. The board projection omits both optional properties. An absent rate leaves its frequency at zero internally and unavailable ratios at 0/1. The IOKit code skips that property and the tested sysctl handlers return ENOENT. A malformed width, explicit zero, missing timebase or ambiguous running CPU fails. The 5/4 scale affects the exposed counter only.

The pinned XNU source has no downstream ARM read of the two bus ratios. Its timer path uses `timebase_frequency_hz`. Out-of-tree consumers of the exported clock structure remain unverified. Full XNU compilation, actual service registration, MMIO ownership, per-CPU DVFS and physical interrupt delivery are outside the host test. Preserve **HOLD** for a post-bootstrap handoff.

### Direct ARM call

Run `python3 -B -m board_timing.optional_tcg` on WSL. This compiles the patched PE, checked SecureDT source and both time conversions from machine_routines.c with Clang 22 for arm64e. LLD 22 emits an ARM64_ALL executable header. The probe checks the arm64e object subtype and the function's PACIBSP and RETAB instructions, then verifies the raw image readback before entering a test caller in a 32 MiB diskless virtual machine. It supplies a temporary stack guard. No shared kernel, firmware or physical MMIO is involved.

The virtual CNTFRQ_EL0 is set to 19.2 MHz. The patch checks it against the ADT before any requested scale. A zero counter must panic before the read. A conflicting 24 MHz ADT must panic after the read even with a 24 MHz target. Four accepted cases must return through RETAB, preserve the stack, match all 208 bytes of clock fields and scale from the sanitized host, and pass 26 forward and reverse tick conversions each. The probe does not measure tick latency or infer physical PAC, interrupt or DVFS behavior.
