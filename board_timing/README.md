# OPD2511 timing and first timer interrupt

See [Canoe interconnect dependencies](BUS_DEPENDENCIES.md) for the shared display, touch and UFS paths and offline tests.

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

`optional-clocks.patch` is an opt-in OPD2511 change. The [enforced platform profile](../build_replay/enforced/README.md#platform-inputs) applies it with the DRAM reader patch. The historical M1 manifest and entry logger remain unchanged. Apply only to the four verified source revisions from `optional.py` in a separate tree. The following probes apply it to temporary copies automatically.

```sh
python3 -B -m board_timing.optional
python3 -B -m unittest -v board_timing.test_optional
```

The host probe replays the actual SecureDT and PE clock code, then compiles the affected publication blocks against test observers under AddressSanitizer and UBSan. It uses the two original ArmVirt ADT files as known-rate controls. The board projection omits both optional properties. An absent rate leaves its frequency at zero internally and unavailable ratios at 0/1. The IOKit code skips that property and the tested sysctl handlers return ENOENT. A malformed width, explicit zero, missing timebase or ambiguous running CPU fails. The 5/4 scale affects the exposed counter only.

The pinned XNU source has no downstream ARM read of the two bus ratios. Its timer path uses `timebase_frequency_hz`. Out-of-tree consumers of the exported clock structure remain unverified. Full XNU compilation, actual service registration, MMIO ownership, per-CPU DVFS and physical interrupt delivery are outside the host test. Preserve **HOLD** for a post-bootstrap handoff.

### Direct ARM call

Run `python3 -B -m board_timing.optional_tcg` on WSL. This compiles the patched PE, checked SecureDT source and both time conversions from machine_routines.c with Clang 22 for arm64e. LLD 22 emits an ARM64_ALL executable header. The probe checks the arm64e object subtype and the function's PACIBSP and RETAB instructions, then verifies the raw image readback before entering a test caller in a 32 MiB diskless virtual machine. It supplies a temporary stack guard. No shared kernel, firmware or physical MMIO is involved.

The virtual CNTFRQ_EL0 is set to 19.2 MHz. The patch checks it against the ADT before any requested scale. A zero counter must panic before the read. A conflicting 24 MHz ADT must panic after the read even with a 24 MHz target. Four accepted cases must return through RETAB, preserve the stack, match all 208 bytes of clock fields and scale from the sanitized host, and pass 26 forward and reverse tick conversions each. The probe does not measure tick latency or infer physical PAC, interrupt or DVFS behavior.

### Observe EL0 time calls and EL1 conversion

Run `python3 -B -m board_timing.user_tcg` in WSL with the pinned local M1 tree. The test verifies both archived APFS-run ADTs (`test-mcuwef85` and `test-ukjspwvx`) against their result records. It loads only the ADT, a minimal test command line and its own freestanding Mach-O into each disposable 32 MiB guest. It uses no APFS disk or signed executable. The clock patch applies only to disposable sources.

The test builds the ARM64 `mach_absolute_time` assembly and the `mach_continuous_time` C wrapper from the pinned libsyscall tree. It builds PE, the XNU boot argument parser, commpage stores, release clock reads and the absolute-time trap handler from the matching sources. A single virtual CPU starts in EL1h and enters EL0t through ERET. An isolated vector at VBAR + 0x400 preserves the general registers and supplies just the saved x0 field needed by the time handler. The two wrappers execute in sequence.

| Requested timebase | Commpage user mode | Observed counter read | Traps after each call |
| --- | --- | --- | --- |
| Native 19.2 MHz | 1 | EL0, CNTVCT_EL0 | 0, 0 |
| 24 MHz | 0 | EL1, CNTVCT_EL0 | 1, 2 |

On this configuration the continuous-hardware-clock flag is zero. The continuous wrapper calls absolute time and adds the commpage's accumulated sleep ticks. Both scaled calls therefore use SVC 0x80 with w16 equal to -3. The driver single-steps the actual MRS and checks each returned x0 against `floor(counter * num / den) + offset`, adding sleep ticks only for the second call. It checks ESR, ELR, SPSR, the preserved registers and stack, trap totals, all 208 PE/scale bytes and the complete final text segment. No timebase user fixup routine is included. The command line omits `timebase-user` or explicitly sets it to zero.

Eight cases cover both frequencies on the board projection, a second projection with nonzero synthetic offsets and an explicit zero flag, each archived ADT, and a copy of each archived ADT with unchanged rates widened to 64 bits. The last controls place timebase, bus and CPU clock values at byte offsets 9644, 9724 and 9804 with strict alignment checks enabled. The TCG counter samples vary between runs. The test image and exact arithmetic can be checked independently.

The freestanding fixture uses a relocated commpage with the MMU off, test offsets, a custom exception frame and one CPU. It does not execute XNU thread dispatch, a signed libsystem, PID 1 or sleep transitions. A direct EL0 counter read would still see the original hardware frequency. The timebase conversion is established only for these source-level wrappers. Keep physical handoff on **HOLD**.

## Full cold clock observation

`board_timing.cold_inputs` uses the unchanged, unstripped strict standalone link in single-core QEMU TCG. It starts at the physical XNU entry with a virtual boot_args structure, a copy of the pinned ArmVirt ADT, 34 GiB of sparse guest RAM and CNTFRQ_EL0 set to 19.2 MHz. There is no EFI, disk, network, host device assignment or guest user process. No function is called separately. The same cold code constructs the bootstrap mappings, enters arm_init and performs the early calls.

The control has a 24 MHz bus and a 1 GHz CPU. The optional case removes those two ADT properties. Bootstrap and final page-table registers, the early call sites, all 200 clock bytes, two scale factors and the first DRAM page are checked at the corresponding stops. The archived virtual dram-base property starts at byte 548 and dram-size at 592. These are deliberately kept at their existing alignments.

The two captures for run 52161155235 reach the same arm_vm_init return address. With the two properties absent the old bus-to-decrementer ratio reads 1/0 at all three stops. The checker marks this observation with `denominator_valid=false`. A successful replay means that the error was reproduced. The original samples in armvirt-inputs-delayed-0524 remain unchanged. An initial report labeled the load base as the entry. The corrected reports store both fields and match the separately recorded first PC.

For a fresh capture on WSL use a new directory and supply independently pinned kernel and receipt paths, both SHA-256 values and the build revision. Use the combined profile switch only for the corresponding link. An existing capture can instead be checked by replacing `--capture` with `--expected-sha256` and the archived digest of record.json. The 512 MiB host memory cap is required for capture.

~~~sh
systemd-run --user --pipe --wait --quiet -p MemoryMax=512M -p MemorySwapMax=0 \
  -p UMask=0077 --working-directory="$PWD" -- python3 -B -m board_timing.cold_inputs \
  "$RUN_FOLDER" --capture --case optional --kernel "$STANDALONE" --sha256 "$KERNEL_SHA" \
  --report "$RECEIPT" --report-sha256 "$RECEIPT_SHA" --revision "$REV"
OPD_CLOCK_RUNS="$OBSERVATIONS" OPD_DELAYED_KERNEL="$STANDALONE" \
  python3 -B -Werror -m unittest -v board_timing.test_cold_inputs
~~~
