# QEMU Apple Device Tree and early XNU RAM probe

Run from the repository root. Use the pinned UniXNU checkout, the M1-derived XNU source, and an unstripped local arm64e executable with the plaintext SHA-256 from CI. The build stores the local UniXNU path under `adt/out/`. Set `UNIXNU_ROOT` to override it.

```sh
bash adt/build.sh "$XNU" "$UNIXNU_ROOT"
python3 -B adt/run.py --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B adt/verify_saved.py "$RESULT_DIRECTORY" --kernel "$KERNEL" --sha256 "$SHA256"
```

The default probe requires standalone threaded fixups and stops at the entrance to `arm_vm_init`. For a collection input, add `--stop-at-arm-init` to stop before the first C instruction. The earlier stop does not qualify standalone fixups.

The observer uses a diskless single-core QEMU TCG guest. It builds an Apple-format tree from the matching QEMU FDT, checks it with the pinned XNU SecureDT reader on the host, and checks virtual addresses after the guest enables translation. The modeled clock uses one counted instruction per virtual ns. The actual guest counter frequency must match the tree. Kdebug and panic records use stopped-guest RAM and cross-checked physical reads. Keep all generated files local, including the per-session random seed. Neither probe establishes board execution or a system boot.

## Instrumentation tests

Build the entry slice first. Both fixtures use synthetic targets and have distinct evidence labels.

```sh
bash entry/build_slice.sh "$XNU"
bash adt/build.sh "$XNU" "$UNIXNU_ROOT" --fixtures
python3 -B adt/adt.py
python3 -B adt/run.py --fixture
python3 -B adt/run.py --log-fixture
python3 -B adt/verify_saved.py "$FIXTURE_DIRECTORY"
```

## Headless continuation

With the host reader built, use the same standalone file and plaintext digest to follow the guest after VM startup. These tests pass the kernel's documented -noprogress argument for a zero-sized video surface. The counter frequency is read separately. The continuation uses QEMU instruction counting with idle sleep enabled.

```sh
python3 -B adt/advance.py --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B adt/verify_advance.py "$DIRECT_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/run.py --kernel "$KERNEL" --sha256 "$SHA256" --advance
python3 -B chain/verify_saved.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
```

Each result path is the directory printed when the probe starts. Exit code 2 denotes a captured hold. The current replay checks the specific Image4 stop, the active page table walk, physical and virtual reads, panic arguments and call site. It rejects an unrelated stop. During a failure the independent early entry observation remains in entry_status.

Use chain/run.py with --early-log in place of --advance to stop before arm_vm_init. This shorter firmware run uses real-time TCG and a nominal 1 GHz CPU frequency in its virtual device tree. The equivalent direct-load test is adt/run.py. Neither chain transfers anything to physical hardware.

## Two-root fileset

Follow the [offline recipe](../offline/README.md) to set KERNEL and SHA256. Keep the adjacent native input, kernel.json and summary.json in place. Use the host checker built above. Both commands below currently exit with code 2 after recording a panic. Use the respective directories printed at startup for DIRECT_RESULT and UEFI_RESULT.

```sh
python3 -B adt/advance.py --kernel "$KERNEL" --sha256 "$SHA256" --fileset
python3 -B chain/run.py --kernel "$KERNEL" --sha256 "$SHA256" --fileset
```

To replay without starting a VM, run these checks in the original workspace. The firmware replay also needs the original EFI executable, nonce and firmware. The last test mutates disposable copies to reject false status, a wrong handoff route and inconsistent exception registers.

```sh
python3 -B adt/verify_advance.py "$DIRECT_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/verify_saved.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/test_replay.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
```

The loader copies only outer Mach-O segments. XNU performs the runtime fixups. The 16 KiB chain pages differ from the 4 KiB VM pages. During the observed run, a translation fault in IOKit resumed at the next instruction. AppleImage4 subsequently registered its interface and logged its policy. The final data abort in AppleImage4 read address zero before AMFI registration or BSD startup. The verifier checks the exception instruction, saved register arguments, page walks and RAM logs. Successful replay confirms this specific HOLD. It provides no evidence for physical EBS, panel continuity or a mounted root.

## UEFI text console and high memory

Use KERNEL and SHA256 from the [private matching build](../offline/README.md). Rebuild the host checker after changing the supported memory sizes. These are ArmVirt-only runs, with a read-only virtual ESP, no network or device passthrough. They stop with code 2 at the observed panic.

```sh
bash adt/build.sh "$XNU" "$UNI"
python3 -B chain/run.py --fileset --scanout --high --kernel "$KERNEL" --sha256 "$SHA256"

# A sparse virtual bank exercises one historical address with a 2 GiB host cgroup limit.
systemd-run --user --pipe --wait --quiet -p MemoryMax=2G -p MemorySwapMax=0 \
  --working-directory="$PWD" -- python3 -B chain/run.py --fileset --scanout \
  --historic-pa --kernel "$KERNEL" --sha256 "$SHA256"
```

The virtual DRAM starts at 1 GiB. The default 1 GiB bank places XNU at 0x48004000. The 4 GiB and sparse 34 GiB banks use 0x108004000 and 0x886004000 respectively. Only the numerical placement of the last case comes from the intersection of four old maps. None of the three banks models the physical tablet's full memory layout.

The firmware reserves both the 16 KiB prefix touched by the first bootstrap translation and the complete 256 MiB kernel window. The guest receives a GOP address and geometry from UEFI. The original ESP boot arguments have zero video fields. Stopped-guest reads verify the resulting payload before EBS and at XNU entry. The B28 tile must remain visible until XNU enables its console. The text check compares the PPM framebuffer with BGRX guest memory, kernel video metadata, the live kernel font, its text cells and message ring. The PNGs are QEMU's separate convenience captures.

Set UEFI_RESULT to the directory printed by the selected run. The high memory negative controls need a capture above 4 GiB. The final two commands read local historic board data. The physical audit returns 2 for consistent evidence with hardware execution still on hold.

```sh
python3 -B chain/verify_saved.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/test_scanout.py "$UEFI_RESULT" --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B offline/stack_abi.py "$KERNEL" --sha256 "$SHA256" --require-aligned \
  --stock "$ORIG/kernelcache.decompressed" --evidence "$UEFI_RESULT"
python3 -B physical/test_check.py --records "$RECORDS" --chain "$UEFI_RESULT"
python3 -B physical/check.py --records "$RECORDS" --chain "$UEFI_RESULT"
```

The stack check matches the thread passed to machine_stack_attach and load_context. It verifies the first running stack pointer against the observed allocation and kernel globals. The old build had a 4 KiB displacement because the allocation aligned past just one of the two low guard pages. The corrected placement preserves both low guards and the high guard. The observed default stack is 16 KiB. Runtime validation covers that configuration and the first thread only. The Image4 stop persists after the alignment change.

## Counter and timer evidence

The optional clock profiles change only the ArmVirt experiment. Both ask QEMU for a 19,200,000 Hz counter and put the same rate in the CPU node. The scaled run also supplies the existing XNU argument `timebase-hz=24000000`. Bus and CPU frequencies still come from the virtual platform. The runs use fresh random seeds and allocations.

From the repository root, supply the same private fileset and digest as above. Set SAMPLE to the output of the [stage 1 check](../board/PRE_SAMPLE.md), BASE to an earlier 62.5 MHz ArmVirt chain and NATIVE and SCALED to the new directories printed by the two QEMU runs. The two launches remain diagnostic and each returns 2 at the existing stop. An exit code alone does not qualify a capture.

```sh
python3 -B offline/rtclock_probe.py --chain "$BASE" --sample "$SAMPLE"
python3 -B chain/run.py --fileset --scanout --high --timebase native19 --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/run.py --fileset --scanout --high --timebase scaled24 --kernel "$KERNEL" --sha256 "$SHA256"
python3 -B chain/test_timebase.py "$NATIVE" "$SCALED" --sample "$SAMPLE" --kernel "$KERNEL" --sha256 "$SHA256"
```

The host probe tests pinned XNU clock functions with a modeled counter and register sink. The native integer microsecond divisor is 19. In the first second, 200,000 counter values produce an out-of-range microsecond field. The 5/4 conversion resolves that case and preserves a 19,200,000 tick hardware deadline for one second. Declaring the hardware itself at 24 MHz would count a nominal second as 0.8 seconds. The probe also checks the upstream redistributor selector with synthetic reads. An affinity-zero match on an all-zero TYPER cannot establish that the frame exists.

The QEMU verifier compares firmware counter reads on either side of ExitBootServices, replays the device tree and boot arguments, and checks translated reads of the live clock globals at five stops. The two runs reported 19.2 and 24 MHz with ratios 1/1 and 5/4. The ArmCpu registration and GIC ready flags were both zero at each stop, as were its timer counters. In the fileset both runs reached IOKit and stopped with the same data abort. This does not establish interrupt delivery to XNU, a working userspace clock or physical handoff.

The [separate virtual interrupt check](../timer/README.md) measures delivery and counter rate without XNU. In this QEMU build the observed rate matches 52 ns per tick, about 0.16% faster than nominal. The scaled profile checks XNU's software conversion with the reported frequency. It cannot calibrate this emulator error.

In the paired fileset regression, QEMU acknowledges breakpoints from the VM return through the terminal stop. The verifier checks the watched addresses at every interval against symbols from the same kernel. Both runs hit ConfigureIOKit. Neither hit StartIOKitMatching, the two platform publication functions or the four ArmCpu entry points, including start and enableGic. This places the captured stop before driver matching on these paths. It gives no evidence of a failed timer interrupt after driver registration.

The virtual tree is also missing `/options`, `/chosen/nvram-bank-size` and `/chosen/nvram-proxy-data`. These are downstream prerequisites checked by ArmDTPlatform::configure and hasNVRAMProxy. That code was not observed running. The regression reports input shape only. It does not create NVRAM, an identity, or a service. A later kernel that reaches matching will need its own comparison baseline.
