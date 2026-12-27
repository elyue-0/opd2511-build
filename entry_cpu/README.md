# EL1 handoff audit

The `guarded-v1` diagnostic takes over the EL1 vector table at the first
return from `ExitBootServices`. The original D9F319BC replay remains
independent. Neither profile authorizes a hardware operation.

## Why the change

The frozen PE sampled DAIF immediately, then tested the firmware status
before masking. The error route kept the firmware mask. On success, VBAR
remained inherited even through the transition to translation off.
[UEFI 2.11 §2.3.6 and §2.3.6.3](https://uefi.org/specs/UEFI/2.11/02_Overview.html#enabling-paging-or-alternate-translations-in-an-application)
describe the 128 KiB service stack and recommend an immediate post-exit
exception vector update. The [Arm exception model](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Learn%20the%20Architecture/Exception%20model.pdf#page=16)
defines the offsets for the sixteen exception entries.

The opt-in build calls `entry_windows.stage.harden`, then
`entry_cpu.stage.harden`, before hashing a fresh private stage. The
separate labels and digests for the guarded pair are pinned by
`entry_board.guarded_checkpoint`. Source staging leaves the DarwinEnter
and diagnostic Mach-O bytes intact.

| Point | Linked guarded behavior |
|---|---|
| Before the final map comparison | Check 2 KiB alignment, image bounds, code descriptor, identity translation and all 16 first instructions. A failed check returns to the pre-attempt cleanup path. |
| First return | Sample DAIF into X20. Set all four masks. Compute the vector address relative to PC, set VBAR_EL1, execute ISB and check both readbacks. No memory or stack access precedes the status test. |
| Readback mismatch | Stay on the failing conditional branch. Each vector slot independently branches to itself, without touching SP, data or firmware. |
| Firmware error | Reach the local WFE loop. No second service attempt or XNU transfer. |
| Firmware success | Clean 2048 vector bytes to PoC. A 16-byte stride covers the admitted 16 to 256 byte D-cache lines without crossing the aligned extent. DarwinEnter later invalidates the instruction cache, disables M/C/I and branches through X1. |
| XNU low vectors | The cold path replaces VBAR before its first boot-argument load. Its two virtual stack tops are assigned with translation off. The audited diagnostic path does not dereference them. |

The ELF or PE metadata alone cannot prove actual board execution
permissions. The live descriptor gate can refuse a firmware loader that
reports code as data or execute-protected. A fault before the VBAR write
synchronizes, an exception routed to a higher EL, or a failed physical
instruction fetch can still prevent entry into the owned vectors. A
vector spin gives no optical exception diagnosis. Treat stalled or
ambiguous displays as inconclusive and retain the manual recovery plan.

## Evidence

The linked audit locates both GetMemoryMap calls at the same firmware
dispatch, validates the late scratch range and pins the comparison,
return and vector code. It assumes intact AAPCS64 calls. The guarded
ArmVirt replay independently checks the live map and service stack.

| Guarded ArmVirt stop | VBAR_EL1 | SCTLR_EL1 | DAIF |
|---|---|---|---|
| First instruction after firmware return | 0x47090800 | 0x30d0198d | 0x2c0 |
| Status branch | 0x40ddc800 | 0x30d0198d | 0x3c0 |
| XNU __start and _start_first_cpu | 0x40ddc800 | 0x30d00988 | 0x3c0 |
| Before logger and at terminal wait | 0x4854e000 | 0x30d00988 | 0x3c0 |

The available byte counts at the initial map, late map and exit calls
are 163632, 163600 and 163680. The earlier tablet DAIF sample of 0x280
belongs to D68E303D only. The guarded ArmVirt observation records
PSTATE.BTYPE 1 at __start and 0 at the first CPU function. The
[Arm BTI guide](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Learn%20the%20Architecture/Providing%20protection%20for%20complex%20software.pdf#page=14)
distinguishes branch type from guarded-page policy. This sample does
not establish hardware BTI policy.

## Recheck from the WSL repository

```sh
python3 -B -m entry_board.guarded_checkpoint
python3 -B -m unittest -v entry_cpu.test_audit
python3 -B -m entry_cpu.trials ../m1-work/entry-integration/run-vGojFqqA \
  --input-sha256 2ce34f7c7f83c7399c6f0744800647e58f9c52efbefdca8209110134ee3a452e \
  --board ee079b5e8fc18eda8e33122682ad1774ac8f41c2e7863678dfe0fef38bc68192 \
  --qemu b7de6516224dc680f7f647dda349e70d5ce543926ae07681c5484fc878563258 \
  --out ../round4/a02/trials \
  --replay-sha256 b0fee81a4e666959eb995f3cd2740c8d6bfe63d7f7d9453c79df9380e79226ac
```

All three commands are read-only replays. For relocated trial evidence
set `OPD_EL1_TRIALS` for unittest and adjust the trials command's `--out`.
To run fresh unit guests use a new output directory and omit the replay
digest. This starts eight sequential 64 MiB diskless TCG fixtures.
Each preserves the exact linked 19-word return region and 2048-byte
table. Synthetic input sets DAIF to 0x280 and X0 to success or
EFI_INVALID_PARAMETER. Test-only SVC instructions at the two endpoints
exercise the SP_EL0 and SP_EL1 synchronous slots. The verifier checks
QMP, GDB, ESR, ELR, SPSR and the QEMU exception trace. A single step
must leave the PC at the same vector with zero SP.

These fixtures start with translation off. They issue no EFI service
call, perform no screen update and run no kernel. Cache coherence and
the board trapping policy remain unproven.

## Compare the actual board CPU predicates

```sh
python3 -B -m entry_cpu.profile --records /mnt/e/OPD2511-rescue
python3 -B -m unittest -v entry_cpu.test_profile
```

The sealed D68E303D observer, D9F319BC logger and D6681808 logger have
identical 268-byte `Arch` functions at RVA 0x1668. The replay checks
each PE and its embedded label, the call from the EFI entry, the
failure return before `Run`, and the linked equality tests. B8 records
`CurrentEL=4`, `MIDR_EL1=0x512f0021`, `SCTLR_EL1=0x30d0198d` and
`TCR_EL1=0x480803514`. The compare against
`ID_AA64MMFR3_EL1=0x1000000000000000` is present in all three images.
Under normal execution the third observer needed to pass this test
to reach its optical samples. Neither the B8 capture nor the optical
payload records MMFR3 directly.

The historical Android CPU list reports variant 2 on logical processors
0–5 and variant 3 on 6–7. Only the former are consistent with the B8
MIDR. The [Linux arm64 cpuinfo implementation](https://github.com/torvalds/linux/blob/master/arch/arm64/kernel/cpuinfo.c)
prints a fixed architecture label 8 and common feature flags. Following
[the MIDR field definitions](https://github.com/torvalds/linux/blob/master/arch/arm64/include/asm/cputype.h),
the comparison masks out bits 19–16. It leaves the full firmware MIDR
check intact. The shared [arm64 ELF capabilities](https://docs.kernel.org/arch/arm64/elf_hwcaps.html)
include `paca`, `pacg` and `bti`. These describe the Android execution
environment. Raw per-core ID registers, higher-EL trapping policy,
firmware BTI enforcement and secondary CPU startup remain unverified.
