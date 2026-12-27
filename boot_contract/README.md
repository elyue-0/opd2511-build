# D9F319BC boot arguments and the arm_init boundary

These checks run on the WSL host. They never start QEMU, launch an EFI program, patch a kernel or contact a device. Physical handoff stays on **HOLD**.

```sh
python3 -B -m unittest -v boot_contract.test_contract
python3 -B -m boot_contract.check
```

The second command uses Clang 22, the frozen entry integration directory, the existing M1 derived sources in `../m1-work/check4/xnu`, pinned historical EFI metadata and two saved APFS guest runs under `chain/`. In a detached checkout use `--chain-root ../build-ci/chain` to read the original guest captures. Use `--cold-only` to omit both APFS controls. Compiler products and host reader inputs live in a private temporary directory.

## What is established

* The EFI and XNU headers compile against the same 18 field offsets and widths. Compile them separately for the AArch64 COFF and arm64e Apple targets because C type widths can differ. The test covers every video field and all 1,024 bytes of the command line.
* The exact EFI scalar initializer produces the captured 1,152-byte arguments. The bytes match at entry, before the terminal logger and after painting. The same C function is exercised at every start common to four historical maps and at the highest aligned synthetic start below the 39-bit limit. Only scalar addresses go into this test. No current allocation, firmware mapping or board execution follows from it.
* The frozen Board and Qemu PE inputs contain the same cold instruction region. The four unsigned-offset `LDR Xt,[X20,#imm]` instructions before the logger select `virtBase`, `physBase`, `memSize` and `bootFlags`. This narrow check complements the full [entry replay](../entry_board/README.md). The diagnostic leaves ADT, video and command line empty. Its record follows the structure at offset `0x480`. An ADT must never be inferred from that record.
* In the separate saved APFS controls, X20 still contains the physical argument address after the MMU transition. X0 holds the kernel virtual address for `arm_init`. The original [DarwinBoot layout](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/DarwinBoot.c#L1209-L1224) uses a virtual ADT pointer and a physical top. Replaying the pinned SecureDT routines checks the DRAM, CPU, GIC and RAMDisk records. Only video bytes may change when the GOP is bound. These two observations cover the guest handoff only.

## Page sizes

The host probe extracts the page selectors in `osfmk/arm/arm_init.c`, `osfmk/arm/commpage/commpage.c`, `bsd/kern/mach_loader.c` and `osfmk/vm/vm_shared_region.c`. It compares the pinned M1 selectors with four matching, digest-checked excerpts from the [iceland VM16K change](https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/patches/xnu-12377/iceland-vm16k.patch) and its [build profile](https://github.com/UniXNU/UniXNU-iceland/blob/38dd211647c174e45a36867a1075b7069f570db6/configs/iceland_macos_defconfig). Only the selection expressions run in a Linux process, under the non-Apple, single-granule macOS configuration. The comparison neither builds the upstream kernel nor imports its other changes.

| Input memSize | Hardware granule | M1 kernel / user map | iceland selectors kernel / user map | iceland PAGE_RATIO |
|---|---|---|---|---|
| 256 MiB diagnostic, evaluated offline | 4 KiB | 4 / 4 KiB | 4 / 16 KiB | 1 |
| 768 MiB, both APFS controls | 4 KiB | 4 / 4 KiB | 4 / 16 KiB | 1 |
| Exactly 1 GiB, synthetic | 4 KiB | 4 / 4 KiB | 4 / 16 KiB | 1 |
| 1 GiB + 2 MiB or 4 GiB, synthetic | 4 KiB | 4 / 4 KiB | 16 / 16 KiB | 4 |

The two APFS VMs each expose 4 GiB through `/chosen/dram-size` and 768 MiB through `boot_args.memSize`. The selector reads the latter. A 16 KiB alignment for the arguments does not select the logical VM page size. Keep the current 4 KiB profile for the existing captures. A larger window would require new ownership, map and loader evidence. The comparison cannot diagnose the PID 1 rejection or justify modifying trust policy.

## Requirements after the diagnostic

The frozen logger parks before `common_start`. A continuing kernel would reach `arm_static_if_init`, copy the arguments and call `PE_init_platform(FALSE, args)`. The M1 sources then use SecureDT and PE clock data, parse CPU topology, and obtain the two physical DRAM properties from `/chosen` before calling `arm_vm_init`. The existing board projection omits production inputs and uses synthetic clock controls. Keep it isolated. See [board projection](../board/README.md), [timer evidence](../board_timing/README.md) and [the APFS guest scope](../platform_lab/README.md#apfs-and-bsd-init-in-armvirt).
