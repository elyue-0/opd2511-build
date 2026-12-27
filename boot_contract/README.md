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

## CPU map and boot argument controls

```sh
python3 -B -m boot_contract.topology
python3 -B -m unittest -v boot_contract.test_topology
```

This check also needs the archived `live-opd2511-20261225.dtb` and third optical metadata. It resolves the eight CPU references in `/cpus/cpu-map`, checks affinity against the independent Phase 0 inventory and checks the two shared L2 groups, the SCMI performance domains, capacities and timer. The FDT declares PSCI 1.0 with method `smc` at `/soc/psci`. The pinned UniXNU generator looks for a root child named `psci`, and ArmCpu.cpp lines 859–872 consume `/psci`. The in-memory eight-CPU projection places the declared method there. Neither the host test nor the one-CPU projection calls PSCI. Availability of secondary CPUs remains unknown.

The test compiles SecureDT, the actual `PE_parse_boot_argn` parser and the non-privileged portion of the BCM2837-profile `ml_parse_cpu_topology` through the checks immediately before the two TPIDR writes. It then exercises the original CPU and cluster lookup functions. All fragments are pinned by source digest. The projections contain only CPU metadata and, for multiple CPUs, a PSCI declaration. They contain no `/chosen`, invented CPU or bus frequencies, secondary timer readings, storage or MMIO properties. The E/P letters remain a scheduler policy. Linux capacity values are relative metadata and give no clock rates.

| Host input | XNU parser observation |
|---|---|
| Single CPU | Boot CPU 0 |
| All eight, explicit `die-cluster-id` and `cluster-core-id` from cpu-map | Two clusters with masks 0x3f and 0xc0 |
| All eight, omit the two coordinates | Aff0 yields zero for every core ID. The first cluster ends up with die-cluster ID 5 |
| `cpus=1` on the full projection | Only the boot CPU selected |
| `cpumask=0x41` | Affinities 0 and 0x10000, one from each cluster |
| Boot CPU excluded or both limiting arguments present | XNU marks `cpu_config_correct` false |

The source tree maps cluster and core to Aff2 and Aff1. The pinned XNU defaults use Aff1 and Aff0. Keep the explicit coordinates in any later multi-CPU handoff. This result does not test scheduler behavior, the PSCI conduit, actual secondary bring-up, or physical clock rates.

## Static and runtime device tree differences

```sh
python3 -B -m unittest -v boot_contract.test_chosen
python3 -B -m boot_contract.chosen
```

Use `--static` for the pinned local `26C5035r` source tree and `--chain-root` for relocated guest captures. The source check shares the digest in [source_method.py](../platform_lab/source_method.py). Its summary excludes the node name and structural `AAPL,phandle` property. In the decoded static component, `/chosen/asmb` has no remaining properties and `/chosen/manifest-properties` has fifty all-zero fields, twenty of 4 bytes, twenty of 8 bytes and ten of 64 bytes. These fields supply no evidence of runtime authorization. The checker exports counts only.

Each of three sealed ArmVirt runs passes the boot argument, RAMDisk and volatile ADT checks. Recorded pointers in both register formats agree with the virtual address at `SecureDTInit` and `_InitIOKit`. Only the random seed differs between the 10,404-byte trees. All lack `/chosen/asmb`, have an empty `/chosen/manifest-properties`, and declare only the RAMDisk under `/chosen/memory-map`.

The check compares five sequential kernel log snapshots per guest and verifies their exact overlap across ring wraps. Twelve distinct nonce slot read errors and an asmb setup failure are visible at AMFI interface registration. The VM message is visible at trust cache initialization. The empty external cache segment message appears by the fallback exec attempt. All three runs use the same recovery volume digest. The earlier guest kernel reports unregistered compression type 4 and errno 45. The next two runs share a different kernel digest and report AMFI rejecting launchd and then dyld. This comparison identifies shared earlier messages. It cannot establish their causal role in the later signature decisions. No metadata, policy or guest state is changed.

## Cross-check of the guarded diagnostic

```sh
python3 -B -m unittest -v boot_contract.test_paired
python3 -B -m boot_contract.paired
```

The second command requires both [entry checkpoints](../entry_board/README.md) and their local captures. It stages each set of EFI headers separately and checks both candidate pairs against the same arm64e kernel ABI. The original board pair is D9F319BC / B9F319BC. The guarded pair is D6681808 / B6681808. Each has its own EFI digest, VM tag, capture digest and boot argument initializer check.

The two 1,152-byte VM boot argument blocks agree exactly. Across each pair of 27,410,432-byte kernel snapshots, only these fields are excluded from direct equality after independent validation.

* The VM tag and its complement in the 64-byte EFI diagnostic header, eight bytes at all three stops.
* The same VM tag and CRC in the kernel payload after painting, six additional bytes. The payload must match the complete yellow tile decoded from each guest's own framebuffer.

The comparison includes the entire bootstrap page table region, the boot arguments and the unused tail. This conclusion concerns captured guest kernel memory. The EFI images, their service paths, and the board and VM labels must remain separately identified.

## Four-byte ADT alignment at arm_init

```sh
python3 -B -m boot_contract.dram
python3 -B -m unittest -v boot_contract.test_dram
```

The three guest trees put the eight-byte `dram-base` value at byte offset 628 and `dram-size` at offset 672. The first address is only four-byte aligned. The captured guests reached the next stages with correct DRAM values. When the same SecureDT input and original M1 `osfmk/arm/arm_init.c` lines 565–582 run on the host, Clang 22 UBSan reports the misaligned unsigned long load at line 580. The report concerns C alignment semantics. It does not establish a physical ARM exception or explain a signature denial.

[dram-alignment.patch](dram-alignment.patch) is an opt-in change for an independent post-bootstrap build. The test applies it to a disposable, digest-checked source copy and verifies the resulting digest. It requires both properties to be exactly eight bytes and uses `memcpy` before computing the first physical page number. All four property alignment combinations are checked, including aligned high addresses, plus missing and invalid lengths for both fields. The host test executes the pinned SecureDT routines and the DRAM fragment. It also compiles the fragment to a freestanding arm64e object with strict alignment. No kernel is linked or changed. Both cold loggers stop earlier.

## Memory records after arm_init

```sh
python3 -B -m boot_contract.regions
python3 -B -m unittest -v boot_contract.test_regions
```

This host experiment needs the archived DarwinBoot sources under `../darwin-validation-v1/upstream`. It compiles the [upstream memory routines](https://github.com/UniXNU/DarwinBoot/blob/59fcf5d493a579d1a8a81b758a06686ff23f3910/DarwinBootPkg/Driver/MemoryWindow.h), [DescribeWindow](https://github.com/UniXNU/DarwinBoot/blob/59fcf5d493a579d1a8a81b758a06686ff23f3910/DarwinBootPkg/Driver/DarwinBoot.c#L688-L711), SecureDT, the boot argument parser and the M1 exclusion and outside-range readers in `osfmk/arm64/arm_vm_init.c`. It uses the opt-in aligned DRAM reader above, the existing 4 KiB page policy, and a bounded host array in place of the early exclusion table. Only the table's expected physical address can select that array. The test has no page allocation, MMIO, ownership or device path.

Both archived APFS argument blocks and trees pass directly through the host kernel readers. They declare a 768 MiB contiguous managed span without exclusion or outside records. The separate synthetic tests use the same 16 KiB prefix geometry with artificial 48-byte descriptors. These trees contain only memory properties and never leave the host.

* The two reserve expressions agree on the larger of 32 MiB and one sixty-fourth of the managed span. With exclusions enabled, the first gap is accepted at the reserve boundary and rejected one 4 KiB page earlier. The 4 GiB synthetic example requires 64 MiB.
* A missing page and two boot-services pages are excluded. Two table slots preserve three usable pages between the holes. One slot merges the holes and sacrifices those three pages. XNU copies the table at `topOfKernelData` and advances the early allocation pointer one page in each example.
* The conventional-memory-only outside mode reports 4 MiB below the window and 2 MiB less 64 KiB above it after alignment. The kernel reader accepts only the lower run. A one-page kept interval splits it into two. `memory-outside=0` leaves the kernel list empty. A parsed list gives no evidence of page adoption or permission to use board memory.

These synthetic checks leave the original guest aperture restrictions and both terminal diagnostics unchanged.

### Strict-alignment ARM control

```sh
python3 -B -m boot_contract.dram_tcg
```

This command uses the shared [isolated TCG runner](../board_timing/isolated.py), five disposable 32 MiB guests and the pinned native19 recovery ADT. Clang 22 emits arm64e objects under `-mstrict-align`. LLD 22 emits an ARM64_ALL image. Each guest receives a fresh stack guard and a test stack, starts at EL1h with the MMU off and sets SCTLR_EL1.A. The test checks the loaded image and ADT, the stop location, the exception state and either the returned values and stack or untouched output sentinels.

Both readers return on an aligned synthetic ADT. With the archived ADT loaded at 0x40600000, the original fragment reaches the synchronous vector on `ldr x8, [x8]` with ESR_EL1 0x96000021 and FAR_EL1 equal to X8 at 0x40600274. The proposed reader returns the two recorded DRAM values and first page number. A four-byte `dram-size` reaches the explicit panic guard. These are function controls. At the archived full guest's arm_init, SecureDTInit and arm_vm_init stops SCTLR_EL1 was 0xfc54793d, with the MMU on and A clear. The stricter test uses a separate execution environment and gives no evidence of an alignment fault in that boot.
