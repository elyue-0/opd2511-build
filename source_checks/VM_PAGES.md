# Recovery page sizes on ArmVirt

The pinned M3 fileset and original 26C5035r restore images agree on the
layout prerequisites tested here. The four captures still end at EL1. No
successful signature decision, executable page fault, dyld startup or physical
boot follows from this result.

## Reproduce

Run from the integrated checkout with the existing WSL caches, the local
Noble APFS reader packages, clang-22 and Python 3.11 or newer.

~~~sh
python3 -B -m source_checks.vm_pages
OPD_SOURCE_CHAIN=../build-ci/chain python3 -B -m unittest -v source_checks.test_vm_pages
~~~

The six scalar tests are portable. The three integration tests require the
private captures and the repository's root_path reader. A detached tree that
predates root_path can set PYTHONPATH to the integrated checkout.
Optionally set OPD_VM_RESTORED_XNU to the reviewed policy restoration XNU
source directory. This checks six source digests and repeats only the same
scalar selectors under the historical M1 settings. The two changed inputs
are vm_protos.h and ubc_subr.c. A matching result makes no statement about
a complete build of the restored policy or any runtime authorization.

## Which page size?

The arm_init input is boot_args.memSize. It is **768 MiB** in all four
recordings, even though QEMU has 4 GiB of RAM. The source experiment builds
three isolated host programs from the pinned selectors in arm_init.c,
mach_loader.c and ubc_subr.c, with constants from the matching XNU headers.
Each reads scalar memory sizes only. No image or signature is supplied to
the programs. The 4 KiB Apple branch is a controlled source comparison
against Apple XNU ac9718fb1af618d5ce8678d0dc6e8a58f252216f. The VMAPPLE
reference in the existing cold-object comparison uses 16 KiB hardware pages.

| Source branch | memSize | Kernel PAGE_SIZE | Default ARM64 map | CodeDirectory shift 14 |
| --- | --- | ---: | ---: | --- |
| Apple 4 KiB granule | 768 MiB or 1 GiB | 4 KiB | 16 KiB | Rejected by the size predicate |
| Apple 4 KiB granule | 1 GiB + 1 byte or 4 GiB | 16 KiB | 16 KiB | Recognized |
| Apple 16 KiB granule | All four inputs | 16 KiB | 16 KiB | Recognized |
| Historical M1 | All four inputs | 4 KiB | 4 KiB | Recognized |

The one-byte change is a scalar boundary test. Every profile rejects
unrecognized shift values 13 and 15. Apple arm_init.c selects the advertised
kernel size at a strict greater-than threshold. Its default 64-bit user map
has an independent 16 KiB selection. The Apple CodeDirectory condition tests
the kernel shift or shift 12. These distinctions explain why substituting the
VM's total RAM would give a misleading result for the 4 KiB comparison.

## Fileset and captures

The 8b7da3bc fileset is read without modification. Its ARM64 load_machfile
path selects W3 = 12 for vm_map_create_with_page_shift. The argument goes
through vm_map_store_init into the same halfword read by vm_map_page_shift.
The compiled CodeDirectory size check recognizes the observed pair of
shifts 12 and 14. This is static evidence. No process map was read.

For mcuwef85, ukjspwvx, 6_b7wuta and ljj0hj6t the replay checks the archive
hashes, EL1 PCs, TTBR1 and page tables. Each BSD entry has shift 12, size
4096 and mask 4095. All four final logs contain two PID 1 signature errors.
The last two runs also have two MACF return values of 1 each. The earlier
two have no recorded MACF returns. The [signed-page audit](../trust_inputs/POLICY.md)
places the reviewed denial before the page-preparation call. This comparison
does not authorize the historical fileset for user space.

## File mapping boundaries

The offline reader follows 57 strong dependency paths and checks both ARM64
subtypes. The counts cover 114 slices, including alternate CPU subtypes.
They do not describe a single process's memory footprint. All 3,133 original
16 KiB code-slot hashes match their signed bytes. All 6,776 executable 4 KiB
pages fall inside complete signed ranges. The 132 header and command pages
are inside executable text. These checks do not evaluate CMS, detached
metadata, trust-cache policy or personalized boot inputs.

| First subtype | Header and commands at 4 KiB | Fully covered executable pages | 16 KiB code slots | Extra 4 KiB zero-fill pages in __LINKEDIT |
| --- | ---: | ---: | ---: | ---: |
| launchd | 2 | 128 | 39 | 1 |
| dyld | 1 | 196 | 90 | 3 |

For the aligned segment calculation in mach_loader.c, rounding the file
extent to 4 KiB leaves 161 more 4 KiB units of virtual zero-fill than
rounding to 16 KiB. Every difference is confined to read-only __LINKEDIT.
All 646 segments satisfy both alignment profiles. The comparison includes
608 file-backed segments, 36 zero-fill data segments and two page-zero
guards. It never maps a file into a process or performs relocations.

The separate [dyld layout check](../pid1_trace/dyld_layout.py) covers the
16 KiB chained-start metadata and a kernel comparison against PAGE_SIZE.
There is still no observation of a map_with_linking call. File alignment
alone cannot decide how that path or later executable page faults behave.
