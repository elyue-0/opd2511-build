# Cold XNU object comparison

Run at the repository root in the WSL build workspace with Python 3.11+
and Ubuntu clang-22. The default check uses the two local XNU trees, build
recipe, CI result and unstripped links. Each optional capture has its own
digest and evidence boundary.

```sh
python3 -B -m source_checks.compare
python3 -B -m source_checks.compare \
  --capture ../build-ci/chain/test-gsws3hdj \
  --pid1-capture ../build-ci/chain/test-6_b7wuta
OPD_SOURCE_CHAIN=../build-ci/chain python3 -B -m unittest -v source_checks.test_compare
```

The portable subset runs without the environment variable. Nine integration
tests require private inputs. The second capture postdates the frozen bundle.
Clang writes two small objects per profile in disposable directories. The
checks perform no guest launch, device I/O, network access or relinking.

## Comparison scope

* The baseline uses `../b33-xnu-work/source-cache/xnu` at
  `ac9718fb1af618d5ce8678d0dc6e8a58f252216f`. VMAPPLE, arm64e, MacOSX
  layout and large memory form a controlled source reference. This does
  not identify a shipping Apple kernel.
* M1 uses `../m1-work/check-devices/xnu` with BCM2837 DEVELOPMENT, native
  PAN, 4 KiB, MacOSX target selection and iOS 27 deployment. The board
  macro selects a build profile. It says nothing about OPD2511 hardware.
  The local script supplies the two linker addresses. The CI configuration
  binds the architecture, deployment and page options.
* The nine directly extracted files are checked before compilation. Both
  dependency files and the direct list form a second digest over relative
  names and contents. Unexpected includes fail. Re-evaluate both locks,
  compiler, board options and historical evidence when changing the recipe.
* The probe compiles the original boot argument declarations, selected
  genassym expressions, page-table array, VM macros and page-selection
  statements. It packs the two selector results into W0. The startup
  object includes the direct branch and cold assembly through the first
  TCR write. Full genassym, arm_init and arm_vm_init objects remain outside
  this reproduction. The original Apple object files and exact per-object
  commands are unavailable here.
* The ordinary standalone and collection inputs from run 52076903323
  have different whole-file digests and fixups. The APFS run used a third
  link, pinned by `offline.root_contract.prelink.DEVICES`. Each link matches
  all 596 selected bytes, including a separated branch and 11 PAGE21 or
  PAGEOFF12 relocations. The checker uses the actual symbol VAs, with an
  architectural ADRP page of 4096 bytes. It verifies the compiled C stores,
  root-switch call sequence, TCR constant and following invalidation barriers
  separately. A matching slice grants no loader or trust authorization.

| Source measurement | Apple VMAPPLE | Derived M1 |
| --- | --- | --- |
| Link VA | 0xfffffe0007004000 | 0xfffffff007004000 |
| Prelink VA | 0xfffffe0004004000 | 0xfffffff004004000 |
| Boot argument bytes | 1152 | 1152 |
| Kernel and user32 selector shifts | 14 and 14 | 12 and 12 |
| L1, L2, L3 shifts | 36, 25, 14 | 30, 21, 12 |
| Reserved pool | 34 × 16 KiB | 34 × 4 KiB |
| Cold clear | 4 pages | 34 pages |
| Kernel, interrupt and exception stacks | 16 KiB each | 16 KiB each |

M1 maps the probe's `__DATA,__const` array into `__DATA_CONST,__const`.
The next symbol `_avail_end` starts immediately after the 0x22000-byte
zero-filled pool. Both native L2 allocation sites branch to a self-loop
when the next table reaches its exclusive end. The ordinary link still
contains its original OSLAR write. The comparison gives no physical
exception or register-access guarantee.

## Table bounds

For an unslid kernel at the historical link address, count two L1 roots
plus each 1 GiB span touched by the identity and aligned KVA mappings.
The size must be positive and a multiple of 2 MiB. The physical base is
the block **before** the 0x4000 kernel prefix. The two VM roots at
topOfKernelData must fit below that block base plus the mapped size.

At a synthetic 1 GiB-aligned base, a 16 GiB mapping needs 16 identity
and 17 KVA L2 pages, for 35 total. The last fitting size at this alignment
is 16 GiB minus 112 MiB. These are arithmetic controls only.

Both trees retain the DEVELOPMENT/DEBUG check in
`osfmk/arm64/arm_vm_init.c` comparing a page count directly to a byte
count. Its conservative input is the VA aperture
`dynamic_memory_begin - gVirtBase`, which differs from the assembly's
boot argument. An aperture of 15 GiB plus 2 MiB estimates 36 pages and
still passes that source comparison. The report records this discrepancy
separately from the two assembly guards. No overflow was observed.

## Archived VM observations

| Capture | Mapped | Pool use | Nonzero entries | ABI walks |
| --- | --- | --- | --- | --- |
| test-gsws3hdj | 256 MiB | 4 of 34 pages | 258 | 24 |
| test-6_b7wuta | 768 MiB | 4 of 34 pages | 770 | 32 |

The pool check includes all unused zeros. After arm_vm_init, both
observations show the new roots and a TTBR0 width change from 39 to
47 bits. Both translation granules stay at 4 KiB. Each later snapshot
rechecks eight linked variables through the recorded TTBR1 descriptor
path. These include the 4 KiB page size and the separate 16 KiB kernel
stack, shift and masks. The linked user32 selector store does not by
itself establish a userspace ABI.

For APFS, the comparison projects sections of the unwrapped input using
the recorded `__start`, `_cpu_ttep` and `_smsg_bufc` anchors. Their deltas
are 0x4614000, 0xc24000 and 0x4bc0000. The archived report pins the
fileset identity. This check does not reopen the packaged image.
The last full ABI snapshot used is `_bsd_init`. The fallback and panic
registers later show a different TTBR0 and the same TTBR1 at EL1.
Neither record establishes PID 1 execution. The independent signature
and trust-chain problem remains open.

The [ordinary ArmVirt display comparison](RAMFB.md) follows the same
kernel from physical entry through the first observed guest store to
a marked set of pixels. It includes the pre-arm_init observation points,
three independent captures and host-only replay instructions.
