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

## Separate ordinary arm_init observer

The ordinary CI 52076903323 standalone image has a distinct link layout
and a reachable common_start. Its cold prologue writes OSLAR_EL1 and lacks
the added ISB after the VBAR write. Keep it as a virtual reference. A future
continuing build needs the debug-lock-preserving cold prologue and explicit
vector synchronization, its own ADT and mapping evidence, and separate
review. Removing the terminal branch in a linked diagnostic is unsupported.

~~~sh
python3 -B -m bootstrap_trace.early
python3 -B -m bootstrap_trace.early --plan-only
python3 -B -m unittest -v bootstrap_trace.test_early
~~~

The first command reuses the sealed test-gsws3hdj ArmVirt records. For a
relocated capture use --capture followed by its path. This observer checks
the selected early transition only. Use chain/verify_saved.py separately for
the entire firmware and continuation record. The second command emits symbol
VAs, call sites, the TCR write offset and register expectations. For a new
standalone build supply --plan-only --kernel PATH --sha256 DIGEST. The
resolver uses the link's own LC_FUNCTION_STARTS ranges and BL instructions.
It refuses diagnostic logger symbols and ambiguous call sites.

A future stopped-guest observer can use the plan to distinguish these events.

1. Capture the table root, SP, physical VBAR and x30 on either side of the
   first TCR write. Loading x30 with arm_init is preparatory work only.
2. Capture the KVA PC at arm_init before its first instruction, the translated
   boot argument in x0, both TTBRs, virtual VBAR, SP and SCTLR. These values
   can establish arrival at C entry without proving a C instruction ran.
3. At each of the seven direct C calls, compare the callee PC with the
   symbol and the LR with the selected BL address plus four. In particular,
   early and late PE_init_platform calls share a target. Check their distinct
   call sites, arguments and ordering. SecureDTInit takes the ADT address
   and length while PE_init_platform receives the constant boot argument copy.
4. Compare the raw Kdebug record prefix at kernel_startup_bootstrap and
   arm_vm_init. At the latter's return, require its saved PC, preserved SP
   and the new translation roots. arm_init itself does not return.

The selected old snapshots show stack depths of 208 and 288 bytes at the
sampled calls. Maximum stack consumption remains unknown. The guest later
stopped on its separate trust-chain path. Neither the C record
nor the sparse virtual addresses are evidence for the tablet.

### Ordinary vector transition to review before a future continuation

In the original ordinary link, common_start computes the high address of
_ExceptionVectorsBase (0xfffffff007548000) and writes VBAR_EL1 at link PC
0xfffffff00754f348. The ISB at 0xfffffff00754f404 comes before the
SCTLR_EL1 write at 0xfffffff00754f418 and its ISB at 0xfffffff00754f41c.
These are link addresses. The early instructions themselves execute via PA.
A high vector address is therefore installed before translation is enabled.
The existing ordinary virtual trace does not exercise a synchronous fault
in this interval. For future continuation, verify vector reachability
across both sides of that transition and keep the physical early exception
path usable until the translated target is known to work. Check the stack
mapping at the same points. The two 256 MiB mappings do not include the
physical panel aperture. Do not carry a raw physical framebuffer pointer
through MMU enable without a separate mapping review. Neither terminal
logger reaches common_start. No change has been made to either kernel.

## Direct TCG at a historical high physical address

The high-address test reuses the linked diagnostic in a synthetic contiguous
34 GiB guest bank at 0x40000000. The kernel window begins at 0x886000000
and the Mach-O is at 0x886004000. This case tests address arithmetic in
XNU while translation remains off. It neither exercises EFI loading nor
establishes that the historical region is available on a device today.
The VM-specific tag 0x56aa0401 and 800x600 plane are synthetic. There is
no scanout, attached storage, network or passthrough.

The two roots and two child tables describe 128 blocks each for identity
and kernel virtual mappings. All 34 pages, including unused bytes, matched
the independent model and the same-address ordinary guest's table digest.
The root is 0x8861b7000. The successful CPU path went from 0x88654d490
to 0x88654f05c, then to the logger at 0x88654f294. The CRC was 0x17ac.
The 25-byte record, counters and all 1,920,000 bytes of the final plane
matched predictions. Breakpoints observe the first WFE instruction in
each terminal loop before executing it.

| Paused guest edit before logger | Branch PC | Stop PC | Predicted stores |
| --- | --- | --- | ---: |
| None | n/a | 0x88654f6f0 | 9,216 |
| Lose high bits of expected root | 0x88654f3a4 | 0x88654f6f8 | 0 |
| Lose PA high bits in final KVA leaf, retain flags | 0x88654f4ec | 0x88654f6f8 | 0 |

Each fault changes one bit in disposable guest RAM after XNU built the
correct tables. The lost bit is PA[35]. The image on disk is unchanged.
Both negative paths retained zero scratch and the original synthetic plane.
Compare the archived captures offline with the independent receipt hash.

~~~sh
python3 -B -m bootstrap_trace.sparse --replay ../round4/a04/sparse-02 \
  --sha256 fa912612981a3270554dad549795c797cab3639f5c02c367616e61bc8eb8f42f
python3 -B -m unittest -v bootstrap_trace.test_sparse
~~~

For intentional recapture, use a fresh destination in an isolated cgroup.
The harness requires a 512 MiB host memory limit, zero swap and no pressure
at the hard limit. The QEMU backend disables preallocation, swap reservation
and core dumping of RAM. Only selected entry, cold code and argument ranges,
the 34 table pages and the plane are inspected. The maximum individual
guest read is 1,920,000 bytes. The recorded cgroup peak through VM shutdown
was 220,672,000 bytes. This observer makes no claim about writes to regions
it did not sample.

~~~sh
systemd-run --user --pipe --wait --quiet -p MemoryMax=512M -p MemorySwapMax=0 \
  --working-directory="$PWD" -- python3 -B -m bootstrap_trace.sparse \
  --capture ../round4/a04/new-high
~~~

### Carry across 0x900000000

The second sparse placement starts at 0x8ffe00000, one 2 MiB block before
a 4 GiB boundary. The table root at 0x8fffb7000 lies below that boundary,
while __start at 0x90034d490, the low vectors, logger and arguments
at 0x901824000 lie above it. The identity map requires two child pages.
With the KVA child and both roots there are five used pages and 259 nonzero
descriptors. The independently predicted 34-page buffer matched in full.
The linked entry and cold code hashes also matched the first placement.
The synthetic VM tag 0x56aa0402 decoded with CRC 0x4a54. The guest
reached PARK at 0x90034f6f0 with the full expected record and pixels.

A separate paused-guest test cleared just PA[32] of the first descriptor
in the second identity L2 page. At 0x90034f4ec the CPU compared the actual
0x800000000 with the expected 0x900000000. The rejection at 0x90034f6f8
left the scratch area zero and every pixel unchanged. The simulated RAM
bank was 36 GiB, under the same 512 MiB cgroup ceiling. The captured peak
through guest shutdown was 218,226,688 bytes.

~~~sh
python3 -B -m bootstrap_trace.sparse --crossing --replay ../round4/a04/sparse-carry-01 \
  --sha256 0d92350196c13bb80ea9af10521739732224c1ca1832e695e807a750d443bbf1
~~~

For a deliberate new run use the same bounded capture command with
--crossing and another fresh directory.

## Static cross-check for the board branch

The virtual guest reaches the class 5 path in the logger. The class 0xb
path has separate constants and cannot be exercised by that CPU. Check the
actual board Mach-O slice and its unique embedding in each sealed board PE
against the existing OPD2511 archives.

~~~sh
python3 -B -m bootstrap_trace.board_profile
python3 -B -m bootstrap_trace.board_profile --guarded
python3 -B -m unittest -v bootstrap_trace.test_board_profile
~~~

The observer decodes the board MOVZ and MOVK values, verifies 64-bit
comparisons and their B.NE destinations, then checks the descriptor loads
and the pixel loop. B8 supplied MIDR 0x512f0021 and GOP geometry. The third
experiment supplied MPIDR 0x80000000 and the 19,200,000 Hz counter. These
came from different runs. The linked code uses a row stride of 13,568
bytes, begins at 0xfd6e99c0 and reaches a last word at 0xfd82463c. The
9,216 distinct addresses span portions of 108 pages. This static calculation
produces no image and establishes no current access, CPU state or scanout.

## Vectors and both stacks during the ordinary transition

[transition.py](transition.py) follows the normal cold path through the MMU switch, stopping **before the first arm_init instruction**. Only the archived ordinary 52076903323 and strict 52137415235 standalone files are accepted. Neither is a continuation of either terminal entry logger. The tests use synthetic memory-only boot arguments with no ADT. A direct QEMU 8.2.2 TCG guest has one virtual CPU, no EFI, no disks, no NIC and no framebuffer. No kernel code or cold path instruction was edited. Both kernels retain their original OSLAR write and are restricted here to the virtual experiment.

| Per-build input | Physical image base | Initial table root | Entry PC |
| --- | --- | --- | --- |
| High, 34 GiB virtual RAM | 0x886004000 | 0x8861b7000 | 0x88654d490 |
| Carry, 36 GiB virtual RAM | 0x8ffe04000 | 0x8fffb7000 | 0x90034d490 |

All four runs stopped at 16 points. The interrupt and exception stack tops are respectively 0xfffffff007ee8000 and 0xfffffff007ef0000 for the ordinary build, 0xfffffff007ee4000 and 0xfffffff007eec000 for the strict build. Each stack is 16 KiB. On the strict carry case the physical low vector is 0x90034e000. All 16 low vector slots start with a branch to themselves. The processor is already using high stack addresses when it begins the table setup.

After the ISB at the end of the common initialization sequence, the strict carry case stops at 0x90034f408. VBAR is already 0xfffffff007548000 and SCTLR is still 0xc50838. The same values are present immediately before the write at 0x90034f418. The next stop sees 0xfc54793d. Only after the following ISB do we compare both aliases using debugger reads. The physical-valued PC continues under the identity mapping to RET. Its high destination is 0xfffffff007c2a08c for the strict build and 0xfffffff007c2bc04 for the ordinary build.

The checker validates all 34 generated table pages against an independent layout, walks the relevant block mappings and compares both aliases of the two 2 KiB vector ranges, both entire stacks, startup arguments, switch instructions and first 16 bytes of arm_init. All agree after the ISB and again at C entry. The initial roots also remain byte-identical. These debugger reads do not prove a successful stack write, an exception return, a physical MMU transition or execution of a C instruction.

**Physical handoff remains on HOLD.** High vector and stack addresses lie outside the guest RAM range before translation. Normal execution can pass through that interval without exercising an exception. The recordings contain no deliberately induced exception and establish no recoverability there. The register allowlist excludes key material. This experiment has no EFI packaging or device command.

To replay the archived run without launching a guest, supply the directory containing the four case folders and budget.json. The local test defaults to the original WSL capture. The selected standalone kernels must be available at their original pinned locations.

~~~sh
python3 -B -m bootstrap_trace.transition "$OPD_TRANSITION"
python3 -B -Werror -m unittest -v bootstrap_trace.test_transition
~~~

The stable sorted JSON with final LF has SHA-256 199529fd12e43dc019d24a4dabb090eb43c3fc38ae86623aa8d72d22ca096ffa. The original cgroup peak was 300,523,520 bytes, without swap, memory limit or OOM events. Only a new measurement needs the command below. Use a fresh destination. Existing directories are rejected.

~~~sh
systemd-run --user --pipe --wait --quiet -p MemoryMax=512M -p MemorySwapMax=0 \
  --working-directory="$PWD" -- python3 -B -m bootstrap_trace.transition "$NEW_FOLDER" --capture
~~~

### Independent exception-return control

[alias_probe.S](alias_probe.S) tests a different ordering in an **independent assembly program**. No kernel runs in these additional guests. Each one consumes the corresponding original table bytes and the same virtual and physical locations for both stacks and both vectors. The synthetic handler occupies each vector page, with two synchronous slots, for EL1 using SP0 and EL1 using SPx. Other slots park. The control uses only attribute index zero, the original TCR, paired roots and enabled SCTLR. It has its own entry PC, stack writes and exception handling semantics.

| Stage | Caller | Vector base | Exception stack | Interrupt stack | Translation |
| --- | --- | --- | --- | --- | --- |
| 1 | EL1h | Physical | Physical | Unset | Off |
| 2 | EL1t | Physical | Physical | Physical | Off |
| 3 | EL1t | Physical | Physical | Physical | Off, roots prepared |
| 4 | EL1t | Identity | Identity | Identity | On after ISB |
| 5 | EL1h | Identity | High | Identity | On |
| 6 | EL1t | Identity | High | High | On |
| 7 | EL1t, identity PC | High | High | High | On |
| 8 | EL1t, high PC | High | High | High | On |

At each stage the caller pushes a pair, invokes SVC 0x51 and checks the pair after return. The handler pushes another pair, records its PC, exception syndrome, saved PC, saved processor state, active stack, banked SP0, VBAR, SCTLR, TCR and both roots. A completion word is written by the caller after ERET and the stack comparison. The external observer checks the vector PC, steps the branch to the handler and stops again at the expected caller PC before waiting for the next exception. This prevents a repeated breakpoint at a shared vector from counting as another event. Only mode and DAIF bits of the saved processor state are compared.

The four layouts produced 32 confirmed synchronous returns. The table bytes stayed unchanged. The experiment does not establish behavior under asynchronous exceptions, nested faults, normal XNU handlers or physical device states. It makes no change to any boot path. The memory limit was 512 MiB without swap. Peak usage in this separate batch was 326,492,160 bytes.

For replay, set D to the directory containing profiles.json, batch1 and alias1. The first command reads the original transition report, saved register files, generated table bytes, assembled probe text and both sets of exception records. The second also checks the original standalone kernels, independently recompiles the probe text and exercises detached negative controls.

~~~sh
export OPD_TRANSITION="$D/batch1"
python3 -B -m bootstrap_trace.alias_probe "$D" "$D/alias1"
python3 -B -Werror -m unittest -v bootstrap_trace.test_transition bootstrap_trace.test_alias_probe
~~~

The sorted JSON with final LF has SHA-256 d04e795cf74bfaeba144d6d6ab97e61dd2dff5cead589e917c48d673b466f6b6. For a fresh recording, use a separate output directory that does not exist yet. The source directory must still point to the verified original measurements.

~~~sh
systemd-run --user --pipe --wait --quiet -p MemoryMax=512M -p MemorySwapMax=0 \
  --working-directory="$PWD" -- python3 -B -m bootstrap_trace.alias_probe "$D" "$NEW_FOLDER" --capture
~~~

The [cold stack source experiment](COLD_STACKS.md) now checks the proposed order with an isolated 1,052-byte XNU assembly fragment. Its normal-path measurements are separate from both the original linked runs and the independent exception probe.
