# ArmVirt startup log replay

Run from the repository root with the private local chain archives and the
ordinary standalone link in the paths used by [the ABI comparison](README.md).

```sh
OPD_SOURCE_CHAIN=../build-ci/chain python3 -B -m source_checks.bootlog
OPD_SOURCE_CHAIN=../build-ci/chain python3 -B -m unittest -v source_checks.test_bootlog
```

Six portable mutation tests run without the environment variable. Two integration
tests use the pinned captures. The command prints counts, digests, early event
names and cursor positions. It reads the ordinary link and archived observations
only. No VM, target, private key or firmware access is needed.

## Observed chronology

Seven runs include three ordinary builds and four M3 fileset runs. Every used
file is checked against a pinned result manifest. The early C stops through
`_ml_parse_cpu_topology` have registers but no saved RAM log. Their log state
remains unknown. The following rows give exact bytes for M3 run `ljj0hj6t`.

| Stop | Static msgbuf writer | Early Kdebug index | Additional evidence |
| --- | ---: | ---: | --- |
| kernel_startup_bootstrap | 0 | 1 | First sampled header. The first event names the bootstrap. |
| arm_vm_init | 243 | 4 | Three lines about cache geometry and processor initialization. |
| vm_return | 333 | 4 | pmap_bootstrap reports CTR_EL0. |
| _PE_create_console | 369 | 5 | kprintf initialized. First observed nonzero PE_kputc. |
| _atm_init | 3540 | 21 | Last event in each older capture is atm_init. |
| kd_init and kd_begin | 3585 | 22 | ATM reports initialization. Kdebug adds ktrace. |
| kd_resume | 3585 | 22 | Early recording closed. No subsequent reads of that buffer. |
| _machine_init | 4303 | 22 | Additional scheduler and OSLog messages. |
| _gc_enable | 7017 | 22 | Firmware frame still intact. |
| _img4_interface_register | 8224 | 22 | First saved M3 text frame. |
| _trust_cache_runtime_init | 9911 | 22 | AMFI messages visible. |
| _bsd_init | 12017 | 22 | The archived stop.ppm belongs here. |
| _panic | 22593 | 22 | Final captured log interval ends here. |

Across 524 observations, the 128 KiB static buffer retains reader zero.
Reconstructing each 24-byte header and comparing each saved tail with the
previous prefix covers the interval from byte zero to the final sampled writer.
The observer first clips to 16 KiB at `_IOFindBSDRoot`. Saved overlaps restore
6,208 or 6,209 omitted bytes in the M3 final tails, giving 292 lines per run.
Each ordinary run ended earlier at 7,751 bytes and 99 lines. This establishes
continuity of the sampled byte stream. It cannot establish whether a producer
dropped messages before writing to the ring.

## Independent closure and display checks

The new capture has two identical 1,408-byte Kdebug arrays. The
22nd 64-byte record is a trace string containing `ktrace`. The earlier six
captures retain only 21 records and the later closed index of 22. Their
missing bytes remain unobserved. The new replay checks the saved PCs, link
registers at function entry, W0 of zero, TTBR1, root pointer, descriptor
paths, opcodes at the three stops and independent reads of the flags. The
ordinary link verifies the call chain from ktrace_startup through
kdebug_trace_start and the zero-count store to kd_early_done. The fileset
PC associations use five observed text anchors and the saved stop opcodes.
One older ordinary build has multiple anchor offsets. Resolve fresh symbols
for every new image.

Each run retains the same pre-EBS frame through the sampled gc_enable entry.
The 15 subsequent text frames are monochrome. The archived 8×16 font gives
190 unique printable ASCII and inverse patterns. All 55,500 cells decode,
including the inverse cursor on each frame. All 540 nonempty rows occur in
sequence in the corresponding msgbuf. Eleven frames also match their saved
character arrays. The four Image4 frames have pixels only, so the glyph
comparison uses the font retained at BSD entry in the same run. Those frames
show the Darwin Image4 extension version. No later M3 panic frame is implied.

Serial output ends with `B28 EBS_ATTEMPT_ONCE` in every run. No sampled
XNU markers occur in it. The source in `pexpert/arm/pe_kprintf.c` can route
a message into OSLog independently of serial output.

## Remaining observation boundaries

The first 243 bytes can be subdivided at the two verified call returns in
`_arm_init` after cpu_init and processor_bootstrap. The ordinary link also has
direct calls to console_init, stackshot_init and mac_policy_init between
atm_init and machine_init. These three stops were never sampled. None of
their labels appears in the reconstructed output. The startup_debug argument
is absent from all captured boot_args. In `osfmk/kern/startup.c`, verbose
printing of bootstrap names is conditional. The ordinary image lacks the
boot_progress_stage symbol and the two arm_vm_init progress strings.
Use stop observations if a finer timeline is necessary. The archived log
recovery itself requires no rerun. None of these results establishes physical
XNU entry or successful PID 1 execution.
